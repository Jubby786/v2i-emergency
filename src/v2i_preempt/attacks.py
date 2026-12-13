"""Catalogue of attacks on the V2I channel and their automated evaluation.

Attacker model - Dolev-Yao on the radio channel: the attacker can listen to,
record, modify and inject any packets, owns their own key pairs and may hold
a legitimate *civilian* certificate. They do not know the private keys of the
CA or of legitimate emergency vehicles (except a stolen OBU that has been
reported and revoked).

Every scenario is run against a fresh RSU. The attack is considered blocked
if the RSU rejected the packet AND the controller did not switch into
preemption mode.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Callable

from .controller import Mode
from .messages import Approach
from .pki import CertificateAuthority, Role, generate_keypair
from .rsu import EmergencyVehicleOBU
from .world import INTERSECTION_ID, REGION, YEAR, World, build_world


@dataclass
class AttackCase:
    key: str
    title: str
    threat: str              # STRIDE category
    expected: str            # expected rejection reason ("accepted" for the control case)
    build: Callable[[World], list[bytes]]
    legit_prefix: int = 0    # first N packets are genuine traffic captured by the attacker


@dataclass
class AttackOutcome:
    case: AttackCase
    reasons: list[str]
    preempted: bool

    @property
    def attack_reasons(self) -> list[str]:
        return self.reasons[self.case.legit_prefix:]

    @property
    def passed(self) -> bool:
        if self.case.expected == "accepted":
            return self.reasons[-1] == "accepted" and self.preempted
        blocked = "accepted" not in self.attack_reasons and self.case.expected in self.attack_reasons
        # if genuine traffic preceded the attack, preemption by it is legitimate
        return blocked and (self.case.legit_prefix > 0 or not self.preempted)


def _legit(w: World) -> EmergencyVehicleOBU:
    return w.vehicles.get("AMB-07") or w.enroll("AMB-07", Role.AMBULANCE)


def _req(obu: EmergencyVehicleOBU, w: World, **kw) -> bytes:
    args = dict(
        intersection_id=INTERSECTION_ID, approach=Approach.N, distance_m=300.0,
        speed_mps=15.0, now=w.now(),
    )
    args.update(kw)
    return obu.build_request(**args)


def _mutate(raw: bytes, fn) -> bytes:
    d = json.loads(raw)
    fn(d)
    return json.dumps(d, separators=(",", ":")).encode()


# --- scenarios ---------------------------------------------------------------
def a_control(w):
    return [_req(_legit(w), w)]


def a_forged_signature(w):
    """Copies a legitimate certificate, signs with its own key."""
    legit = _legit(w)
    fake = EmergencyVehicleOBU(legit.vehicle_id, legit.role, legit.certificate,
                               generate_keypair(), w.anchors)
    return [_req(fake, w)]


def a_rogue_ca(w):
    """Builds its own CA with the same name and issues itself a 'fire' certificate."""
    rogue = CertificateAuthority(w.ca.ca_id, REGION, created_at=w.t0 - YEAR)
    key = generate_keypair()
    cert = rogue.issue("FIRE-99", Role.FIRE, key.public_key(), w.t0 - YEAR, w.t0 + YEAR)
    obu = EmergencyVehicleOBU("FIRE-99", Role.FIRE, cert, key, w.anchors)
    return [_req(obu, w)]


def a_unknown_issuer(w):
    rogue = CertificateAuthority("EVIL-CA", REGION, created_at=w.t0 - YEAR)
    key = generate_keypair()
    cert = rogue.issue("POL-13", Role.POLICE, key.public_key(), w.t0 - YEAR, w.t0 + YEAR)
    return [_req(EmergencyVehicleOBU("POL-13", Role.POLICE, cert, key, w.anchors), w)]


def a_civilian(w):
    """Legitimate civilian certificate (e.g. a taxi) - no preemption permission."""
    obu = w.enroll("TAXI-501", Role.CIVILIAN)
    return [_req(obu, w)]


def a_expired(w):
    obu = w.enroll("AMB-OLD", Role.AMBULANCE, valid_from=w.t0 - 2 * YEAR, valid_to=w.t0 - 3600)
    return [_req(obu, w)]


def a_revoked(w):
    """OBU stolen from an ambulance; the theft was reported, the CA revoked the certificate."""
    obu = w.enroll("AMB-STOLEN", Role.AMBULANCE)
    w.ca.revoke(obu.certificate)
    w.rsu.verifier.update_crl(w.ca.crl(w.now()))
    return [_req(obu, w)]


def a_other_region(w):
    """Valid certificate, but for another region (Almaty)."""
    obu = w.enroll("AMB-ALA-3", Role.AMBULANCE, region="KZ-ALA")
    return [_req(obu, w)]


def a_replay(w):
    """Records a legitimate packet and re-sends it immediately."""
    raw = _req(_legit(w), w)
    return [raw, raw]


def a_delayed_replay(w):
    """Re-sends a recorded packet 30 s later (after the vehicle has passed)."""
    return [_req(_legit(w), w, now=w.now() - 30.0)]


def a_tamper_approach(w):
    """Changes the approach N -> E in a legitimate packet."""
    raw = _req(_legit(w), w)

    def fn(d):
        d["payload"]["approach"] = "E"
        d["payload"]["x_m"], d["payload"]["y_m"] = 300.0, 0.0
        d["payload"]["heading_deg"] = 270.0
    return [_mutate(raw, fn)]


def a_role_escalation(w):
    """Police vehicle claims to be a fire engine to get higher priority."""
    obu = w.enroll("POL-21", Role.POLICE)
    obu.role = Role.FIRE   # forged role field in the payload, signed with its own key
    return [_req(obu, w)]


def a_identity_spoof(w):
    """Legitimate key, but vehicle_id of another vehicle (to cancel its request)."""
    obu = w.enroll("AMB-11", Role.AMBULANCE)
    obu.vehicle_id = "AMB-07"
    return [_req(obu, w)]


def a_wrong_intersection(w):
    return [_req(_legit(w), w, intersection_id="AST-0099")]


def a_far_away(w):
    """Insider with a valid key requests a green from 5 km away."""
    return [_req(_legit(w), w, distance_m=5000.0, speed_mps=15.0)]


def a_impossible_speed(w):
    return [_req(_legit(w), w, distance_m=300.0, speed_mps=90.0)]


def a_malformed(w):
    return [b'{"v":1,"type":"srm","payload":{"approach":"N"}}', b"\x00\xff garbage"]


def a_flood(w):
    """Flood of 2000 forged packets per second (signature-verification DoS)."""
    legit = _legit(w)
    fake = EmergencyVehicleOBU(legit.vehicle_id, legit.role, legit.certificate,
                               generate_keypair(), w.anchors)
    one = _req(fake, w)
    pkts = []
    for i in range(2000):
        pkts.append(_mutate(one, lambda d, i=i: d["payload"].__setitem__("nonce", f"{i:032x}")))
    return pkts


CASES: list[AttackCase] = [
    AttackCase("control", "Legitimate ambulance request (control)", "-", "accepted", a_control),
    AttackCase("forged_sig", "Forged signature with a copied certificate", "Spoofing", "bad_signature", a_forged_signature),
    AttackCase("rogue_ca", "Self-made CA with the same name", "Spoofing", "bad_cert_signature", a_rogue_ca),
    AttackCase("unknown_ca", "Certificate from an untrusted CA", "Spoofing", "unknown_issuer", a_unknown_issuer),
    AttackCase("civilian", "Civilian certificate (no permission)", "Elevation of privilege", "no_permission", a_civilian),
    AttackCase("expired", "Expired certificate", "Spoofing", "cert_expired", a_expired),
    AttackCase("revoked", "Stolen OBU, certificate revoked", "Spoofing", "cert_revoked", a_revoked),
    AttackCase("region", "Certificate of another region", "Elevation of privilege", "region_mismatch", a_other_region),
    AttackCase("replay", "Immediate replay of a captured packet", "Spoofing / Replay", "replay", a_replay, legit_prefix=1),
    AttackCase("delayed_replay", "Replay 30 s later", "Spoofing / Replay", "stale", a_delayed_replay),
    AttackCase("tamper", "Payload modified (approach N->E)", "Tampering", "bad_signature", a_tamper_approach),
    AttackCase("role_escalation", "Police claims 'fire' role", "Elevation of privilege", "role_mismatch", a_role_escalation),
    AttackCase("identity", "vehicle_id of another vehicle", "Spoofing", "identity_mismatch", a_identity_spoof),
    AttackCase("wrong_ix", "Request for another intersection", "Tampering", "wrong_intersection", a_wrong_intersection),
    AttackCase("far_away", "Valid key, vehicle 5 km away", "Insider misuse", "implausible_position", a_far_away),
    AttackCase("speed", "Valid key, speed 324 km/h", "Insider misuse", "implausible_kinematics", a_impossible_speed),
    AttackCase("malformed", "Malformed packets", "Denial of service", "malformed", a_malformed),
    AttackCase("flood", "Flood of 2000 forged packets / s", "Denial of service", "rate_limited", a_flood),
]


def run_case(case: AttackCase) -> AttackOutcome:
    w = build_world()
    # let the controller run a bit so it is in a normal state
    for _ in range(50):
        w.controller.step(0.1)
    reasons = []
    for raw in case.build(w):
        res = w.rsu.verifier.verify(raw, w.now())
        if res.ok:
            w.rsu._apply(res, w.now())  # noqa: SLF001 - use the same path as handle()
            reasons.append("accepted")
        else:
            reasons.append(res.reason.value)  # type: ignore[union-attr]
    preempted = w.controller.mode in (Mode.TRANSITION, Mode.HOLD) or bool(w.controller.requests)
    return AttackOutcome(case, reasons, preempted)


def run_all() -> list[AttackOutcome]:
    return [run_case(c) for c in CASES]


def summarize(outcomes: list[AttackOutcome]) -> str:
    lines = [f"{'#':>2}  {'Scenario':<45} {'STRIDE':<24} {'Result':<24} {'Preempt':<8} OK"]
    for i, o in enumerate(outcomes, 1):
        counts: dict[str, int] = {}
        for r in o.attack_reasons:
            counts[r] = counts.get(r, 0) + 1
        main = max(counts, key=counts.get) if counts else "-"
        res = main if len(counts) == 1 else f"{main} (+{len(o.attack_reasons) - counts[main]} other)"
        lines.append(
            f"{i:>2}  {o.case.title:<45} {o.case.threat:<24} {res:<24} "
            f"{('legit' if o.case.legit_prefix else 'yes') if o.preempted else 'no':<8} {'PASS' if o.passed else 'FAIL'}"
        )
    passed = sum(o.passed for o in outcomes)
    lines.append(f"\n{passed}/{len(outcomes)} scenarios behaved as expected")
    return "\n".join(lines)

