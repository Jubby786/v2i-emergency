"""Security verification of incoming V2I messages at the roadside unit (RSU).

This is the core of the thesis: a request may reach the signal controller
ONLY after it passes every check below. Any failure -> the request is dropped
and the controller keeps running its normal cycle (fail-safe behaviour).

Check order is chosen deliberately - cheap checks first, expensive ECDSA last,
so that a flood of garbage cannot exhaust the RSU CPU:

  1. parsing and format                      (MALFORMED)
  2. freshness of the timestamp              (STALE / FUTURE_TIMESTAMP)
  3. replay cache lookup by nonce            (REPLAY)
  4. target intersection                     (WRONG_INTERSECTION)
  5. certificate: issuer, validity period,   (UNKNOWN_ISSUER, CERT_EXPIRED,
     revocation, region, permission,          CERT_NOT_YET_VALID, CERT_REVOKED,
     identity / role binding                  REGION_MISMATCH, NO_PERMISSION,
                                              IDENTITY_MISMATCH, ROLE_MISMATCH)
  6. physical plausibility (position,        (IMPLAUSIBLE_POSITION,
     heading, speed, ETA)                     IMPLAUSIBLE_KINEMATICS)
  7. verification budget (DoS protection)    (RATE_LIMITED)
  8. certificate signature (cached)          (BAD_CERT_SIGNATURE)
  9. message signature                       (BAD_SIGNATURE)
 10. per-vehicle rate limit                  (RATE_LIMITED)

Important detail: the nonce is stored in the replay cache only AFTER the
signature has been verified. Otherwise an attacker could pre-poison the cache
with nonces and block legitimate messages.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from enum import Enum

from .geometry import IntersectionGeometry, angle_diff, heading_to_center
from .messages import Action, SecuredMessage, SignalRequest
from .pki import (
    EMERGENCY_ROLES,
    PERM_SIGNAL_PREEMPTION,
    Certificate,
    RevocationList,
    Role,
    verify_certificate_signature,
    verify_crl,
)


class RejectReason(str, Enum):
    MALFORMED = "malformed"
    STALE = "stale"
    FUTURE_TIMESTAMP = "future_timestamp"
    REPLAY = "replay"
    WRONG_INTERSECTION = "wrong_intersection"
    UNKNOWN_ISSUER = "unknown_issuer"
    BAD_CERT_SIGNATURE = "bad_cert_signature"
    CERT_EXPIRED = "cert_expired"
    CERT_NOT_YET_VALID = "cert_not_yet_valid"
    CERT_REVOKED = "cert_revoked"
    REGION_MISMATCH = "region_mismatch"
    NO_PERMISSION = "no_permission"
    IDENTITY_MISMATCH = "identity_mismatch"
    ROLE_MISMATCH = "role_mismatch"
    IMPLAUSIBLE_POSITION = "implausible_position"
    IMPLAUSIBLE_KINEMATICS = "implausible_kinematics"
    BAD_SIGNATURE = "bad_signature"
    RATE_LIMITED = "rate_limited"


@dataclass(frozen=True)
class SecurityPolicy:
    max_age_s: float = 2.0              # max message age
    max_future_skew_s: float = 0.5      # allowed clock skew "into the future"
    max_distance_m: float = 600.0       # request radius around the intersection
    max_speed_mps: float = 50.0         # 180 km/h - upper bound for urban traffic
    max_heading_dev_deg: float = 45.0   # heading must point towards the stop line
    eta_abs_tol_s: float = 4.0          # ETA vs distance/speed consistency
    eta_rel_tol: float = 0.5
    per_vehicle_max_msgs: int = 10      # no more than N valid messages ...
    per_vehicle_window_s: float = 1.0   # ... per window
    verify_budget_per_s: int = 500      # ECDSA verifications per second (CPU budget)


@dataclass
class VerificationResult:
    ok: bool
    reason: RejectReason | None = None
    request: SignalRequest | None = None
    signer: Certificate | None = None
    detail: str = ""


@dataclass
class MessageVerifier:
    geometry: IntersectionGeometry
    trust_anchors: dict[str, Certificate]          # issuer_id -> root certificate
    policy: SecurityPolicy = field(default_factory=SecurityPolicy)

    _revoked: set[str] = field(default_factory=set)
    _seen_nonces: dict[str, float] = field(default_factory=dict)   # nonce -> expiry
    _verified_certs: set[str] = field(default_factory=set)         # verified-cert cache
    _per_vehicle: dict[str, deque] = field(default_factory=dict)
    _budget_window_start: float = 0.0
    _budget_used: int = 0
    stats: dict[str, int] = field(default_factory=dict)

    # --- CRL management --------------------------------------------------
    def update_crl(self, crl: RevocationList) -> bool:
        issuer = self.trust_anchors.get(crl.issuer_id)
        if issuer is None or not verify_crl(crl, issuer):
            return False
        self._revoked |= set(crl.revoked_digests)
        return True

    # --- main entry point ------------------------------------------------
    def verify(self, raw: bytes, now: float) -> VerificationResult:
        res = self._verify(raw, now)
        key = "accepted" if res.ok else res.reason.value  # type: ignore[union-attr]
        self.stats[key] = self.stats.get(key, 0) + 1
        return res

    def _reject(self, reason: RejectReason, detail: str = "", **kw) -> VerificationResult:
        return VerificationResult(False, reason, detail=detail, **kw)

    def _verify(self, raw: bytes, now: float) -> VerificationResult:
        p = self.policy

        # 1. Format
        try:
            msg = SecuredMessage.from_bytes(raw)
            if msg.msg_type != "srm":
                return self._reject(RejectReason.MALFORMED, "unexpected message type")
            req = SignalRequest.from_dict(msg.payload)
        except Exception as exc:  # noqa: BLE001 - any parsing error = malformed
            return self._reject(RejectReason.MALFORMED, type(exc).__name__)
        cert = msg.signer

        # 2. Freshness
        age = now - req.generation_time
        if age > p.max_age_s:
            return self._reject(RejectReason.STALE, f"age={age:.2f}s", request=req)
        if age < -p.max_future_skew_s:
            return self._reject(RejectReason.FUTURE_TIMESTAMP, f"age={age:.2f}s", request=req)

        # 3. Replay (lookup only; the nonce is stored after signature check)
        self._purge_nonces(now)
        if req.nonce in self._seen_nonces:
            return self._reject(RejectReason.REPLAY, request=req)

        # 4. Target intersection
        if req.intersection_id != self.geometry.intersection_id:
            return self._reject(RejectReason.WRONG_INTERSECTION, request=req)

        # 5. Certificate attributes (no crypto yet)
        issuer = self.trust_anchors.get(cert.issuer_id)
        if issuer is None:
            return self._reject(RejectReason.UNKNOWN_ISSUER, cert.issuer_id, request=req)
        if now < cert.valid_from:
            return self._reject(RejectReason.CERT_NOT_YET_VALID, request=req)
        if now > cert.valid_to:
            return self._reject(RejectReason.CERT_EXPIRED, request=req)
        if cert.digest in self._revoked:
            return self._reject(RejectReason.CERT_REVOKED, request=req)
        if cert.region != self.geometry.region:
            return self._reject(RejectReason.REGION_MISMATCH, cert.region, request=req)
        if cert.role not in EMERGENCY_ROLES or not cert.has_permission(PERM_SIGNAL_PREEMPTION):
            return self._reject(RejectReason.NO_PERMISSION, cert.role.value, request=req)
        if req.vehicle_id != cert.subject_id:
            return self._reject(RejectReason.IDENTITY_MISMATCH, request=req)
        if req.role != cert.role.value:
            return self._reject(
                RejectReason.ROLE_MISMATCH, f"{req.role} != {cert.role.value}", request=req
            )

        # 6. Physical plausibility (protects against misuse of a valid key)
        if req.action is Action.REQUEST:
            bad = self._plausibility(req)
            if bad is not None:
                return self._reject(bad[0], bad[1], request=req)

        # 7. CPU budget for ECDSA (protection against signature floods)
        need = 1 if cert.digest in self._verified_certs else 2
        if not self._take_budget(now, need):
            return self._reject(RejectReason.RATE_LIMITED, "verify budget exhausted", request=req)

        # 8. Certificate signature (result is cached)
        if cert.digest not in self._verified_certs:
            if not verify_certificate_signature(cert, issuer):
                return self._reject(RejectReason.BAD_CERT_SIGNATURE, request=req)
            self._verified_certs.add(cert.digest)

        # 9. Message signature
        if not msg.verify_signature():
            return self._reject(RejectReason.BAD_SIGNATURE, request=req)

        # Message is authentic: remember the nonce
        self._seen_nonces[req.nonce] = now + p.max_age_s + p.max_future_skew_s + 1.0

        # 10. Per-vehicle rate limit (applies to authentic messages only)
        q = self._per_vehicle.setdefault(cert.digest, deque())
        while q and q[0] <= now - p.per_vehicle_window_s:
            q.popleft()
        if len(q) >= p.per_vehicle_max_msgs:
            return self._reject(RejectReason.RATE_LIMITED, "per-vehicle limit", request=req)
        q.append(now)

        return VerificationResult(True, request=req, signer=cert)

    # --- helpers ---------------------------------------------------------
    def _plausibility(self, req: SignalRequest) -> tuple[RejectReason, str] | None:
        p, g = self.policy, self.geometry
        dist = g.distance(req.x_m, req.y_m)
        if dist > p.max_distance_m:
            return RejectReason.IMPLAUSIBLE_POSITION, f"distance={dist:.0f}m"
        if g.lateral_offset(req.approach, req.x_m, req.y_m) > g.lane_halfwidth_m:
            return RejectReason.IMPLAUSIBLE_POSITION, "position does not match approach"
        if not (0.0 <= req.speed_mps <= p.max_speed_mps):
            return RejectReason.IMPLAUSIBLE_KINEMATICS, f"speed={req.speed_mps:.1f}m/s"
        if req.speed_mps > 1.0:
            dev = angle_diff(req.heading_deg, heading_to_center(req.approach))
            if dev > p.max_heading_dev_deg:
                return RejectReason.IMPLAUSIBLE_KINEMATICS, f"heading deviation={dev:.0f}deg"
        if req.speed_mps > 2.0:
            expected = dist / req.speed_mps
            tol = max(p.eta_abs_tol_s, p.eta_rel_tol * expected)
            if abs(req.eta_s - expected) > tol:
                return RejectReason.IMPLAUSIBLE_KINEMATICS, (
                    f"eta={req.eta_s:.1f}s, expected~{expected:.1f}s"
                )
        if not (0.0 <= req.eta_s <= 180.0):
            return RejectReason.IMPLAUSIBLE_KINEMATICS, f"eta={req.eta_s:.1f}s"
        return None

    def _purge_nonces(self, now: float) -> None:
        if len(self._seen_nonces) > 4096:
            self._seen_nonces = {n: t for n, t in self._seen_nonces.items() if t > now}

    def _take_budget(self, now: float, n: int) -> bool:
        if now - self._budget_window_start >= 1.0:
            self._budget_window_start = now
            self._budget_used = 0
        if self._budget_used + n > self.policy.verify_budget_per_s:
            return False
        self._budget_used += n
        return True


def trust_store(*roots: Certificate) -> dict[str, Certificate]:
    """Build the trust store, accepting only self-signed CA certificates."""
    store = {}
    for r in roots:
        if r.role is not Role.CA or not verify_certificate_signature(r, r):
            raise ValueError(f"not a valid root certificate: {r.subject_id}")
        store[r.subject_id] = r
    return store
