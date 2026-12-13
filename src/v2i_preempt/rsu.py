"""Roadside unit (RSU) and emergency vehicle on-board unit (OBU).

RSU = radio receiver + ``MessageVerifier`` + tamper-evident audit log.
Only the RSU talks to the signal controller, and only with verified requests.
The RSU signs its responses (SSM) as well, so the vehicle can be sure the
answer came from the real intersection (mutual authentication).
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric import ec

from .controller import ActiveRequest, SignalController
from .geometry import IntersectionGeometry, heading_to_center, position_on_approach
from .messages import (
    Action,
    Approach,
    SecuredMessage,
    SignalRequest,
    SignalStatus,
    StatusCode,
)
from .pki import PERM_SIGNAL_STATUS, Certificate, Role, canonical, verify_certificate_signature
from .verifier import MessageVerifier, VerificationResult


@dataclass
class AuditLog:
    """Hash-chained log: changing or deleting any record breaks the chain."""

    entries: list[dict] = field(default_factory=list)

    def append(self, record: dict) -> None:
        prev = self.entries[-1]["hash"] if self.entries else "0" * 64
        body = {"prev": prev, **record}
        body["hash"] = hashlib.sha256(canonical(body)).hexdigest()
        self.entries.append(body)

    def verify_chain(self) -> bool:
        prev = "0" * 64
        for e in self.entries:
            body = {k: v for k, v in e.items() if k != "hash"}
            if body.get("prev") != prev:
                return False
            if hashlib.sha256(canonical(body)).hexdigest() != e["hash"]:
                return False
            prev = e["hash"]
        return True


@dataclass
class RoadsideUnit:
    geometry: IntersectionGeometry
    verifier: MessageVerifier
    controller: SignalController
    certificate: Certificate
    key: ec.EllipticCurvePrivateKey
    audit: AuditLog = field(default_factory=AuditLog)

    def handle(self, raw: bytes, now: float) -> bytes:
        """Process one received packet and return a signed SSM response."""
        res = self.verifier.verify(raw, now)
        status, reason = self._apply(res, now)
        req_id = res.request.request_id if res.request else "-"
        self.audit.append(
            {
                "t": round(now, 3),
                "request_id": req_id,
                "signer": res.signer.digest if res.signer else None,
                "result": status.value,
                "reason": reason,
            }
        )
        ssm = SignalStatus(
            request_id=req_id,
            intersection_id=self.geometry.intersection_id,
            status=status,
            reason=reason,
            generation_time=now,
            nonce=os.urandom(8).hex(),
        )
        return SecuredMessage.sign("ssm", ssm.to_dict(), self.certificate, self.key).to_bytes()

    def _apply(self, res: VerificationResult, now: float) -> tuple[StatusCode, str]:
        if not res.ok:
            return StatusCode.REJECTED, res.reason.value  # type: ignore[union-attr]
        req = res.request
        assert req is not None
        if req.action is Action.CANCEL:
            ok = self.controller.cancel(req.request_id, req.vehicle_id)
            return (StatusCode.RELEASED, "ok") if ok else (StatusCode.REJECTED, "unknown_request")
        tm = self.controller.timing
        cnow = self.controller.now      # controller runs on its own (relative) clock
        active = ActiveRequest(
            request_id=req.request_id,
            vehicle_id=req.vehicle_id,
            role=req.role,
            approach=req.approach,
            eta_at=cnow + req.eta_s,
            received_at=cnow,
            expires_at=min(cnow + req.eta_s + tm.request_hold_margin_s, cnow + tm.request_ttl_s),
        )
        outcome = self.controller.submit(active)
        if outcome == "granted":
            return StatusCode.GRANTED, "ok"
        if outcome == "queued":
            return StatusCode.QUEUED, "higher_priority_active"
        return StatusCode.REJECTED, "request_id_conflict"


@dataclass
class NaiveRoadsideUnit:
    """BASELINE WITHOUT PROTECTION - for comparison only.

    Accepts any well-formed request, without signature or certificate checks.
    This is how systems with an open/unauthenticated channel behave. Used in
    experiments to demonstrate the attack impact.
    """

    controller: SignalController

    def handle(self, raw: bytes, now: float) -> bytes:
        msg = SecuredMessage.from_bytes(raw)
        req = SignalRequest.from_dict(msg.payload)
        tm = self.controller.timing
        cnow = self.controller.now
        if req.action is Action.CANCEL:
            self.controller.cancel(req.request_id, req.vehicle_id)
        else:
            self.controller.submit(
                ActiveRequest(
                    req.request_id, req.vehicle_id, req.role, req.approach,
                    cnow + req.eta_s, cnow,
                    min(cnow + req.eta_s + tm.request_hold_margin_s, cnow + tm.request_ttl_s),
                )
            )
        return b"{}"


@dataclass
class EmergencyVehicleOBU:
    """On-board unit of an emergency vehicle."""

    vehicle_id: str
    role: Role
    certificate: Certificate
    key: ec.EllipticCurvePrivateKey
    trust_anchors: dict[str, Certificate]
    request_id: str | None = None
    seq: int = 0

    def build_request(
        self,
        intersection_id: str,
        approach: Approach,
        distance_m: float,
        speed_mps: float,
        now: float,
        action: Action = Action.REQUEST,
    ) -> bytes:
        x, y = position_on_approach(approach, max(distance_m, 0.0))
        eta = distance_m / speed_mps if speed_mps > 0.5 else 30.0
        if self.request_id is None:
            self.request_id = os.urandom(6).hex()
        self.seq += 1
        req = SignalRequest.new(
            request_id=self.request_id,
            vehicle_id=self.vehicle_id,
            role=self.role.value,
            intersection_id=intersection_id,
            approach=approach,
            action=action,
            x_m=x,
            y_m=y,
            speed_mps=speed_mps,
            heading_deg=heading_to_center(approach),
            eta_s=max(eta, 0.0),
            generation_time=now,
            seq=self.seq,
        )
        return SecuredMessage.sign("srm", req.to_dict(), self.certificate, self.key).to_bytes()

    def check_response(self, raw: bytes, expected_intersection: str) -> SignalStatus | None:
        """Verify that the response really came from an authorised RSU."""
        try:
            msg = SecuredMessage.from_bytes(raw)
        except Exception:  # noqa: BLE001
            return None
        cert = msg.signer
        issuer = self.trust_anchors.get(cert.issuer_id)
        if (
            issuer is None
            or msg.msg_type != "ssm"
            or cert.role is not Role.RSU
            or not cert.has_permission(PERM_SIGNAL_STATUS)
            or not verify_certificate_signature(cert, issuer)
            or not msg.verify_signature()
        ):
            return None
        status = SignalStatus.from_dict(msg.payload)
        if status.intersection_id != expected_intersection:
            return None
        return status
