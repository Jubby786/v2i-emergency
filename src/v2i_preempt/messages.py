"""V2I message formats.

* ``SignalRequest`` - priority request from an emergency vehicle (semantically
  equivalent to the Signal Request Message, SAE J2735 / J2945/B).
* ``SignalStatus`` - intersection response (equivalent to the Signal Status
  Message).
* ``SecuredMessage`` - secured envelope (semantically the SignedData structure
  of IEEE 1609.2): payload + signer certificate + ECDSA signature.

The signature covers the canonical encoding of the payload *and* the digest of
the signer certificate. This binds the signature to one specific certificate:
a captured signature cannot be "transplanted" under a different certificate.

Wire format is JSON for readability. Real equipment uses ASN.1 UPER/COER,
which is roughly 3-4x more compact.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import asdict, dataclass
from enum import Enum

from cryptography.hazmat.primitives.asymmetric import ec

from .pki import Certificate, canonical, ecdsa_sign, ecdsa_verify

PROTOCOL_VERSION = 1


class Action(str, Enum):
    REQUEST = "request"   # request / extend priority
    CANCEL = "cancel"     # vehicle has cleared the intersection - release priority


class Approach(str, Enum):
    """Intersection approach - the direction the vehicle is coming from."""

    N = "N"
    S = "S"
    E = "E"
    W = "W"


@dataclass(frozen=True)
class SignalRequest:
    request_id: str
    vehicle_id: str
    role: str
    intersection_id: str
    approach: Approach
    action: Action
    x_m: float              # position in the intersection's local frame, metres
    y_m: float
    speed_mps: float
    heading_deg: float      # 0 = north, clockwise
    eta_s: float            # estimated time of arrival at the stop line
    generation_time: float  # generation timestamp, s (UNIX)
    nonce: str              # 128 random bits - replay protection
    seq: int

    @classmethod
    def new(cls, **kw) -> "SignalRequest":
        kw.setdefault("request_id", uuid.uuid4().hex[:12])
        kw.setdefault("nonce", os.urandom(16).hex())
        kw.setdefault("seq", 0)
        return cls(**kw)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["approach"] = self.approach.value
        d["action"] = self.action.value
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "SignalRequest":
        return cls(
            request_id=str(d["request_id"]),
            vehicle_id=str(d["vehicle_id"]),
            role=str(d["role"]),
            intersection_id=str(d["intersection_id"]),
            approach=Approach(d["approach"]),
            action=Action(d["action"]),
            x_m=float(d["x_m"]),
            y_m=float(d["y_m"]),
            speed_mps=float(d["speed_mps"]),
            heading_deg=float(d["heading_deg"]),
            eta_s=float(d["eta_s"]),
            generation_time=float(d["generation_time"]),
            nonce=str(d["nonce"]),
            seq=int(d["seq"]),
        )


class StatusCode(str, Enum):
    GRANTED = "granted"      # priority granted / transition started
    QUEUED = "queued"        # accepted, but a higher-priority request is being served
    RELEASED = "released"    # priority released
    REJECTED = "rejected"    # rejected by the security checks


@dataclass(frozen=True)
class SignalStatus:
    request_id: str
    intersection_id: str
    status: StatusCode
    reason: str
    generation_time: float
    nonce: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "SignalStatus":
        return cls(
            request_id=str(d["request_id"]),
            intersection_id=str(d["intersection_id"]),
            status=StatusCode(d["status"]),
            reason=str(d["reason"]),
            generation_time=float(d["generation_time"]),
            nonce=str(d["nonce"]),
        )


@dataclass(frozen=True)
class SecuredMessage:
    msg_type: str           # "srm" | "ssm"
    payload: dict
    signer: Certificate
    signature: bytes
    version: int = PROTOCOL_VERSION

    @staticmethod
    def signed_bytes(msg_type: str, payload: dict, signer_digest: str, version: int) -> bytes:
        return canonical(
            {"v": version, "type": msg_type, "signer": signer_digest, "payload": payload}
        )

    @classmethod
    def sign(
        cls, msg_type: str, payload: dict, signer: Certificate, key: ec.EllipticCurvePrivateKey
    ) -> "SecuredMessage":
        data = cls.signed_bytes(msg_type, payload, signer.digest, PROTOCOL_VERSION)
        return cls(msg_type, payload, signer, ecdsa_sign(key, data))

    def verify_signature(self) -> bool:
        data = self.signed_bytes(self.msg_type, self.payload, self.signer.digest, self.version)
        return ecdsa_verify(self.signer.public_key(), self.signature, data)

    # --- serialization for the "radio channel" ---------------------------
    def to_bytes(self) -> bytes:
        return json.dumps(
            {
                "v": self.version,
                "type": self.msg_type,
                "payload": self.payload,
                "signer": self.signer.to_dict(),
                "sig": self.signature.hex(),
            },
            separators=(",", ":"),
        ).encode()

    @classmethod
    def from_bytes(cls, raw: bytes) -> "SecuredMessage":
        d = json.loads(raw)
        return cls(
            msg_type=str(d["type"]),
            payload=dict(d["payload"]),
            signer=Certificate.from_dict(d["signer"]),
            signature=bytes.fromhex(d["sig"]),
            version=int(d["v"]),
        )
