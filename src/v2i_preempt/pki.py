"""Simplified Public Key Infrastructure (PKI) for V2X.

The model follows the ideas of IEEE 1609.2 / SCMS in a reduced form:

* a root Certificate Authority (CA) issues end-entity certificates to
  emergency-vehicle on-board units (OBU) and roadside units (RSU);
* each certificate carries a role (ambulance / fire / police), a set of
  permissions (analogous to PSID/SSP), a geographic region and a validity
  period;
* the CA maintains a Certificate Revocation List (CRL) signed with its key.

Signature scheme: ECDSA over NIST P-256 with SHA-256 - the same scheme used
in IEEE 1609.2. The multi-level SCMS hierarchy (Root CA -> ICA -> ECA/PCA)
is collapsed into a single level; this is a limitation of the prototype,
not of the architecture.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


class Role(str, Enum):
    AMBULANCE = "ambulance"
    FIRE = "fire"
    POLICE = "police"
    CIVILIAN = "civilian"
    RSU = "rsu"
    CA = "ca"


# Permissions (analogous to PSID + SSP in IEEE 1609.2)
PERM_SIGNAL_PREEMPTION = "signal-preemption"   # may request signal priority
PERM_SIGNAL_STATUS = "signal-status"           # RSU may answer with a status
PERM_ISSUE_CERTS = "issue-certificates"        # CA may issue certificates

EMERGENCY_ROLES = frozenset({Role.AMBULANCE, Role.FIRE, Role.POLICE})


def canonical(obj) -> bytes:
    """Deterministic serialization: identical data -> identical bytes.

    Without it signatures could not be verified, because JSON allows any key
    order and whitespace. In production systems ASN.1 COER/UPER plays this role.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def generate_keypair() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def public_pem(key: ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey) -> str:
    pub = key.public_key() if isinstance(key, ec.EllipticCurvePrivateKey) else key
    return pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def ecdsa_sign(key: ec.EllipticCurvePrivateKey, data: bytes) -> bytes:
    return key.sign(data, ec.ECDSA(hashes.SHA256()))


def ecdsa_verify(pub: ec.EllipticCurvePublicKey, signature: bytes, data: bytes) -> bool:
    try:
        pub.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


@dataclass(frozen=True)
class Certificate:
    serial: int
    subject_id: str
    role: Role
    permissions: tuple[str, ...]
    region: str
    valid_from: float
    valid_to: float
    public_key_pem: str
    issuer_id: str
    signature: bytes = b""

    def tbs(self) -> dict:
        """To-be-signed part: everything except the signature itself."""
        return {
            "serial": self.serial,
            "subject_id": self.subject_id,
            "role": self.role.value,
            "permissions": sorted(self.permissions),
            "region": self.region,
            "valid_from": self.valid_from,
            "valid_to": self.valid_to,
            "public_key": self.public_key_pem,
            "issuer_id": self.issuer_id,
        }

    def to_dict(self) -> dict:
        d = self.tbs()
        d["signature"] = self.signature.hex()
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Certificate":
        return cls(
            serial=int(d["serial"]),
            subject_id=str(d["subject_id"]),
            role=Role(d["role"]),
            permissions=tuple(d["permissions"]),
            region=str(d["region"]),
            valid_from=float(d["valid_from"]),
            valid_to=float(d["valid_to"]),
            public_key_pem=str(d["public_key"]),
            issuer_id=str(d["issuer_id"]),
            signature=bytes.fromhex(d["signature"]),
        )

    @property
    def digest(self) -> str:
        """Short certificate identifier (analogous to HashedId8 in IEEE 1609.2)."""
        return hashlib.sha256(canonical(self.to_dict())).hexdigest()[:16]

    def public_key(self) -> ec.EllipticCurvePublicKey:
        key = serialization.load_pem_public_key(self.public_key_pem.encode())
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise ValueError("ECDSA public key expected")
        return key

    def is_valid_at(self, t: float) -> bool:
        return self.valid_from <= t <= self.valid_to

    def has_permission(self, perm: str) -> bool:
        return perm in self.permissions


@dataclass
class RevocationList:
    issuer_id: str
    issued_at: float
    revoked_digests: frozenset[str]
    signature: bytes = b""

    def tbs(self) -> dict:
        return {
            "issuer_id": self.issuer_id,
            "issued_at": self.issued_at,
            "revoked": sorted(self.revoked_digests),
        }


@dataclass
class CertificateAuthority:
    """Root Certificate Authority (in a real deployment - the ITS PKI operator)."""

    ca_id: str
    region: str
    created_at: float
    lifetime_s: float = 10 * 365 * 24 * 3600
    _key: ec.EllipticCurvePrivateKey = field(default_factory=generate_keypair, repr=False)
    _serial: int = 1
    _revoked: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        unsigned = Certificate(
            serial=0,
            subject_id=self.ca_id,
            role=Role.CA,
            permissions=(PERM_ISSUE_CERTS,),
            region=self.region,
            valid_from=self.created_at,
            valid_to=self.created_at + self.lifetime_s,
            public_key_pem=public_pem(self._key),
            issuer_id=self.ca_id,
        )
        self.root_certificate = replace(
            unsigned, signature=ecdsa_sign(self._key, canonical(unsigned.tbs()))
        )

    def issue(
        self,
        subject_id: str,
        role: Role,
        public_key: ec.EllipticCurvePublicKey,
        valid_from: float,
        valid_to: float,
        permissions: Iterable[str] | None = None,
        region: str | None = None,
    ) -> Certificate:
        if permissions is None:
            if role in EMERGENCY_ROLES:
                permissions = (PERM_SIGNAL_PREEMPTION,)
            elif role is Role.RSU:
                permissions = (PERM_SIGNAL_STATUS,)
            else:
                permissions = ()
        unsigned = Certificate(
            serial=self._serial,
            subject_id=subject_id,
            role=role,
            permissions=tuple(permissions),
            region=region or self.region,
            valid_from=valid_from,
            valid_to=valid_to,
            public_key_pem=public_pem(public_key),
            issuer_id=self.ca_id,
        )
        self._serial += 1
        return replace(unsigned, signature=ecdsa_sign(self._key, canonical(unsigned.tbs())))

    def revoke(self, cert: Certificate) -> None:
        self._revoked.add(cert.digest)

    def crl(self, now: float) -> RevocationList:
        crl = RevocationList(self.ca_id, now, frozenset(self._revoked))
        crl.signature = ecdsa_sign(self._key, canonical(crl.tbs()))
        return crl


def verify_certificate_signature(cert: Certificate, issuer: Certificate) -> bool:
    if cert.issuer_id != issuer.subject_id:
        return False
    return ecdsa_verify(issuer.public_key(), cert.signature, canonical(cert.tbs()))


def verify_crl(crl: RevocationList, issuer: Certificate) -> bool:
    if crl.issuer_id != issuer.subject_id:
        return False
    return ecdsa_verify(issuer.public_key(), crl.signature, canonical(crl.tbs()))
