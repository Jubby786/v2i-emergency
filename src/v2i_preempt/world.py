"""Factory for a test "world": CA, certificates, RSU, controller, vehicles.

Default location: a signalised intersection in Astana (region code KZ-AST).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric import ec

from .controller import SignalController, TimingPlan
from .geometry import IntersectionGeometry
from .pki import Certificate, CertificateAuthority, Role, generate_keypair
from .rsu import EmergencyVehicleOBU, NaiveRoadsideUnit, RoadsideUnit
from .verifier import MessageVerifier, SecurityPolicy, trust_store

YEAR = 365 * 24 * 3600.0
T0 = 1_766_000_000.0      # fixed "now" for reproducibility (Dec 2025)

INTERSECTION_ID = "AST-0042"
REGION = "KZ-AST"


@dataclass
class World:
    ca: CertificateAuthority
    geometry: IntersectionGeometry
    controller: SignalController
    rsu: RoadsideUnit
    t0: float
    vehicles: dict[str, EmergencyVehicleOBU] = field(default_factory=dict)

    @property
    def anchors(self) -> dict[str, Certificate]:
        return {self.ca.ca_id: self.ca.root_certificate}

    def now(self) -> float:
        return self.t0 + self.controller.now

    def enroll(
        self,
        vehicle_id: str,
        role: Role,
        valid_from: float | None = None,
        valid_to: float | None = None,
        region: str | None = None,
    ) -> EmergencyVehicleOBU:
        key = generate_keypair()
        cert = self.ca.issue(
            vehicle_id,
            role,
            key.public_key(),
            valid_from if valid_from is not None else self.t0 - YEAR,
            valid_to if valid_to is not None else self.t0 + YEAR,
            region=region,
        )
        obu = EmergencyVehicleOBU(vehicle_id, role, cert, key, self.anchors)
        self.vehicles[vehicle_id] = obu
        return obu


def build_world(
    timing: TimingPlan | None = None,
    policy: SecurityPolicy | None = None,
    t0: float = T0,
) -> World:
    ca = CertificateAuthority("KZ-ITS-ROOT-CA", REGION, created_at=t0 - 2 * YEAR)
    geometry = IntersectionGeometry(INTERSECTION_ID, REGION)
    controller = SignalController(timing=timing or TimingPlan())
    rsu_key: ec.EllipticCurvePrivateKey = generate_keypair()
    rsu_cert = ca.issue(f"RSU-{INTERSECTION_ID}", Role.RSU, rsu_key.public_key(), t0 - YEAR, t0 + YEAR)
    verifier = MessageVerifier(
        geometry, trust_store(ca.root_certificate), policy or SecurityPolicy()
    )
    rsu = RoadsideUnit(geometry, verifier, controller, rsu_cert, rsu_key)
    return World(ca, geometry, controller, rsu, t0)


def naive_rsu_for(world: World) -> NaiveRoadsideUnit:
    return NaiveRoadsideUnit(world.controller)
