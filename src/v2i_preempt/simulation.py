"""Discrete-time simulation of one intersection with an emergency vehicle.

Model (deliberately simple and transparent - good enough to compare
strategies, not for absolute delay prediction):

* civilian traffic: Poisson arrivals on each approach, "vertical" queue at
  the stop line, discharge with saturation flow while the phase is green;
* emergency vehicle (EV): 1D kinematics on its approach with acceleration /
  braking limits; it cannot overtake the queue at a red light (conservative:
  in reality drivers partly yield to sirens);
* the EV on-board unit sends a signed request once per second when inside
  radio range, and a cancel message after it clears the intersection;
* the safety monitor checks the signal invariants at every step.

Scenarios:
  ``baseline``       - no V2I, normal fixed-time cycle;
  ``secure``         - our system (signed requests, verifying RSU);
  ``naive_attack``   - unprotected RSU + attacker injecting fake "fire engine"
                       requests from the cross street;
  ``secure_attack``  - same attacker against our system.
"""

from __future__ import annotations

import random
import statistics
from dataclasses import dataclass, field

from .controller import PHASE_OF, Light, SafetyMonitor
from .messages import Action, Approach
from .pki import CertificateAuthority, Role, generate_keypair
from .rsu import EmergencyVehicleOBU
from .world import INTERSECTION_ID, REGION, build_world, naive_rsu_for

SCENARIOS = ("baseline", "secure", "naive_attack", "secure_attack")


@dataclass(frozen=True)
class TrafficParams:
    arrival_rate: dict = field(
        default_factory=lambda: {Approach.N: 0.14, Approach.S: 0.14, Approach.E: 0.11, Approach.W: 0.11}
    )  # veh/s  (~500 and ~400 veh/h)
    saturation_flow: float = 0.5   # veh/s per approach on green (1800 veh/h)
    spacing_m: float = 7.0         # space per queued vehicle


@dataclass(frozen=True)
class EVParams:
    approach: Approach = Approach.N
    start_distance_m: float = 600.0
    cruise_mps: float = 16.7       # 60 km/h
    accel: float = 2.0
    decel: float = 3.5
    comm_range_m: float = 450.0    # typical DSRC / C-V2X PC5 urban range
    send_period_s: float = 1.0
    clear_distance_m: float = -15.0


@dataclass
class RunResult:
    scenario: str
    seed: int
    ev_travel_s: float           # censored at the horizon if the EV did not clear
    ev_cleared: bool
    ev_stops: int
    ev_stopped_s: float
    civilian_delay_vehs: float
    safety_ok: bool
    rejected: int
    timeline: list | None = None


def _attacker_obu() -> EmergencyVehicleOBU:
    """Attacker: self-made CA, 'fire engine' certificate."""
    rogue = CertificateAuthority("ROGUE-CA", REGION, created_at=0.0, lifetime_s=1e12)
    key = generate_keypair()
    cert = rogue.issue("FIRE-666", Role.FIRE, key.public_key(), 0.0, 1e12)
    return EmergencyVehicleOBU("FIRE-666", Role.FIRE, cert, key, {})


def run_once(
    scenario: str,
    seed: int,
    traffic: TrafficParams | None = None,
    ev: EVParams | None = None,
    horizon_s: float = 180.0,
    dt: float = 0.1,
    record: bool = False,
) -> RunResult:
    assert scenario in SCENARIOS
    traffic = traffic or TrafficParams()
    ev = ev or EVParams()
    rng = random.Random(seed)            # arrivals - same for all scenarios
    world = build_world()
    ctl = world.controller
    monitor = SafetyMonitor(ctl.timing)
    queues = {a: 0.0 for a in Approach}

    def traffic_step() -> dict[Approach, float]:
        lights = ctl.lights()
        discharged = {}
        for a in Approach:
            if rng.random() < traffic.arrival_rate[a] * dt:
                queues[a] += 1.0
            d = 0.0
            if lights[PHASE_OF[a]] is Light.GREEN:
                d = min(queues[a], traffic.saturation_flow * dt)
                queues[a] -= d
            discharged[a] = d
        return discharged

    # --- warm-up: random offset within the cycle + queue build-up ---------
    warmup = 60.0 + rng.uniform(0.0, ctl.timing.cycle_s)
    for _ in range(int(warmup / dt)):
        monitor.observe(ctl.now, ctl.lights(), dt)
        traffic_step()
        ctl.step(dt)

    # --- EV phase ---------------------------------------------------------
    obu = world.enroll("AMB-07", Role.AMBULANCE)
    rsu = world.rsu if scenario in ("secure", "secure_attack") else naive_rsu_for(world)
    attacker = _attacker_obu() if scenario.endswith("attack") else None
    use_v2i = scenario != "baseline"

    dist, v = ev.start_distance_m, ev.cruise_mps
    joined, q_ahead = False, 0.0
    t_start = ctl.now
    next_send = t_start
    passed_at: float | None = None
    cancelled = False
    stops, stopped_s, moving = 0, 0.0, True
    civ_delay = 0.0
    timeline = [] if record else None
    rejected_before = world.rsu.verifier.stats.copy()

    while ctl.now - t_start < horizon_s:
        now_abs = world.now()
        # 1) radio: EV and attacker messages
        if ctl.now >= next_send:
            next_send += ev.send_period_s
            if use_v2i and passed_at is None and dist <= ev.comm_range_m:
                raw = obu.build_request(INTERSECTION_ID, ev.approach, dist, max(v, 0.1), now_abs)
                rsu.handle(raw, now_abs)
            if attacker is not None:
                fake = attacker.build_request(INTERSECTION_ID, Approach.E, 80.0, 10.0, now_abs)
                rsu.handle(fake, now_abs)
        if use_v2i and passed_at is not None and not cancelled:
            raw = obu.build_request(INTERSECTION_ID, ev.approach, 0.0, v, now_abs, Action.CANCEL)
            rsu.handle(raw, now_abs)
            cancelled = True

        # 2) civilian traffic
        discharged = traffic_step()
        civ_delay += sum(queues.values()) * dt

        # 3) EV kinematics
        if passed_at is None:
            light = ctl.light_for(ev.approach)
            qa = queues[ev.approach]
            if not joined and qa > 0.05 and dist <= qa * traffic.spacing_m + 1.0:
                joined, q_ahead = True, qa
            if joined:
                q_ahead = max(0.0, q_ahead - discharged[ev.approach])
            q_eff = q_ahead if joined else qa
            stop_pos = q_eff * traffic.spacing_m if q_eff > 0.05 else 0.0
            need_stop = dist > 0 and (q_eff > 0.05 or light is not Light.GREEN)
            if need_stop and light is Light.YELLOW and q_eff <= 0.05:
                if v * v / (2 * ev.decel) > dist:   # cannot stop safely -> proceed
                    need_stop = False
            if need_stop:
                gap = dist - stop_pos
                if gap <= v * v / (2 * ev.decel) + 0.5:
                    v = max(0.0, v - ev.decel * dt)
                else:
                    v = min(ev.cruise_mps, v + ev.accel * dt)
            else:
                v = min(ev.cruise_mps, v + ev.accel * dt)
            prev = dist
            dist -= v * dt
            if need_stop and dist < stop_pos:
                # stop at the queue tail / stop line, but never move backwards
                dist, v = min(prev, stop_pos), 0.0
            if v < 0.1:
                stopped_s += dt
                if moving:
                    stops += 1
                moving = False
            elif v > 1.0:
                moving = True
            if dist <= ev.clear_distance_m:
                passed_at = ctl.now

        if timeline is not None:
            lt = ctl.lights()
            timeline.append((ctl.now - t_start, dist if passed_at is None else None,
                             lt["NS"].value, lt["EW"].value, ctl.mode.value))
        monitor.observe(ctl.now, ctl.lights(), dt)
        ctl.step(dt)

    stats = world.rsu.verifier.stats
    rejected = sum(n for k, n in stats.items() if k != "accepted") - sum(
        n for k, n in rejected_before.items() if k != "accepted"
    )
    return RunResult(
        scenario=scenario,
        seed=seed,
        ev_travel_s=(passed_at - t_start) if passed_at is not None else horizon_s,
        ev_cleared=passed_at is not None,
        ev_stops=stops,
        ev_stopped_s=stopped_s,
        civilian_delay_vehs=civ_delay,
        safety_ok=monitor.ok,
        rejected=rejected,
        timeline=timeline,
    )


def monte_carlo(runs: int = 200, seed0: int = 1, scenarios=SCENARIOS) -> dict[str, list[RunResult]]:
    out: dict[str, list[RunResult]] = {s: [] for s in scenarios}
    for i in range(runs):
        for s in scenarios:
            out[s].append(run_once(s, seed0 + i))
    return out


def summary_table(results: dict[str, list[RunResult]]) -> list[dict]:
    rows = []
    for s, rs in results.items():
        t = [r.ev_travel_s for r in rs]
        rows.append(
            {
                "scenario": s,
                "runs": len(rs),
                "ev_travel_mean_s": statistics.fmean(t),
                "ev_travel_p95_s": sorted(t)[int(0.95 * (len(t) - 1))],
                "ev_travel_max_s": max(t),
                "ev_stops_mean": statistics.fmean(r.ev_stops for r in rs),
                "ev_no_stop_share": sum(r.ev_stops == 0 for r in rs) / len(rs),
                "ev_not_cleared_share": sum(not r.ev_cleared for r in rs) / len(rs),
                "civ_delay_mean_vehs": statistics.fmean(r.civilian_delay_vehs for r in rs),
                "safety_violations": sum(not r.safety_ok for r in rs),
            }
        )
    return rows

