"""Command-line interface.

    python -m v2i_preempt demo          # narrated end-to-end scenario
    python -m v2i_preempt attacks       # run the attack catalogue
    python -m v2i_preempt experiment    # Monte Carlo + benchmark + charts
    python -m v2i_preempt bench         # cryptographic benchmark only
"""

from __future__ import annotations

import argparse
from pathlib import Path

from .attacks import run_all, summarize
from .controller import SafetyMonitor
from .messages import Action, Approach
from .pki import Role
from .world import INTERSECTION_ID, build_world

ROOT = Path(__file__).resolve().parents[2]


def demo() -> None:
    w = build_world()
    ctl = w.controller
    monitor = SafetyMonitor(ctl.timing)
    amb = w.enroll("AMB-07", Role.AMBULANCE)
    print(f"Intersection {INTERSECTION_ID}, cycle {ctl.timing.cycle_s:.0f} s, "
          f"root CA '{w.ca.ca_id}'\n")
    print(f"Ambulance AMB-07 enrolled, certificate {amb.certificate.digest}, "
          f"permissions {amb.certificate.permissions}\n")

    # Put the controller into a state that is bad for the ambulance:
    # E-W has just turned green, the ambulance comes from the north.
    while not (ctl.phase == "EW" and ctl.interval.value == "green"):
        monitor.observe(ctl.now, ctl.lights(), 0.1)
        ctl.step(0.1)
    print(f"t={ctl.now:6.1f}s  E-W is green, ambulance approaching from N (350 m, 60 km/h)")

    dist, v = 350.0, 16.7
    last_light = None
    sent = 0
    for i in range(400):
        now = w.now()
        if i % 10 == 0 and dist > -15:
            raw = amb.build_request(INTERSECTION_ID, Approach.N, max(dist, 0), v, now)
            resp = amb.check_response(w.rsu.handle(raw, now), INTERSECTION_ID)
            sent += 1
            if sent == 1:
                print(f"t={ctl.now:6.1f}s  SRM sent ({len(raw)} B, ECDSA P-256) -> "
                      f"RSU answer: {resp.status.value if resp else 'INVALID'} "
                      f"(answer signature verified by the vehicle)")
        light = ctl.light_for(Approach.N)
        if light != last_light:
            print(f"t={ctl.now:6.1f}s  N-S signal: {light.name:<6} mode={ctl.mode.value:<10} "
                  f"ambulance at {dist:6.1f} m")
            last_light = light
        if light.name != "GREEN" and 0 < dist < v * v / 7 + 5:
            v = max(0.0, v - 3.5 * 0.1)
        else:
            v = min(16.7, v + 2.0 * 0.1)
        dist -= v * 0.1
        if dist <= -15 and sent >= 0:
            raw = amb.build_request(INTERSECTION_ID, Approach.N, 0, v, w.now(), Action.CANCEL)
            resp = amb.check_response(w.rsu.handle(raw, w.now()), INTERSECTION_ID)
            print(f"t={ctl.now:6.1f}s  ambulance cleared the intersection, cancel -> "
                  f"{resp.status.value if resp else 'INVALID'}")
            break
        monitor.observe(ctl.now, ctl.lights(), 0.1)
        ctl.step(0.1)

    for _ in range(300):
        monitor.observe(ctl.now, ctl.lights(), 0.1)
        ctl.step(0.1)
    print(f"t={ctl.now:6.1f}s  controller back to mode={ctl.mode.value}\n")
    print("Controller events:")
    for t, e in ctl.events:
        print(f"  {t:7.1f}s  {e}")
    print(f"\nSafety monitor: {'no violations' if monitor.ok else monitor.violations}")
    print(f"Audit log: {len(w.rsu.audit.entries)} records, "
          f"hash chain {'intact' if w.rsu.audit.verify_chain() else 'BROKEN'}")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="v2i_preempt", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo")
    sub.add_parser("attacks")
    ex = sub.add_parser("experiment")
    ex.add_argument("--runs", type=int, default=200)
    ex.add_argument("--out", type=Path, default=ROOT)
    sub.add_parser("bench")
    args = ap.parse_args(argv)

    if args.cmd == "demo":
        demo()
    elif args.cmd == "attacks":
        print(summarize(run_all()))
    elif args.cmd == "experiment":
        from .experiments import run_experiments
        print(run_experiments(args.out, runs=args.runs))
    elif args.cmd == "bench":
        from .experiments import crypto_benchmark
        for b in crypto_benchmark():
            print(f"{b['ms']:10.3f}  {b['operation']}")


if __name__ == "__main__":
    main()
