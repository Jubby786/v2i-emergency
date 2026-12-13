import random

import pytest

from v2i_preempt.controller import (
    ActiveRequest,
    Interval,
    Light,
    Mode,
    SafetyMonitor,
    SignalController,
)
from v2i_preempt.messages import Approach
from v2i_preempt.simulation import SCENARIOS, run_once

DT = 0.1


def run(ctl, mon, seconds):
    for _ in range(int(round(seconds / DT))):
        mon.observe(ctl.now, ctl.lights(), DT)
        ctl.step(DT)


def req(ctl, approach, rid="r1", vid="AMB-1", role="ambulance", ttl=5.0, eta=10.0):
    return ActiveRequest(rid, vid, role, approach, ctl.now + eta, ctl.now, ctl.now + ttl)


def test_normal_cycle_is_safe():
    ctl = SignalController()
    mon = SafetyMonitor(ctl.timing)
    run(ctl, mon, 600)
    assert mon.ok, mon.violations[:3]


def test_preemption_respects_min_green_and_clearance():
    ctl = SignalController()
    mon = SafetyMonitor(ctl.timing)
    run(ctl, mon, 1.0)                     # NS green for just 1 s
    ctl.submit(req(ctl, Approach.E))
    assert ctl.mode is Mode.TRANSITION
    t0 = ctl.now
    while ctl.lights()["EW"] is not Light.GREEN:
        mon.observe(ctl.now, ctl.lights(), DT)
        ctl.step(DT)
    tm = ctl.timing
    # green NS (>= min_green) + yellow + all-red have to elapse first
    assert ctl.now - t0 >= tm.min_green_s - 1.0 + tm.yellow_s + tm.all_red_s - 1e-6
    assert mon.ok, mon.violations


def test_hold_and_release():
    ctl = SignalController()
    mon = SafetyMonitor(ctl.timing)
    ctl.submit(req(ctl, Approach.N, ttl=100, eta=40))
    run(ctl, mon, 45)                      # well past the normal 30 s green
    assert ctl.phase == "NS" and ctl.interval is Interval.GREEN
    assert ctl.mode is Mode.HOLD
    assert ctl.cancel("r1", "AMB-1")
    run(ctl, mon, 10)
    assert ctl.phase == "EW"               # starved direction is served next
    assert mon.ok


def test_request_expires_without_refresh():
    ctl = SignalController()
    mon = SafetyMonitor(ctl.timing)
    ctl.submit(req(ctl, Approach.N, ttl=5))
    run(ctl, mon, 6)
    assert not ctl.requests
    assert ctl.mode is Mode.NORMAL


def test_starvation_guard_limits_hold():
    ctl = SignalController()
    mon = SafetyMonitor(ctl.timing)
    ew_green = 0.0
    for i in range(int(200 / DT)):
        if i % 10 == 0:                    # abuser refreshes the request every second
            ctl.submit(req(ctl, Approach.N, ttl=5))
        mon.observe(ctl.now, ctl.lights(), DT)
        ctl.step(DT)
        if ctl.lights()["EW"] is Light.GREEN:
            ew_green += DT
    assert ew_green > 10.0                 # the cross street is still served
    assert mon.ok


def test_higher_priority_wins():
    ctl = SignalController()
    ctl.submit(req(ctl, Approach.E, rid="p", vid="POL-1", role="police", eta=5))
    ctl.submit(req(ctl, Approach.N, rid="f", vid="FIRE-1", role="fire", eta=20))
    assert ctl._target().request_id == "f"


def test_randomised_requests_never_violate_safety():
    """Property-style test: random request storms on random approaches."""
    rnd = random.Random(42)
    ctl = SignalController()
    mon = SafetyMonitor(ctl.timing)
    for i in range(int(1500 / DT)):
        if rnd.random() < 0.05:
            a = rnd.choice(list(Approach))
            ctl.submit(req(ctl, a, rid=f"r{rnd.randint(0, 5)}", vid=f"V{rnd.randint(0, 5)}",
                           role=rnd.choice(["fire", "ambulance", "police"]),
                           ttl=rnd.uniform(1, 30), eta=rnd.uniform(0, 40)))
        if rnd.random() < 0.01 and ctl.requests:
            r = rnd.choice(list(ctl.requests.values()))
            ctl.cancel(r.request_id, r.vehicle_id)
        mon.observe(ctl.now, ctl.lights(), DT)
        ctl.step(DT)
    assert mon.ok, mon.violations[:3]


def test_monitor_detects_violation():
    """The monitor itself must catch a broken controller."""
    ctl = SignalController()
    mon = SafetyMonitor(ctl.timing)
    run(ctl, mon, 2)
    ctl.phase = "EW"                       # illegal jump NS green -> EW green
    run(ctl, mon, 1)
    assert not mon.ok


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_simulation_scenarios_safe(scenario):
    for seed in range(5):
        r = run_once(scenario, seed)
        assert r.safety_ok
        if scenario != "naive_attack":     # an unprotected RSU may block the EV
            assert r.ev_cleared


def test_secure_preemption_beats_baseline_on_average():
    base = [run_once("baseline", s).ev_travel_s for s in range(20)]
    sec = [run_once("secure", s).ev_travel_s for s in range(20)]
    assert sum(sec) < sum(base)
    assert max(sec) <= 45.0                # never stuck at a red light
