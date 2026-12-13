"""Traffic signal controller with safe emergency-vehicle preemption.

A two-phase intersection: phase NS (approaches N and S) and phase EW
(approaches E and W). These phases conflict and must never show green
(or yellow) at the same time.

Every phase change goes through GREEN -> YELLOW -> ALL_RED -> GREEN(next).
Preemption NEVER skips these intervals - it only:

  * shortens the current green, but not below ``min_green_s``
    (pedestrians and vehicles already in the intersection must clear it);
  * chooses which phase comes next (the one serving the emergency vehicle);
  * holds that green while the request is active.

Additional safety measures:

  * every request has a lifetime; without fresh messages it expires;
  * the total hold of one phase is capped (``max_hold_s``); after that the
    conflicting direction gets a full normal green (cooldown). This limits
    damage from a stolen but still valid key (anti-starvation guard);
  * after preemption the controller returns to the normal cycle, serving the
    starved direction first.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .messages import Approach

PHASE_OF = {Approach.N: "NS", Approach.S: "NS", Approach.E: "EW", Approach.W: "EW"}
PHASES = ("NS", "EW")

ROLE_PRIORITY = {"fire": 3, "ambulance": 3, "police": 2}


class Interval(str, Enum):
    GREEN = "green"
    YELLOW = "yellow"
    ALL_RED = "all_red"


class Light(str, Enum):
    GREEN = "G"
    YELLOW = "Y"
    RED = "R"


class Mode(str, Enum):
    NORMAL = "normal"
    TRANSITION = "transition"   # clearing conflicting phases to serve the EV
    HOLD = "hold"               # holding green for the EV
    COOLDOWN = "cooldown"       # preemption temporarily suppressed (starvation guard)


@dataclass(frozen=True)
class TimingPlan:
    green_s: dict = field(default_factory=lambda: {"NS": 30.0, "EW": 25.0})
    yellow_s: float = 3.0
    all_red_s: float = 2.0
    min_green_s: float = 7.0
    request_hold_margin_s: float = 10.0   # how long a request stays alive after ETA
    request_ttl_s: float = 5.0            # request expires without refresh messages
    max_hold_s: float = 60.0              # max continuous hold of one phase

    @property
    def cycle_s(self) -> float:
        return sum(self.green_s.values()) + 2 * (self.yellow_s + self.all_red_s)


@dataclass
class ActiveRequest:
    request_id: str
    vehicle_id: str
    role: str
    approach: Approach
    eta_at: float          # absolute expected arrival time
    received_at: float
    expires_at: float

    @property
    def phase(self) -> str:
        return PHASE_OF[self.approach]

    @property
    def priority(self) -> int:
        return ROLE_PRIORITY.get(self.role, 1)


@dataclass
class SignalController:
    timing: TimingPlan = field(default_factory=TimingPlan)
    phase: str = "NS"
    interval: Interval = Interval.GREEN
    t_in_interval: float = 0.0
    now: float = 0.0

    requests: dict[str, ActiveRequest] = field(default_factory=dict)
    hold_started_at: float | None = None
    cooldown_until: float = -1.0
    events: list[tuple[float, str]] = field(default_factory=list)

    # --- request API (called by the RSU only after verification) ---------
    def submit(self, req: ActiveRequest) -> str:
        existing = self.requests.get(req.request_id)
        if existing is not None and existing.vehicle_id != req.vehicle_id:
            return "rejected"      # someone else's request_id - ignore
        self.requests[req.request_id] = req
        if existing is None:
            self._log(f"request {req.request_id} from {req.vehicle_id} ({req.role}, {req.approach.value})")
        target = self._target()
        return "granted" if target is not None and target.request_id == req.request_id else "queued"

    def cancel(self, request_id: str, vehicle_id: str) -> bool:
        r = self.requests.get(request_id)
        if r is None or r.vehicle_id != vehicle_id:
            return False           # only the owner of a request may cancel it
        del self.requests[request_id]
        self._log(f"request {request_id} cancelled by vehicle")
        return True

    # --- state -----------------------------------------------------------
    def lights(self) -> dict[str, Light]:
        out = {}
        for p in PHASES:
            if p != self.phase or self.interval is Interval.ALL_RED:
                out[p] = Light.RED
            elif self.interval is Interval.GREEN:
                out[p] = Light.GREEN
            else:
                out[p] = Light.YELLOW
        return out

    def light_for(self, approach: Approach) -> Light:
        return self.lights()[PHASE_OF[approach]]

    @property
    def mode(self) -> Mode:
        if self.now < self.cooldown_until:
            return Mode.COOLDOWN
        t = self._target()
        if t is None:
            return Mode.NORMAL
        if t.phase == self.phase and self.interval is Interval.GREEN:
            return Mode.HOLD
        return Mode.TRANSITION

    # --- simulation step -------------------------------------------------
    def step(self, dt: float) -> None:
        self.now += dt
        self.t_in_interval += dt
        self._expire_requests()
        tm = self.timing
        target = self._target()

        if self.interval is Interval.GREEN:
            if target is not None and target.phase == self.phase:
                # Hold green for the emergency vehicle, with the starvation guard
                if self.hold_started_at is None:
                    self.hold_started_at = self.now
                    self._log(f"HOLD green {self.phase} for {target.vehicle_id}")
                elif self.now - self.hold_started_at >= tm.max_hold_s:
                    # the starved phase gets a full clearance + normal green
                    other = self._other(self.phase)
                    cooldown = tm.yellow_s + tm.all_red_s + tm.green_s[other]
                    self._log(f"max hold {tm.max_hold_s:.0f}s reached -> serve {other} "
                              f"for {cooldown:.0f}s (cooldown)")
                    self.cooldown_until = self.now + cooldown
                    self.hold_started_at = None
                    self._begin(Interval.YELLOW)
            elif target is not None:
                # Need the other phase: truncate green, but not below min_green
                if self.t_in_interval >= tm.min_green_s:
                    self._log(f"PREEMPT: ending {self.phase} early for {target.vehicle_id}")
                    self._begin(Interval.YELLOW)
            elif self.t_in_interval >= tm.green_s[self.phase]:
                self._begin(Interval.YELLOW)
            if self.interval is not Interval.GREEN:
                self.hold_started_at = None

        elif self.interval is Interval.YELLOW:
            if self.t_in_interval >= tm.yellow_s:
                self._begin(Interval.ALL_RED)

        elif self.interval is Interval.ALL_RED:
            if self.t_in_interval >= tm.all_red_s:
                target = self._target()
                if target is not None:
                    nxt = target.phase
                else:
                    nxt = self._other(self.phase)
                self.phase = nxt
                self._begin(Interval.GREEN)

    # --- internals -------------------------------------------------------
    def _target(self) -> ActiveRequest | None:
        if self.now < self.cooldown_until or not self.requests:
            return None
        return min(
            self.requests.values(),
            key=lambda r: (-r.priority, r.eta_at, r.received_at),
        )

    def _expire_requests(self) -> None:
        for rid in [rid for rid, r in self.requests.items() if r.expires_at <= self.now]:
            self._log(f"request {rid} expired")
            del self.requests[rid]

    def _begin(self, interval: Interval) -> None:
        self.interval = interval
        self.t_in_interval = 0.0

    @staticmethod
    def _other(phase: str) -> str:
        return "EW" if phase == "NS" else "NS"

    def _log(self, text: str) -> None:
        self.events.append((round(self.now, 2), text))


class SafetyMonitor:
    """Independent observer of the signal outputs (a "conflict monitor").

    It does not look inside the controller - only at the lights, as a hardware
    conflict monitor (MMU) would. It checks the invariants:

      I1. conflicting phases are never non-red at the same time;
      I2. green lasts at least min_green;
      I3. green -> red only through yellow of at least yellow_s;
      I4. between the end of one phase and green of the other - all-red of at
          least all_red_s.
    """

    def __init__(self, timing: TimingPlan, eps: float = 1e-6):
        self.t = timing
        self.eps = eps
        self.violations: list[tuple[float, str]] = []
        self._prev: dict[str, Light] | None = None
        self._since: dict[str, float] = {}
        self._last_non_red_end: dict[str, float] = {}

    def observe(self, now: float, lights: dict[str, Light], dt: float) -> None:
        nr = [p for p, l in lights.items() if l is not Light.RED]
        if len(nr) > 1:
            self.violations.append((now, f"I1 conflict: {nr} non-red simultaneously"))
        if self._prev is not None:
            for p, l in lights.items():
                prev = self._prev[p]
                if l is prev:
                    continue
                dur = now - self._since.get(p, now)
                if prev is Light.GREEN and l is Light.RED:
                    self.violations.append((now, f"I3 {p}: green->red without yellow"))
                if prev is Light.GREEN and dur + self.eps < self.t.min_green_s:
                    self.violations.append((now, f"I2 {p}: green lasted {dur:.1f}s"))
                if prev is Light.YELLOW and dur + self.eps < self.t.yellow_s:
                    self.violations.append((now, f"I3 {p}: yellow lasted {dur:.1f}s"))
                if prev is Light.YELLOW and l is Light.RED:
                    self._last_non_red_end[p] = now
                if l is Light.GREEN:
                    for q, end in self._last_non_red_end.items():
                        if q != p and now - end + self.eps < self.t.all_red_s:
                            self.violations.append(
                                (now, f"I4 {p}: all-red only {now - end:.1f}s after {q}")
                            )
                self._since[p] = now
        else:
            for p in lights:
                self._since[p] = now - dt
        self._prev = dict(lights)

    @property
    def ok(self) -> bool:
        return not self.violations
