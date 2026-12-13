"""Experiments: Monte Carlo simulation, cryptographic benchmark, charts.

All outputs are written to ``results/`` (tables) and ``docs/img/`` (figures),
so they can be inserted directly into the thesis and the slides.
"""

from __future__ import annotations

import csv
import statistics
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519

from .messages import Approach
from .pki import Role
from .simulation import SCENARIOS, monte_carlo, run_once, summary_table
from .world import INTERSECTION_ID, build_world

LABELS = {
    "baseline": "No V2I (fixed-time)",
    "secure": "Secure V2I preemption",
    "naive_attack": "Unprotected V2I + attacker",
    "secure_attack": "Secure V2I + attacker",
}
# Categorical slots 1-4 of the reference palette (fixed order, never cycled)
COLORS = {
    "baseline": "#257de0",
    "secure": "#f47230",
    "naive_attack": "#00b894",
    "secure_attack": "#f2a600",
}
SIGNAL_COLORS = {"G": "#008a17", "Y": "#f2a600", "R": "#d43b3b"}
TEXT, GRID = "#1f1f1f", "#d9d9d9"


# --- cryptographic benchmark ------------------------------------------------
def crypto_benchmark(n: int = 300) -> list[dict]:
    w = build_world()
    obu = w.enroll("AMB-07", Role.AMBULANCE)
    v = w.rsu.verifier

    def timeit(fn, k=n):
        t = time.perf_counter()
        for _ in range(k):
            fn()
        return (time.perf_counter() - t) / k * 1e3

    now = w.now()
    sample = obu.build_request(INTERSECTION_ID, Approach.N, 300, 15, now)
    sign_ms = timeit(lambda: obu.build_request(INTERSECTION_ID, Approach.N, 300, 15, now))

    pkts = [obu.build_request(INTERSECTION_ID, Approach.N, 300, 15, now) for _ in range(n)]
    it = iter(pkts)
    v._verified_certs.clear()  # noqa: SLF001 - cold-cache measurement
    t = time.perf_counter()
    v.verify(next(it), now)
    cold_ms = (time.perf_counter() - t) * 1e3
    v._per_vehicle.clear()  # noqa: SLF001
    warm = []
    for raw in it:
        v._per_vehicle.clear()  # noqa: SLF001 - measure crypto, not the rate limiter
        v._budget_used = 0      # noqa: SLF001
        t = time.perf_counter()
        v.verify(raw, now)
        warm.append((time.perf_counter() - t) * 1e3)

    ek = ed25519.Ed25519PrivateKey.generate()
    msg = b"x" * 300
    sig = ek.sign(msg)
    ed_sign = timeit(lambda: ek.sign(msg))
    ed_verify = timeit(lambda: ek.public_key().verify(sig, msg))

    return [
        {"operation": "Sign SRM on OBU (ECDSA P-256 + serialization)", "ms": sign_ms},
        {"operation": "Full RSU verification, cold cert cache (2 ECDSA verifies)", "ms": cold_ms},
        {"operation": "Full RSU verification, warm cert cache (median)", "ms": statistics.median(warm)},
        {"operation": "Full RSU verification, warm cert cache (p99)", "ms": sorted(warm)[int(0.99 * (len(warm) - 1))]},
        {"operation": "Reference: Ed25519 sign (300 B)", "ms": ed_sign},
        {"operation": "Reference: Ed25519 verify (300 B)", "ms": ed_verify},
        {"operation": "Secured SRM size on the wire, JSON (bytes)", "ms": float(len(sample))},
    ]


# --- charts -----------------------------------------------------------------
def _style(ax):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(GRID)
    ax.tick_params(colors=TEXT, labelsize=9)
    ax.grid(axis="x", color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)


def plot_travel_times(results, path: Path) -> None:
    import matplotlib.pyplot as plt

    order = list(results)
    fig, ax = plt.subplots(figsize=(8, 3.6), dpi=150)
    data = [[r.ev_travel_s for r in results[s]] for s in order]
    bp = ax.boxplot(
        data, vert=False, widths=0.5, patch_artist=True, showfliers=True,
        medianprops={"color": TEXT, "linewidth": 1.5},
        flierprops={"marker": "o", "markersize": 3, "markeredgewidth": 0, "alpha": 0.5},
    )
    for patch, s in zip(bp["boxes"], order):
        patch.set_facecolor(COLORS[s])
        patch.set_edgecolor("white")
        patch.set_linewidth(2)
    for fl, s in zip(bp["fliers"], order):
        fl.set_markerfacecolor(COLORS[s])
    ax.set_yticks(range(1, len(order) + 1), [LABELS[s] for s in order])
    ax.invert_yaxis()
    for i, d in enumerate(data, 1):
        m = statistics.fmean(d)
        ax.annotate(f"mean {m:.1f} s", (max(d), i), xytext=(6, 0), textcoords="offset points",
                    va="center", fontsize=8, color=TEXT)
    ax.set_xlabel("Emergency vehicle travel time over 615 m, s", color=TEXT, fontsize=9)
    ax.set_title(f"EV travel time through the intersection ({len(data[0])} runs per scenario)",
                 color=TEXT, fontsize=10, loc="left")
    _style(ax)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def plot_civilian_delay(rows, path: Path) -> None:
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(8, 2.8), dpi=150)
    names = [r["scenario"] for r in rows]
    vals = [r["civ_delay_mean_vehs"] / 3600 for r in rows]
    ax.barh(range(len(rows)), vals, color=[COLORS[n] for n in names], height=0.55,
            edgecolor="white", linewidth=2)
    for i, val in enumerate(vals):
        ax.annotate(f"{val:.2f} veh·h", (val, i), xytext=(4, 0), textcoords="offset points",
                    va="center", fontsize=8, color=TEXT)
    ax.set_yticks(range(len(rows)), [LABELS[n] for n in names])
    ax.invert_yaxis()
    ax.set_xlabel("Total queue delay of civilian traffic in a 180 s window, vehicle-hours",
                  color=TEXT, fontsize=9)
    ax.set_title("Cost of preemption for other road users (mean)", color=TEXT, fontsize=10, loc="left")
    _style(ax)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def plot_timeline(scenario: str, seed: int, path: Path) -> None:
    import matplotlib.pyplot as plt

    r = run_once(scenario, seed, record=True)
    tl = r.timeline
    t = [p[0] for p in tl]
    fig, (ax1, ax2) = plt.subplots(
        2, 1, figsize=(8, 4.2), dpi=150, sharex=True, gridspec_kw={"height_ratios": [3, 1.1]}
    )
    d = [p[1] for p in tl]
    passed = [p[0] for p in tl if p[1] is None]
    end = min((passed[0] + 25) if passed else t[-1], t[-1])
    ax1.plot(t, d, color=COLORS[scenario], linewidth=2)
    ax1.axhline(0, color=TEXT, linewidth=0.8, linestyle="--")
    ax1.annotate("stop line", (end, 0), xytext=(-4, 4), textcoords="offset points",
                 ha="right", fontsize=8, color=TEXT)
    if scenario != "baseline":
        ax1.axhline(450, color="#9c9c9c", linewidth=0.8, linestyle=":")
        ax1.annotate("V2I radio range (450 m)", (end, 450), xytext=(-4, 4),
                     textcoords="offset points", ha="right", fontsize=8, color=TEXT)
    ax1.set_ylabel("Distance to stop line, m", color=TEXT, fontsize=9)
    ax1.set_title(
        f"{LABELS[scenario]}: travel {r.ev_travel_s:.1f} s, stops {r.ev_stops}, "
        f"stopped {r.ev_stopped_s:.1f} s", color=TEXT, fontsize=10, loc="left")
    _style(ax1)
    ax1.grid(axis="y", color=GRID, linewidth=0.6)

    for row, key in ((1, 2), (0, 3)):
        start = 0
        for i in range(1, len(tl) + 1):
            if i == len(tl) or tl[i][key] != tl[start][key]:
                ax2.broken_barh([(t[start], t[i - 1] - t[start] + 0.1)], (row + 0.1, 0.8),
                                color=SIGNAL_COLORS[tl[start][key]])
                start = i
    ax2.set_yticks([1.5, 0.5], ["N-S (EV)", "E-W"])
    ax2.set_ylim(0, 2)
    ax2.set_xlabel("Time since EV appeared, s", color=TEXT, fontsize=9)
    ax2.set_xlim(0, end)
    _style(ax2)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


# --- entry point --------------------------------------------------------------
def run_experiments(root: Path, runs: int = 200, timeline_seed: int = 1) -> str:
    img = root / "docs" / "img"
    res = root / "results"
    img.mkdir(parents=True, exist_ok=True)
    res.mkdir(parents=True, exist_ok=True)

    t = time.time()
    results = monte_carlo(runs)
    rows = summary_table(results)
    with open(res / "monte_carlo_summary.csv", "w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=list(rows[0]))
        wr.writeheader()
        wr.writerows(rows)
    with open(res / "monte_carlo_runs.csv", "w", newline="") as f:
        wr = csv.writer(f)
        wr.writerow(["scenario", "seed", "ev_travel_s", "ev_stops", "ev_stopped_s",
                     "civilian_delay_vehs", "safety_ok", "rejected_packets"])
        for s, rs in results.items():
            for r in rs:
                wr.writerow([s, r.seed, f"{r.ev_travel_s:.2f}", r.ev_stops, f"{r.ev_stopped_s:.2f}",
                             f"{r.civilian_delay_vehs:.1f}", r.safety_ok, r.rejected])
    sim_s = time.time() - t

    bench = crypto_benchmark()
    with open(res / "crypto_benchmark.csv", "w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=["operation", "ms"])
        wr.writeheader()
        wr.writerows(bench)

    plot_travel_times(results, img / "ev_travel_time.png")
    plot_civilian_delay(rows, img / "civilian_delay.png")
    for s in SCENARIOS:
        plot_timeline(s, timeline_seed, img / f"timeline_{s}.png")

    base = next(r for r in rows if r["scenario"] == "baseline")
    sec = next(r for r in rows if r["scenario"] == "secure")
    lines = [
        "# Experiment results",
        "",
        f"Monte Carlo: {runs} runs per scenario, random cycle offset and Poisson arrivals "
        f"(computed in {sim_s:.0f} s). Generated by `python -m v2i_preempt experiment`.",
        "",
        "| Scenario | EV travel mean, s | p95, s | max, s | stops (mean) | runs without stop | EV not cleared in 180 s | civilian delay, veh·h | safety violations |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {LABELS[r['scenario']]} | {r['ev_travel_mean_s']:.1f} | {r['ev_travel_p95_s']:.1f} | "
            f"{r['ev_travel_max_s']:.1f} | {r['ev_stops_mean']:.2f} | {r['ev_no_stop_share']:.0%} | "
            f"{r['ev_not_cleared_share']:.0%} | "
            f"{r['civ_delay_mean_vehs'] / 3600:.2f} | {r['safety_violations']} |"
        )
    red = 1 - sec["ev_travel_mean_s"] / base["ev_travel_mean_s"]
    lines += [
        "",
        f"Mean EV travel time reduction with secure preemption: **{red:.0%}** "
        f"({base['ev_travel_mean_s']:.1f} s -> {sec['ev_travel_mean_s']:.1f} s).",
        "",
        "## Cryptographic cost (Python `cryptography`, single CPU core of the dev machine)",
        "",
        "| Operation | Value |",
        "|---|---|",
    ]
    for b in bench:
        unit = "bytes" if "bytes" in b["operation"] else "ms"
        val = f"{b['ms']:.0f}" if unit == "bytes" else f"{b['ms']:.3f}"
        lines.append(f"| {b['operation']} | {val} {unit if unit == 'ms' else ''} |")
    lines += [
        "",
        "Numbers depend on hardware; production OBU/RSU use hardware security modules",
        "with ECDSA accelerators. The point is the order of magnitude: verification",
        "takes well under the 100 ms budget of a 10 Hz V2X message cycle.",
    ]
    text = "\n".join(lines) + "\n"
    (res / "summary.md").write_text(text)
    return text
