# Secure V2I Emergency Vehicle Signal Preemption

**Development of a secure emergency vehicle signal preemption system based on V2I (Vehicle-to-Infrastructure) communication**

Diploma project · Astana IT University · Smart Technologies

| | |
|---|---|
| Authors | **Magzhan Turganbay**, **Alibek Niyaz** |
| Supervisor | _TBD_ |
| Status | Pre-defense 1 — 24 December 2026 |

---

## The idea in one paragraph

An ambulance, fire engine or police car approaches a signalised intersection. Its on-board unit (OBU) sends a **digitally signed priority request** over a V2X channel. The roadside unit (RSU) at the intersection **verifies the sender's certificate, its role and permissions, the message signature, freshness, uniqueness and physical plausibility**. Only then does it ask the signal controller to give green to the vehicle's approach — **safely**: never cutting a green below its minimum, always passing through yellow and all-red clearance. A forged, replayed, modified or out-of-place request is rejected, and the intersection simply continues its normal cycle.

Priority is not a button on a dispatcher's console and not an open radio command anyone can imitate: it is granted only to a cryptographically authenticated emergency vehicle.

```mermaid
sequenceDiagram
    participant EV as Ambulance OBU
    participant RSU as Roadside unit
    participant TSC as Signal controller
    EV->>RSU: SRM (request priority) + certificate + ECDSA signature
    RSU->>RSU: 10 security checks (PKI, signature, freshness, replay, plausibility, rate)
    RSU->>TSC: verified request
    TSC->>TSC: min green -> yellow -> all-red -> green for EV
    RSU-->>EV: SSM "granted" (signed by RSU)
    EV->>RSU: SRM cancel (after clearing the intersection)
    TSC->>TSC: return to normal cycle, serve starved approach first
```

## Key results (prototype, simulation)

| Metric | No V2I | Secure V2I | Unprotected V2I + attacker | Secure V2I + attacker |
|---|---|---|---|---|
| EV travel time, mean (615 m) | 51.3 s | **37.9 s** | 90.2 s | **37.9 s** |
| EV travel time, 95th percentile | 72.2 s | **41.3 s** | 125.0 s | **41.3 s** |
| Runs where EV never stopped | 27 % | **82 %** | 19 % | **82 %** |
| Signal safety violations | 0 | 0 | 0 | 0 |

300 Monte Carlo runs per scenario. Full table: [`results/summary.md`](results/summary.md).

* **−26 %** mean and **−43 %** 95th-percentile travel time for the emergency vehicle.
* Without authentication, an attacker posing as a "fire engine" on the cross street makes the ambulance **slower than with no V2I at all** (90 s vs 51 s). With our protection the attack has **zero effect**.
* **18/18** attack scenarios (spoofing, replay, tampering, privilege escalation, insider misuse, DoS) are blocked — see [`docs/03_threat_model.md`](docs/03_threat_model.md).
* Verification costs ≈ **0.13 ms** per message (warm certificate cache, Python) — far below the 100 ms budget of a 10 Hz V2X cycle.

![EV travel time](docs/img/ev_travel_time.png)

| Secure preemption | Unprotected system under attack |
|---|---|
| ![](docs/img/timeline_secure.png) | ![](docs/img/timeline_naive_attack.png) |

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

python -m v2i_preempt demo          # narrated end-to-end scenario
python -m v2i_preempt attacks       # attack catalogue: 18 scenarios
python -m v2i_preempt experiment    # Monte Carlo + benchmark + charts -> results/, docs/img/
python -m v2i_preempt bench         # cryptographic cost only
pytest                              # 38 tests
```

Requires Python ≥ 3.10. Only runtime dependency: `cryptography`.

## Repository structure

```
src/v2i_preempt/
  pki.py          Certificate authority, certificates (role, permissions, region, validity), CRL
  messages.py     SRM / SSM messages and the signed envelope (IEEE 1609.2-style SignedData)
  geometry.py     Intersection geometry, approaches, headings
  verifier.py     RSU security pipeline: 10 checks, replay cache, DoS budget, rate limit
  controller.py   Signal controller with safe preemption + independent safety monitor
  rsu.py          RSU (verifier + controller + hash-chained audit log), naive RSU, vehicle OBU
  attacks.py      Attacker model and 18 attack scenarios
  simulation.py   Intersection + traffic + EV simulation, Monte Carlo
  experiments.py  Benchmark, tables and charts
tests/            38 unit, property-style and scenario tests
docs/             Proposal, architecture, threat model, protocol, experiments, pre-defense plan
results/          Generated tables (CSV + Markdown)
```

## Documentation

1. [Project proposal](docs/01_project_proposal.md) — relevance, aim, objectives, novelty, plan, team roles
2. [Architecture](docs/02_architecture.md) — components, sequence, controller state machine
3. [Threat model](docs/03_threat_model.md) — attacker model, STRIDE, mitigations, residual risks
4. [Protocol specification](docs/04_protocol.md) — message format, crypto, verification order
5. [Experiments](docs/05_experiments.md) — methodology, results, limitations
6. [Pre-defense plan](docs/06_predefense.md) — slide outline, talk split, expected questions
7. [References](docs/references.md)

## Scope and honesty statement

This is a **research prototype and simulation**, not certified traffic equipment. Simplifications are listed explicitly in [`docs/05_experiments.md`](docs/05_experiments.md#limitations): a single-level PKI instead of a full SCMS, JSON instead of ASN.1, a two-phase intersection, a simple queue model, and no radio-layer simulation. The roadmap to the final defense addresses the most important of them (SUMO co-simulation, ASN.1 encoding, hardware demo).
