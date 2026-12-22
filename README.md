# Secure Emergency Vehicle Priority System Based on V2I Communication

Diploma project · Astana IT University · Smart Technologies

| | |
|---|---|
| Authors | **Magzhan Turganbay** (ST-2404), **Niyaz Alibek** (ST-2403) |
| Supervisor | **Alisher Batkuldin** |
| Status | Pre-defense 1, 24 December 2026 |

An ambulance asks a traffic light for green over a V2I radio link. The junction counts the waiting cars, works out when it has to switch, and obeys only signed, fresh messages from registered emergency vehicles. A forged, replayed or changed request is refused, and the lights keep their normal cycle.

## Try it

Download the repository (**Code → Download ZIP**), unzip it and open these files in Chrome. No internet or installation is needed.

- [`web/app.html`](web/app.html): the app, with a dispatcher console and a driver screen for three junctions
- [`web/index.html`](web/index.html): the demo page, with four scenarios and the measured results

## How it works

```mermaid
sequenceDiagram
    participant EV as Ambulance
    participant RSU as Roadside unit
    participant TL as Traffic light
    EV->>RSU: Priority request + certificate + signature
    RSU->>RSU: 9 security checks
    RSU->>RSU: Count waiting cars, choose the moment to switch
    RSU->>TL: Verified request
    TL->>TL: Minimum green, yellow, all-red, green for the ambulance
    TL->>TL: Back to the normal cycle after it has passed
```

## Results

Simulation, heavy traffic, average of 300 runs per case. Every case gets the same traffic and the same ambulance.

| Case | Ambulance travel time | Runs where it had to stop |
|---|---|---|
| No V2I | 59.4 s | 72 % |
| Priority without counting cars | 44.0 s | 24 % |
| **Our system** | **38.5 s** | **0 %** |
| Our system under attack | 38.5 s | 0 % |
| Priority without security checks, under attack | 106.8 s | 94 % |

- The delay of other cars grows from 23.7 s to 24.3 s on average.
- All 15 attack types in the catalogue are refused.
- There were no collisions and no conflicting greens in any run.

All figures, including light and normal traffic, are in [`web/results.json`](web/results.json).

## Repository

| Path | What it is |
|---|---|
| [`web/`](web) | **Current version**: app, demo page, simulation engine, experiments, tests |
| `src/v2i_preempt/`, `tests/` | First prototype in Python |
| [`results/`](results) | Results of the first prototype |
| [`docs/`](docs) | Proposal, architecture, threat model, protocol, experiments and references written for the first prototype |

Run the tests and experiments of the current version (Node.js 20 or newer, no packages):

```bash
cd web
node --test tests/sim.test.mjs
node experiments/run.mjs 300
node build.mjs
```

## First prototype (Python)

The first prototype checked the security part and used a simpler queue model and different simulation settings. Its figures are therefore **not comparable** with the table above: 51.3 s without V2I, 37.9 s with secure V2I, and 18 of 18 attack scenarios blocked. The full table is in [`results/summary.md`](results/summary.md).

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
python -m v2i_preempt demo
python -m v2i_preempt attacks
pytest
```

## Limits

This is a research prototype and simulation, not certified traffic equipment. Roads have one lane each way, with no turning and no pedestrians, and the radio link is simulated. Next steps are a server, ESP32 hardware and wider testing in SUMO.
