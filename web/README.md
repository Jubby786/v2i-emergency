# Secure V2I emergency vehicle priority

Diploma project of Magzhan Turganbay and Niyaz Alibek, Astana IT University, Smart Technologies. Supervisor: Alisher Batkuldin.

An ambulance asks a traffic light for green over a V2I radio link. The junction counts the waiting cars, works out when it has to switch, and obeys only signed, fresh messages from registered emergency vehicles.

Open in Chrome, no internet needed:

- `app.html`: the app. Dispatcher console and driver screen, three junctions in a row.
- `index.html`: the demo page with four scenarios and the measured results.

| Path | What it is |
| --- | --- |
| `src/sim.js` | Engine: security, car model, loop counters, signal controller |
| `src/app.html` | App template |
| `src/page.html` | Demo page template |
| `experiments/calibrate.mjs` | Measures how fast a queue is released (2.1 s per car) |
| `experiments/run.mjs` | 300 paired runs per case, attack catalogue, crypto timing; writes `results.json` |
| `tests/sim.test.mjs` | Safety, counting, repeatability and attack tests |
| `build.mjs` | Puts engine and results into `index.html` |

Needs Node.js 20 or newer, no packages:

    node --test tests/sim.test.mjs
    node experiments/run.mjs 300
    node build.mjs

## Decision rule

    cars   = cars counted between the loops + expected arrivals ahead of the ambulance
    need   = time to change the lights + (0.6 s + 2.1 s x cars) + 4 s reserve
    switch when  distance / speed <= need

Limits: one lane each way, no turning, no pedestrians, simulated radio. In the app the three junctions have separate traffic: only the emergency vehicle drives from one to the next, and nothing is stored after the page is closed. Research prototype, not certified equipment.
