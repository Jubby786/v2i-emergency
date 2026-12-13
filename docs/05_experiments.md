# 5. Experiments

Reproduce everything with:

```bash
python -m v2i_preempt experiment --runs 300
```

Outputs: `results/summary.md`, `results/monte_carlo_summary.csv`, `results/monte_carlo_runs.csv`, `results/crypto_benchmark.csv`, figures in `docs/img/`.

## 5.1 Setup

| Parameter | Value |
|---|---|
| Intersection | 2-phase (N–S, E–W), cycle 65 s: green 30 / 25 s, yellow 3 s, all-red 2 s, min green 7 s |
| Civilian demand | Poisson arrivals: N, S 0.14 veh/s (~500 veh/h); E, W 0.11 veh/s (~400 veh/h) |
| Saturation flow | 0.5 veh/s per approach (1 800 veh/h) |
| Emergency vehicle | Ambulance on approach N, starts 600 m before stop line at 60 km/h, accel 2.0 m/s², decel 3.5 m/s² |
| V2I | Request at 1 Hz inside 450 m range, cancel after clearing |
| Randomisation | Warm-up 60 s + random offset in the cycle (uniform), random arrivals; same seed across scenarios (paired comparison) |
| Runs | 300 per scenario, time step 0.1 s, horizon 180 s |
| Attacker | Posing as a "fire engine" on approach E with a self-made CA, sending 1 request / s |

Scenarios:

* **No V2I** — fixed-time plan only.
* **Secure V2I** — this project.
* **Unprotected V2I + attacker** — RSU accepts any well-formed request (no authentication); same controller with all safety constraints.
* **Secure V2I + attacker** — same attacker against this project.

## 5.2 Results

| Scenario | EV travel mean, s | p95, s | max, s | stops (mean) | runs without stop | civilian delay, veh·h | safety violations |
|---|---|---|---|---|---|---|---|
| No V2I | 51.3 | 72.2 | 81.1 | 0.74 | 27 % | 0.42 | 0 |
| Secure V2I | **37.9** | **41.3** | **46.0** | **0.18** | **82 %** | 0.45 | 0 |
| Unprotected V2I + attacker | 90.2 | 125.0 | 180.0 | 0.98 | 19 % | 0.87 | 0 |
| Secure V2I + attacker | **37.9** | **41.3** | **46.0** | **0.18** | **82 %** | 0.45 | 0 |

Free-flow travel time for 615 m at 60 km/h is ≈ 36.8 s, so secure preemption brings the ambulance to within ~1 s of free flow on average.

![](img/ev_travel_time.png)
![](img/civilian_delay.png)

**Observations**

1. **Effectiveness.** Secure preemption cuts the mean EV travel time by 26 % and the 95th percentile by 43 %. The spread nearly disappears: the worst case drops from 81 s to 46 s. Predictability matters as much as the mean for emergency services.
2. **Cost for other traffic.** Civilian delay grows only by ~7 % (0.42 → 0.45 veh·h in the 180 s window). One preemption event per cycle is cheap.
3. **Danger of an unprotected channel.** The attacker does not create unsafe signals (the controller's safety constraints still hold), but takes priority away from the real ambulance. The ambulance becomes **slower than with no system at all** (90 s vs 51 s), and civilian delay doubles. Without the anti-starvation guard, the ambulance could be blocked indefinitely.
4. **Protection works.** With authentication, the attacker's requests are rejected (`unknown_issuer`), and the results are identical to the attack-free case.
5. **Safety.** The independent monitor found 0 violations of I1–I4 in all 1 200 runs plus the property-style test with random request storms.

## 5.3 Cryptographic cost

Python `cryptography` (OpenSSL), one CPU core of a cloud VM:

| Operation | Time |
|---|---|
| Sign SRM on OBU (ECDSA P-256 + serialization) | ~0.05 ms |
| Full RSU verification, cold certificate cache (2 ECDSA verifications) | ~0.3–0.4 ms |
| Full RSU verification, warm cache, median | ~0.13 ms |
| Full RSU verification, warm cache, p99 | ~0.2 ms |
| Reference: Ed25519 verify | ~0.1 ms |
| Message size (JSON) | ~1 020 bytes |

Even in Python the whole pipeline takes well under 1 % of the 100 ms V2X message interval. Exact numbers vary with hardware; re-run `python -m v2i_preempt bench` on your own machine for the thesis.

## 5.4 Limitations

* **Traffic model:** vertical queues, no lane changes; civilian drivers do not pull aside for the siren (conservative for the baseline).
* **Single intersection, two phases.** Left-turn phases, pedestrian push-buttons and coordination with neighbouring intersections are not modelled.
* **No radio simulation:** no packet loss, no channel congestion, no latency distribution.
* **PKI:** one root CA, no intermediate CAs, CRL delivered instantly.
* **Encoding:** JSON instead of ASN.1, so message size is not representative.
* **Benchmark:** Python on a general-purpose CPU, not an automotive HSM.

## 5.5 Plan for the final thesis

1. **SUMO co-simulation (TraCI):** a real Astana intersection from OpenStreetMap, realistic demand, an emergency vehicle class; reuse `verifier.py` and `controller.py` as the external controller.
2. **Packet loss and latency** in the radio channel: sensitivity of the benefit to loss rate.
3. **Sensitivity analysis:** radio range, `max_age_s`, `min_green`, traffic demand.
4. **Corridor scenario:** several consecutive intersections.
5. **ASN.1 UPER encoding** and real message sizes.
6. **Hardware demo:** two Raspberry Pi boards (OBU / RSU) over Wi-Fi UDP, LED signal head, live attack demonstration.
