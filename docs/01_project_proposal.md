# 1. Project Proposal

**Title:** Development of a secure emergency vehicle signal preemption system based on V2I (Vehicle-to-Infrastructure) communication

**Authors:** Magzhan Turganbay, Alibek Niyaz · Astana IT University · Smart Technologies
**Supervisor:** _TBD_

---

## 1.1 Relevance

Every second matters for an ambulance or a fire engine, and signalised intersections are where emergency vehicles lose the most time: they either wait at red or cross against it, which is one of the most dangerous manoeuvres in urban driving. Kazakhstan's traffic rules give vehicles with special light and sound signals the right of way, and the list of services whose vehicles carry such signals is set in law (Government Decree No. 1196 of 13 November 2014, see [references](references.md)). In practice, though, a siren does not change the signal plan. The intersection does not know an ambulance is coming.

Emergency vehicle preemption (EVP) solves this by letting the vehicle ask the signal controller for green in advance. Older EVP systems used optical or acoustic emitters, or open radio commands. Their weakness is well known: **anyone who can imitate the signal can control the lights**. Connected-vehicle (V2X) technology turns preemption into a networked service. The US standard SAE J2945/B, issued in November 2025, specifies the over-the-air interface for traffic signal priority and preemption with the SAE J2735 Signal Request / Signal Status Messages. That also turns it into a **cyber-attack surface**. A forged request can:

* stop an intersection on demand (traffic disruption, "green-wave" abuse by private cars);
* give green to the **wrong** approach exactly when a real emergency vehicle is coming (the prototype shows this makes the ambulance slower than with no system at all);
* be used for large-scale disruption when replayed across many intersections.

Smart-city programmes in Kazakhstan, including intelligent transport systems in Astana and Almaty, make this a practical question: if V2I preemption is deployed, it must be secure by design.

> **TODO before pre-defense:** add 2–3 official figures (e.g. road accident statistics from the Bureau of National Statistics / Ministry of Internal Affairs, ambulance response-time standards from the Ministry of Health) **with citations**. Do not use numbers without a source.

## 1.2 Problem statement

How can an intersection grant signal priority **only** to authentic, authorised emergency vehicles, at the right time and on the right approach, **without compromising traffic signal safety**, and how much does this improve emergency vehicle travel time compared with no preemption and with an unprotected preemption channel?

## 1.3 Aim

To design, implement and evaluate a prototype of a V2I emergency-vehicle signal preemption system in which priority is granted through a protected channel with cryptographic authentication of each message, protecting the signal controller from unauthorised phase control.

## 1.4 Objectives

1. Analyse existing preemption approaches and V2X standards (SAE J2735 / J2945/B, IEEE 1609.2, ETSI ITS security, C-V2X) and their security weaknesses.
2. Build a threat model of the preemption channel (attacker model, STRIDE, assets, risks).
3. Design the protocol: message format, PKI with roles / permissions / regions, signature scheme, replay protection, plausibility checks, DoS resistance.
4. Design a signal controller that executes preemption **safely** (minimum green, yellow, all-red, timeouts, anti-starvation) and an independent safety monitor.
5. Implement the prototype (OBU, RSU, controller, PKI) and an attack test-bench.
6. Evaluate effectiveness (EV travel time, stops, impact on other traffic), security (blocked attacks) and cost (verification latency, message size).
7. _(Final stage)_ Validate in a microscopic traffic simulator (SUMO) on a real Astana intersection, and demonstrate on hardware (Raspberry Pi as RSU/OBU).

## 1.5 Object and subject of research

* **Object:** traffic signal control at urban signalised intersections with emergency vehicle priority.
* **Subject:** methods and algorithms for secure V2I preemption: message authentication, authorisation, and safe execution of phase changes.

## 1.6 Hypothesis

Cryptographic authentication with certificate-based authorisation, combined with physical plausibility checks and a safety-constrained controller, allows preemption to keep its benefit for emergency vehicles while making spoofing, replay and tampering attacks ineffective, at a computational cost that fits the V2X message cycle.

## 1.7 Novelty and practical significance

* An **end-to-end design** that connects the security layer (PKI, signatures, freshness, replay, plausibility, DoS budget) with the **safety layer** of the signal controller (minimum green, clearance intervals, request lifetimes, anti-starvation guard, independent conflict monitor), evaluated together in one test-bench.
  _(To be positioned against the literature review in Stage 2: state precisely which existing works cover which part.)_
* **Quantitative evidence** that an unprotected preemption channel is worse than no preemption under attack, and that the protected one removes this risk entirely in the modelled attacks.
* A reproducible, open test-bench (18 attack scenarios, Monte Carlo simulation) that can be reused for other priority services (public transport priority).
* Adaptation to the Kazakhstan context: role model based on the legally defined operational services, regional certificates (KZ-AST, KZ-ALA, …).

## 1.8 Methods

System analysis, threat modelling (STRIDE), applied cryptography (ECDSA P-256 / SHA-256, PKI), finite-state-machine design, discrete-time simulation, Monte Carlo experiments, property-based testing.

## 1.9 Expected results

* Protocol and architecture specification.
* Working software prototype with tests (done for pre-defense 1).
* Experimental evaluation: effectiveness, security, performance.
* _(Final)_ SUMO-based validation on a real intersection, hardware demo, recommendations for deployment in Kazakhstan.

## 1.10 Team roles (proposal — adjust as you agree)

| Area | Magzhan Turganbay | Alibek Niyaz |
|---|---|---|
| Security | PKI, protocol, verifier, threat model | review |
| Traffic | review | controller, safety monitor, simulation |
| Experiments | attack test-bench, crypto benchmark | Monte Carlo, SUMO integration |
| Thesis chapters | Ch. 2 (threats), Ch. 3 (protocol) | Ch. 4 (controller), Ch. 5 (evaluation) |
| Shared | Ch. 1 (literature review), conclusion, slides | |

## 1.11 Work plan

| Stage | Content | Status |
|---|---|---|
| Pre-defense 1 (24 Dec 2026) | Topic, problem, aim/objectives, threat model, architecture, working prototype, first results | ✅ prototype ready |
| Stage 2 | Literature review chapter (peer-reviewed sources), SUMO co-simulation via TraCI on a real Astana intersection | planned |
| Stage 3 | ASN.1 (UPER) encoding, multi-level PKI with pseudonym-free emergency certificates, CRL distribution | planned |
| Stage 4 | Hardware demo: 2× Raspberry Pi (OBU + RSU) over Wi-Fi/UDP, LED signal head | planned |
| Final defense (date per university schedule) | Full thesis text, results, demo | — |
