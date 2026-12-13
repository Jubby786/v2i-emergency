# 2. Architecture

## 2.1 Components

```mermaid
flowchart LR
    subgraph PKI["PKI operator (back office)"]
        CA["Root CA<br/>KZ-ITS-ROOT-CA"]
        CRL["CRL<br/>(signed)"]
    end
    subgraph EV["Emergency vehicle"]
        OBU["OBU<br/>private key + certificate<br/>(role, permissions, region)"]
    end
    subgraph IX["Intersection AST-0042"]
        RSU["RSU<br/>MessageVerifier<br/>Audit log (hash chain)"]
        TSC["Signal controller<br/>safe preemption FSM"]
        MON["Safety monitor<br/>(conflict monitor)"]
        HEADS["Signal heads"]
    end
    CA -- issues certificates --> OBU
    CA -- issues certificate --> RSU
    CRL -- periodic update --> RSU
    OBU -- "SRM + cert + ECDSA sig (V2X radio)" --> RSU
    RSU -- "SSM signed by RSU" --> OBU
    RSU -- "verified requests only" --> TSC
    TSC --> HEADS
    HEADS -. observed .-> MON
```

| Component | Module | Responsibility |
|---|---|---|
| Root CA | `pki.py` | Issues certificates with role, permissions (`signal-preemption`, `signal-status`), region and validity; publishes a signed CRL |
| OBU | `rsu.py::EmergencyVehicleOBU` | Builds and signs SRMs once per second while inside radio range; sends cancel after clearing; verifies RSU answers |
| RSU | `rsu.py::RoadsideUnit` | Runs the verification pipeline, forwards only verified requests, signs SSM answers, keeps a tamper-evident audit log |
| Verifier | `verifier.py` | 10-step security pipeline (see [protocol](04_protocol.md#45-verification-pipeline)) |
| Signal controller | `controller.py::SignalController` | Two-phase controller, preemption state machine with safety constraints |
| Safety monitor | `controller.py::SafetyMonitor` | Independent observer of signal outputs; checks invariants I1–I4 |

**Trust boundary:** everything that arrives over the radio is untrusted. The signal controller is reachable **only** through the RSU's verified path. If the verification fails for any reason, the request is dropped and the controller runs its normal plan. This is the **fail-safe** default: an attack can at most deny the priority service, never create an unsafe or unauthorised signal state.

## 2.2 Message flow

```mermaid
sequenceDiagram
    autonumber
    participant OBU as Ambulance OBU
    participant RSU as RSU (verifier)
    participant TSC as Signal controller
    Note over OBU: enters 450 m radio range
    loop every 1 s while approaching
        OBU->>RSU: SRM{request, approach N, position, speed, ETA, time, nonce} + cert + sig
        RSU->>RSU: format → freshness → replay → intersection → cert attrs → plausibility → budget → cert sig → msg sig → rate
        alt all checks pass
            RSU->>TSC: submit / refresh request (TTL 5 s)
            RSU-->>OBU: SSM granted|queued (signed)
        else any check fails
            RSU-->>OBU: SSM rejected(reason) (signed)
            Note over TSC: unaffected
        end
    end
    OBU->>RSU: SRM{cancel} + cert + sig
    RSU->>TSC: cancel (only the owner of the request may cancel)
```

## 2.3 Controller state machine

```mermaid
stateDiagram-v2
    [*] --> Normal
    Normal --> Transition: verified request for the other phase
    Normal --> Hold: verified request for the current green phase
    Transition --> Hold: min green → yellow → all-red done,<br/>EV phase is green
    Hold --> Normal: cancel / request expired
    Hold --> Cooldown: hold ≥ max_hold (60 s)
    Cooldown --> Normal: starved phase got full green
    Transition --> Normal: request cancelled / expired
```

Signal intervals inside every mode: `GREEN → YELLOW (3 s) → ALL_RED (2 s) → GREEN(next)`.

Safety rules enforced by the controller and checked independently by the monitor:

| # | Invariant | Why |
|---|---|---|
| I1 | Conflicting phases are never non-red simultaneously | No conflicting movements |
| I2 | Green lasts ≥ `min_green` (7 s) even when preempted | Pedestrians / vehicles that just started must not be trapped |
| I3 | Green → red only through yellow ≥ 3 s | Drivers need time to stop |
| I4 | All-red ≥ 2 s between phases | Intersection must clear |

Additional protective rules:

* **Request TTL** (5 s): a request lives only while the vehicle keeps sending fresh signed messages, so a vehicle that broke down or lost radio contact cannot hold the intersection.
* **Owner-only cancel**: a cancel is accepted only from the certificate that created the request.
* **Anti-starvation guard**: one phase can be held for at most 60 s; then the other direction gets a full normal green. This bounds the damage from a stolen but not yet revoked key.
* **Priority order**: fire = ambulance (3) > police (2); ties go to the earlier ETA.

## 2.4 Deployment view (target)

| Element | Prototype | Target deployment |
|---|---|---|
| Radio | function calls | C-V2X PC5 or IEEE 802.11p (5.9 GHz) |
| Encoding | canonical JSON | ASN.1 UPER (SAE J2735) / COER (IEEE 1609.2) |
| Keys | in memory | HSM / secure element in OBU and RSU |
| PKI | single root CA | Root → intermediate → enrolment / authorisation CAs; CRL / CTL distribution |
| Controller link | in-process | NTCIP 1211 or vendor API over the cabinet network |
| Clock | simulated | GNSS-disciplined time (required for freshness checks) |
