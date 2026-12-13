# 3. Threat Model

## 3.1 Assets

| Asset | Why it matters |
|---|---|
| Signal phase control | Whoever controls the phases controls safety and throughput of the intersection |
| Priority service availability | Emergency vehicles depend on it |
| Private keys of OBUs / RSUs / CA | Compromise = ability to impersonate |
| Integrity of the audit log | Post-incident investigation, accountability |
| Location data of vehicles | Emergency vehicles are identified (not pseudonymous) by design, so their requests reveal positions. Acceptable for service vehicles, but logs must be access-controlled |

## 3.2 Attacker model

**Network attacker (Dolev–Yao on the radio channel).** Can listen to, record, delay, modify, replay and inject any packet within radio range. Has unlimited own key pairs and can build a fake CA. Has cheap SDR hardware.

**Holder of a legitimate non-emergency certificate.** E.g. a connected taxi or private car enrolled in the same PKI.

**Insider with a valid emergency key.** A stolen OBU before it is reported, or a misbehaving driver who wants green when not on a call.

**Out of scope:** compromise of the CA itself, physical access to the controller cabinet, radio jamming (pure physical-layer DoS), compromise of the controller firmware. These are listed as residual risks.

## 3.3 STRIDE analysis and mitigations

| # | Threat (STRIDE) | Example | Mitigation in the design | Tested by scenario |
|---|---|---|---|---|
| T1 | **S**poofing — fake emergency vehicle | Attacker sends "I am a fire engine" | ECDSA signature; certificate chain to the trusted root; role + `signal-preemption` permission in the certificate | `forged_sig`, `unknown_ca`, `rogue_ca` |
| T2 | **S**poofing — certificate misuse | Copy a real certificate, sign with own key | Signature bound to the certificate digest; signature verified with the certificate's public key | `forged_sig` |
| T3 | **S**poofing — replay | Record a real SRM and resend it | Timestamp window (2 s), 128-bit nonce cache stored only after signature verification | `replay`, `delayed_replay` |
| T4 | **S**poofing — identity | Valid ambulance key, another vehicle's ID (to cancel its request) | `vehicle_id` must equal certificate subject; cancel only by request owner | `identity`, unit test `test_only_owner_can_cancel` |
| T5 | **T**ampering — modify request | Change approach N → E in a captured SRM | Signature covers the whole payload | `tamper` |
| T6 | **T**ampering — redirect | Send a valid request to another intersection | `intersection_id` checked | `wrong_ix` |
| T7 | **T**ampering — forged RSU answer | Fake "granted" sent to the vehicle | SSM signed by RSU certificate with `signal-status` permission; vehicle verifies it | unit test `test_vehicle_rejects_forged_rsu_response` |
| T8 | **R**epudiation | Driver denies abusing priority | Hash-chained audit log at the RSU, every decision with signer certificate digest | unit test `test_audit_log_tamper_evident` |
| T9 | **I**nformation disclosure | Tracking emergency vehicles | Accepted risk: emergency vehicles are publicly identifiable anyway (livery, sirens). Civilian vehicles never send SRMs. Logs: access-controlled (organisational measure) | — |
| T10 | **D**enial of service — garbage | Malformed packets | Strict parser, cheap checks first | `malformed` |
| T11 | **D**enial of service — signature flood | Thousands of forged signed packets per second | ECDSA verification budget per second; certificate verification cache; cheap checks before crypto | `flood` |
| T12 | **D**enial of service — via controller | Valid key holds a phase forever | Request TTL, max hold 60 s, then full green for the other direction | unit test `test_starvation_guard_limits_hold` |
| T13 | **E**levation of privilege — civilian | Taxi with a valid civilian certificate requests priority | Role + permission check | `civilian` |
| T14 | **E**levation of privilege — role | Police claims "fire" to get higher priority | Role in payload must match certificate role | `role_escalation` |
| T15 | **E**levation of privilege — region | Certificate issued for Almaty used in Astana | Region check | `region` |
| T16 | Insider misuse — position | Valid key, vehicle 5 km away | Distance ≤ 600 m, lateral offset, side of the intersection | `far_away` |
| T17 | Insider misuse — kinematics | Valid key, impossible speed / heading / ETA | Speed ≤ 50 m/s, heading towards stop line ±45°, ETA consistent with distance / speed | `speed` |
| T18 | Stolen OBU | Ambulance OBU stolen and used | Revocation via signed CRL | `revoked`, `expired` |

All 18 automated scenarios pass: `python -m v2i_preempt attacks`.

```
 #  Scenario                                      STRIDE                   Result                   Preempt  OK
 1  Legitimate ambulance request (control)        -                        accepted                 yes      PASS
 2  Forged signature with a copied certificate    Spoofing                 bad_signature            no       PASS
 3  Self-made CA with the same name               Spoofing                 bad_cert_signature       no       PASS
 4  Certificate from an untrusted CA              Spoofing                 unknown_issuer           no       PASS
 5  Civilian certificate (no permission)          Elevation of privilege   no_permission            no       PASS
 6  Expired certificate                           Spoofing                 cert_expired             no       PASS
 7  Stolen OBU, certificate revoked               Spoofing                 cert_revoked             no       PASS
 8  Certificate of another region                 Elevation of privilege   region_mismatch          no       PASS
 9  Immediate replay of a captured packet         Spoofing / Replay        replay                   legit    PASS
10  Replay 30 s later                             Spoofing / Replay        stale                    no       PASS
11  Payload modified (approach N->E)              Tampering                bad_signature            no       PASS
12  Police claims 'fire' role                     Elevation of privilege   role_mismatch            no       PASS
13  vehicle_id of another vehicle                 Spoofing                 identity_mismatch        no       PASS
14  Request for another intersection              Tampering                wrong_intersection       no       PASS
15  Valid key, vehicle 5 km away                  Insider misuse           implausible_position     no       PASS
16  Valid key, speed 324 km/h                     Insider misuse           implausible_kinematics   no       PASS
17  Malformed packets                             Denial of service        malformed                no       PASS
18  Flood of 2000 forged packets / s              Denial of service        rate_limited (+499 other) no      PASS
```

(Scenario 9: the first packet is the genuine one the attacker captured, so preemption by it is legitimate; the replayed copy is rejected.)

## 3.4 Design decisions worth defending

1. **Cheap checks before ECDSA.** Timestamp, nonce, intersection and certificate attributes are checked before any signature verification, so most junk costs microseconds.
2. **Nonce stored only after the signature is verified.** Otherwise an attacker could pre-fill the replay cache with future nonces and block legitimate messages.
3. **Signature over (payload + signer digest).** Prevents re-binding a valid signature to another certificate.
4. **Identified, not pseudonymous, certificates for emergency vehicles.** Pseudonym certificates protect privacy of private cars, but the intersection must know *who* asks for priority. The connected-vehicle SCMS documentation describes the same choice for preemption.
5. **Fail-safe = normal cycle.** On any doubt the system does nothing special; it never goes to flashing or all-red because of a network event.
6. **Security does not replace traffic safety.** Even a perfectly authenticated request cannot shorten yellow or all-red. Crypto protects *who* may ask; the controller decides *how* it is done safely.

## 3.5 Residual risks and future work

| Risk | Status | Plan |
|---|---|---|
| Radio jamming | Out of scope (physical layer); priority service degrades to normal driving with siren | Mention detection (RSU reports loss of V2X traffic) |
| Signature-flood DoS can delay legitimate messages while the budget is exhausted | Partially mitigated — the attack cannot change signals, but can deny the service | Per-certificate fair queuing, hardware verification acceleration |
| Window between OBU theft and revocation | Mitigated by plausibility checks + max hold + audit | Short-lived certificates, dispatcher cross-check (is the vehicle on an active call?) |
| CA compromise | Out of scope | Offline root, HSM, multi-level hierarchy |
| Clock manipulation (GNSS spoofing of the RSU) | Out of scope | Multiple time sources, holdover detection |
