# 4. Protocol Specification

## 4.1 Standards mapping

| Our element | Corresponds to | Note |
|---|---|---|
| `SignalRequest` (SRM) | SAE J2735 Signal Request Message, SAE J2945/B (2025) | Same purpose and core fields; simplified encoding |
| `SignalStatus` (SSM) | SAE J2735 Signal Status Message | |
| `SecuredMessage` | IEEE 1609.2 `SignedData` | Signer = full certificate (1609.2 also allows a digest) |
| `Certificate.digest` | IEEE 1609.2 `HashedId8` | 8-byte truncated SHA-256 |
| `permissions` | PSID / SSP | `signal-preemption`, `signal-status` |
| `region` | geographic region restriction | String code (`KZ-AST`), polygon in the target design |
| ECDSA P-256 + SHA-256 | IEEE 1609.2 / FIPS 186-5 | |

## 4.2 SignalRequest fields

| Field | Type | Meaning |
|---|---|---|
| `request_id` | hex string | Stable for one approach to one intersection; used to refresh / cancel |
| `vehicle_id` | string | Must equal certificate `subject_id` |
| `role` | `ambulance` \| `fire` \| `police` | Must equal certificate role |
| `intersection_id` | string | Target intersection |
| `approach` | `N` \| `S` \| `E` \| `W` | Approach the vehicle arrives from |
| `action` | `request` \| `cancel` | |
| `x_m`, `y_m` | float, m | Position in the intersection's local frame |
| `speed_mps` | float | |
| `heading_deg` | float | 0 = north, clockwise |
| `eta_s` | float | Expected time to the stop line |
| `generation_time` | float, s | UNIX time of generation |
| `nonce` | 128-bit hex | Replay protection |
| `seq` | int | Sequence number (diagnostics) |

## 4.3 Signed envelope

```
signed_bytes = canonical({ "v": 1, "type": "srm", "signer": cert.digest, "payload": payload })
signature    = ECDSA-P256-SHA256(sk_vehicle, signed_bytes)
wire         = { v, type, payload, signer: certificate, sig }
```

`canonical()` = JSON with sorted keys and no whitespace. Deterministic encoding is required, because signer and verifier must hash identical bytes. In production, ASN.1 COER/UPER plays this role.

Current wire size: ~1 020 bytes (JSON, PEM key, hex signature). With COER and a compressed P-256 key, an IEEE 1609.2 certificate is on the order of 100–150 bytes and the signature 64 bytes, so a full SRM fits well within a single V2X frame. **TODO Stage 3:** implement ASN.1 encoding and measure.

## 4.4 Certificate

```
Certificate {
  serial, subject_id, role, permissions[], region,
  valid_from, valid_to, public_key, issuer_id,
  signature = ECDSA(sk_CA, canonical(tbs))
}
```

## 4.5 Verification pipeline

Order matters: cheap first, ECDSA last.

| Step | Check | Reject reason | Cost |
|---|---|---|---|
| 1 | Parse, type = `srm` | `malformed` | µs |
| 2 | `now − generation_time ≤ 2 s`, not more than 0.5 s in the future | `stale`, `future_timestamp` | µs |
| 3 | Nonce not seen | `replay` | µs |
| 4 | `intersection_id` matches | `wrong_intersection` | µs |
| 5 | Issuer trusted; validity period; not revoked; region; role ∈ {ambulance, fire, police} and `signal-preemption` permission; `vehicle_id` = subject; payload role = certificate role | `unknown_issuer`, `cert_expired`, `cert_not_yet_valid`, `cert_revoked`, `region_mismatch`, `no_permission`, `identity_mismatch`, `role_mismatch` | µs |
| 6 | Distance ≤ 600 m; on the declared approach; speed ≤ 50 m/s; heading towards the stop line ±45°; ETA consistent with distance / speed | `implausible_position`, `implausible_kinematics` | µs |
| 7 | ECDSA verification budget (500 / s) | `rate_limited` | µs |
| 8 | Certificate signature (cached after first success) | `bad_cert_signature` | ~0.15 ms once |
| 9 | Message signature | `bad_signature` | ~0.12 ms |
| — | store nonce | | |
| 10 | Per-vehicle rate ≤ 10 msgs / s | `rate_limited` | µs |

## 4.6 Policy parameters

| Parameter | Value | Rationale |
|---|---|---|
| `max_age_s` | 2.0 | OBU sends at 1 Hz; allows one lost message + latency. Requires synchronised clocks (GNSS) |
| `max_future_skew_s` | 0.5 | Clock skew tolerance |
| `max_distance_m` | 600 | Above typical urban V2X range; prevents requests from far away |
| `max_speed_mps` | 50 | 180 km/h |
| `max_heading_dev_deg` | 45 | Vehicle must drive towards the stop line |
| `per_vehicle_max_msgs` | 10 / s | 10× the nominal rate |
| `verify_budget_per_s` | 500 | CPU budget of the RSU for ECDSA |
| `request_ttl_s` | 5 | Request dies without refresh |
| `max_hold_s` | 60 | Anti-starvation |

All values are configurable (`SecurityPolicy`, `TimingPlan`) and are subjects for sensitivity analysis in the final thesis.
