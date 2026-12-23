# Threat model

## 1. What we protect

We protect the V2I emergency vehicle priority request flow at a signalized intersection so that only genuine, authorized emergency vehicles can trigger priority. We ensure that each request is valid, fresh, not replayed, addressed to the right junction, and physically plausible before the traffic signal controller switches phases. This keeps normal traffic flowing safely without unauthorized green lights or signal disruption.

## 2. Attacks

| Attack | What the attacker does | Check that stops it | Why it fails |
|---|---|---|---|
| Fake fire engine with its own certificate (`selfca`) | Sends a priority request using a self-made certificate not signed by the city CA. | `cert` — Certificate issued by the city CA | `unknown certificate issuer` |
| Fake certificate authority with the city's name (`selfca2`) | Creates a forged CA using the city's name to sign its own certificate. | `cert` — Certificate issued by the city CA | `certificate signature is false` |
| Copied ambulance certificate, wrong key (`copied`) | Reuses a real ambulance certificate while signing the request with another private key. | `sign` — Signature matches the message | `signature does not match` |
| Real message, direction changed (`tamper`) | Intercepts a legitimate message and edits the approach direction before forwarding it. | `sign` — Signature matches the message | `signature does not match` |
| Recorded message sent again at once (`replay`) | Captures a valid signed request and resends it immediately with the same nonce. | `replay` — Not seen before | `replayed message` |
| Recorded message sent again 30 s later (`replayOld`) | Replays a captured valid message after 30 seconds (outside the ±2.0 s window). | `fresh` — Sent less than 2 s ago | `message is too old` |
| Stolen ambulance unit, certificate revoked (`stolen`) | Uses a stolen emergency unit whose certificate has already been revoked by the CA. | `valid` — Certificate not expired or revoked | `certificate revoked` |
| Expired certificate (`expired`) | Sends a request using a certificate past its expiration time (`notAfter`). | `valid` — Certificate not expired or revoked | `certificate expired` |
| Ordinary car asks for priority (`civilian`) | A regular non-emergency vehicle sends a signed request asking for green priority. | `role` — Vehicle is allowed to ask for priority | `not an emergency vehicle` |
| Police unit claims to be a fire engine (`role`) | An authorized police unit claims a fire engine role that does not match its certificate. | `role` — Vehicle is allowed to ask for priority | `identity differs from the certificate` |
| Police unit uses the ambulance's ID (`identity`) | A police unit puts an ambulance vehicle ID into its request body. | `role` — Vehicle is allowed to ask for priority | `identity differs from the certificate` |
| Message meant for another junction (`other`) | Forwards a valid message addressed to a different intersection. | `place` — Addressed to this junction | `addressed to another junction` |
| Valid key, vehicle 5 km away (`far`) | A compromised or misbehaving unit with a valid key reports a position 5 km away. | `physics` — Position and speed are possible | `impossible position` |
| Valid key, speed 324 km/h (`fast`) | A compromised or misbehaving unit with a valid key reports a speed of 324 km/h. | `physics` — Position and speed are possible | `impossible speed` |
| Broken packet (`garbage`) | Sends a malformed or corrupted packet that cannot be parsed as a valid request. | `format` — Message is well formed | `malformed message` |

## 3. Not solved yet

- **Radio jamming:** An attacker blocking or flooding the wireless radio channel itself can prevent legitimate emergency requests from reaching the roadside unit.
- **Unreported stolen unit:** If an emergency vehicle or its signing unit is stolen and has not yet been reported and revoked, its valid certificate can still pass the checks until revocation happens.
