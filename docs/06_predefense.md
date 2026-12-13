# 6. Pre-defense 1 Plan (24 December 2026)

Target: **7–8 minutes of talk + questions**. Check the exact time limit and slide template with the department, and replace if needed.

## 6.1 Slide outline (12 slides)

| # | Slide | Content | Speaker |
|---|---|---|---|
| 1 | Title | Topic, authors, supervisor, Astana IT University, Smart Technologies | Magzhan |
| 2 | Problem | Intersections are where emergency vehicles lose time and where crashes happen; a siren does not change the signal plan | Magzhan |
| 3 | Why security | Preemption over V2X = remote control of traffic lights. An unauthenticated channel can be abused by anyone with an SDR | Magzhan |
| 4 | Aim & objectives | From [proposal §1.3–1.4](01_project_proposal.md) | Magzhan |
| 5 | Architecture | Component diagram: CA → OBU → RSU → controller → monitor ([§2.1](02_architecture.md)) | Alibek |
| 6 | Protocol | Signed SRM, certificate with role / permission / region, 10-step verification pipeline | Magzhan |
| 7 | Safe preemption | State machine + invariants I1–I4; "crypto decides *who*, controller decides *how*" | Alibek |
| 8 | Threat model | STRIDE table (shortened) + "18/18 attacks blocked" | Magzhan |
| 9 | Demo | Live `python -m v2i_preempt demo` + `attacks`, or a screen recording as backup | Alibek |
| 10 | Results | Box plot of EV travel time + table: −26 % mean, −43 % p95, attacker on unprotected system → slower than no system | Alibek |
| 11 | Plan to final defense | SUMO on a real Astana intersection, ASN.1, packet loss, Raspberry Pi demo | Alibek |
| 12 | Conclusion | 3 bullet points + "Thank you" | Magzhan |

Figures to use: `docs/img/ev_travel_time.png`, `docs/img/timeline_secure.png`, `docs/img/timeline_naive_attack.png`, `docs/img/civilian_delay.png`.

## 6.2 Key messages (memorise these three)

1. **Preemption must be secure, or it becomes a weapon.** In our simulation an attacker on an unprotected system made the ambulance slower than with no system at all.
2. **Two layers of protection.** Cryptography (PKI, ECDSA, freshness, replay, plausibility) decides *who* may ask. The signal controller (min green, yellow, all-red, TTL, max hold) decides *how* it is done safely, even for a legitimate request.
3. **It works and it is cheap.** −26 % mean / −43 % worst-case travel time, 18/18 attacks blocked, about 0.13 ms verification per message.

## 6.3 Demo script (backup: record a video beforehand)

```bash
python -m v2i_preempt demo      # ambulance arrives during E-W green → transition → hold → cancel
python -m v2i_preempt attacks   # table with 18 PASS
```

## 6.4 Expected questions and answers

**Why ECDSA P-256 and not RSA or Ed25519?**
P-256 is the curve used by IEEE 1609.2, so it is interoperable with V2X equipment. Signatures are 64 bytes, vs 256 for RSA-2048. Ed25519 is comparable in speed (we measured it), but is not in the V2X standards we follow.

**Why not just encrypt the channel?**
The threat is not secrecy but authenticity and integrity: the intersection must know who is asking and that the request was not modified. Encryption alone does not prove identity. Emergency vehicle positions are not secret anyway (sirens, livery).

**What if the attacker replays a real message?**
Timestamp window of 2 s plus a 128-bit nonce cache, and the request is bound to one intersection and approach. A replay within the window is caught by the nonce cache; after it, by the timestamp.

**What if an ambulance OBU is stolen?**
The CA revokes the certificate (CRL). Before revocation, the damage is bounded by the plausibility checks (it must be on an approach, within 600 m, moving towards the stop line), the request TTL, the 60 s max hold and the audit log. In the next stage: short-lived certificates and a cross-check with the dispatcher system.

**Can the system cause an accident?**
No by design. The controller never shortens yellow or all-red, never cuts green below 7 s, and an independent monitor checks this. 0 violations in all simulations and in randomised stress tests. Fail-safe default: on any error the normal plan runs.

**What about DoS?**
Cheap checks come before crypto, a verification budget, a certificate cache and a per-vehicle rate limit. DoS can at most deny the service, never change the signals. Radio jamming is outside the scope: the vehicle then behaves as it does today, with a siren.

**Is this applicable in Kazakhstan?**
The role model follows the services whose vehicles carry special signals under Government Decree No. 1196. Regional certificates (KZ-AST, KZ-ALA) fit city-level deployment. Deployment would need a national ITS PKI operator and V2X-capable controllers. This will be discussed in the final chapter.

**Why simulation and not real traffic?**
Real-world testing on public roads requires permits and equipment. Simulation is the accepted first step. Next we move to SUMO with a real intersection geometry, then a hardware demo.

**What is your own contribution, and what comes from standards?**
Standards define message types and the security envelope. We designed the verification pipeline (order, plausibility rules, DoS budget, nonce-after-signature), the safe preemption controller with the anti-starvation guard and independent monitor, the attack test-bench, and the quantitative evaluation.

**How do you split the work?**
See [proposal §1.10](01_project_proposal.md#110-team-roles-proposal--adjust-as-you-agree).

## 6.5 Checklist before 24 December

- [ ] Agree on the team split and supervisor name; update README and slides
- [ ] Add 2–3 official statistics with citations (proposal §1.1)
- [ ] Collect 10–15 peer-reviewed papers for the literature review (IEEE Xplore, ScienceDirect, Scopus) and add them to `references.md`
- [ ] Re-run `python -m v2i_preempt experiment` and `bench` on your own laptop and update the numbers
- [ ] Rehearse the demo; record a backup video
- [ ] Make slides in the department template
