# Literature review
Author: Niyaz Alibek

| Source | What they did | Main result | What is missing for our topic |
|---|---|---|---|
| Noori, Fu, Shiravi (2016) | V2I (IEEE 802.11p) preemption with predicted queue length in SUMO (Toronto, Python). | Lower EVRT; no exact figures in abstract. | No security checks, signatures, or attack tests. |
| Ghena et al. (2014) | Security audit of deployed US networked traffic lights. | Found flaws enabling light control; general advice only. | No V2I emergency priority or crypto defense tested. |
| Chen et al. (2018) | One-vehicle spoofing attack on USDOT CV signal control. | Mobility 23.4% worse; 22% waited >7 min vs 0.5 min (14x). | No EVP; defenses only discussed. |
| Feng et al. (2022) | Cybersecurity framework for CV signal control; hybrid testbed. | Data spoofing is most plausible; no delay figures in abstract. | No EVP or signature/freshness verification. |
| Brecht et al. (2018) | SCMS for V2X certificates, reporting, and revocation. | Privacy-preserving pseudonym PKI; no traffic figures. | No emergency priority controller or simulation. |

## Research gap

These five papers address separate parts of the problem: emergency vehicle priority, traffic signal flaws, spoofing congestion, and V2X certificates. Based on their abstracts, none combines emergency priority, request verification, and traffic simulation in one system. Certificates alone prove who sent a message, not whether the role or movement data are truthful. A practical prototype must check identity, authority, freshness, and physical plausibility before changing lights.

## How our project fills the gap

Our project connects emergency vehicle priority with message security and tests both together in simulation (`web/`). Each request must pass format, certificate, signature, replay, freshness, revocation, role, junction, and physical plausibility checks before queue-based switching. Across 300 paired runs in normal traffic, ambulance time reached 75.6 s without checks under attack (worse than 52.2 s without V2I), while our protected system stayed at 35.8 s. In heavy traffic, time dropped from 59.4 s to 38.5 s (0% stops), all 15 attack types were blocked, and collisions and conflicting greens were zero. It remains a research prototype, not certified road equipment.

## References

1. Noori, H., Fu, L., & Shiravi, S. (2016). A connected vehicle based traffic signal control strategy for emergency vehicle preemption. *TRB*.
2. Ghena, B., et al. (2014). Green lights forever: Analyzing the security of traffic infrastructure. *USENIX WOOT*.
3. Chen, Q. A., et al. (2018). Exposing congestion attack on emerging connected vehicle based traffic signal control. *NDSS*.
4. Feng, Y., et al. (2022). On the cybersecurity of traffic signal control system with connected vehicles. *IEEE T-ITS*.
5. Brecht, B., et al. (2018). A security credential management system for V2X communications. *IEEE T-ITS*.
