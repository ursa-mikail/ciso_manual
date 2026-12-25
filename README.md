# CISO Manual — Master List

Data as of 24 Dec 2026. 434,197 published CVEs routed, 1,867 known exploited (19,589 rejected records excluded). This gives full routing coverage, not a guarantee against breach.

```mermaid
flowchart TB
  M["Master list"] --> C["CVE volumes"]
  M --> N["Beyond CVEs"]
  C --> S["System"] & W["Network"] & A["Software"]
  C --> H["Hardware"] & V["Service"] & P["Protocol"]
  N --> I["Identity, people, third parties, AI"]
  N --> Z["Resilience, reporting, proof"]
```

## Volumes
| Volume | CVEs | KEV | All CVEs with URLs | Owner |
|---|---:|---:|---|---|
| [system.md](../system.md) | 61,064 | 483 | [csv](../cve/system.csv.gz) | Platform |
| [network.md](../network.md) | 26,713 | 283 | [csv](../cve/network.csv.gz) | Network |
| [software.md](../software.md) | 312,549 | 984 | [csv](../cve/software.csv.gz) | Engineering |
| [hardware.md](../hardware.md) | 25,599 | 77 | [csv](../cve/hardware.csv.gz) | Infrastructure |
| [service.md](../service.md) | 3,811 | 26 | [csv](../cve/service.csv.gz) | Cloud |
| [protocol.md](../protocol.md) | 4,461 | 14 | [csv](../cve/protocol.csv.gz) | Security architecture |
| [identity.md](../identity.md) | — | — | — | Identity |
| [resilience.md](../resilience.md) | — | — | — | CISO |

## One-glance control board
Status: ☐ not started · ◐ partial · ☑ tested

| # | Control | Where | NIST CSF 2.0 | Target | Evidence | Status |
|---|---|---|---|---|---|---|
| 1 | Asset, software and service inventory | [system](../system.md#baseline) | Identify | ≥ 98% | Reconciliation report | ☐ |
| 2 | Risk ownership and exceptions | [resilience](../resilience.md) | Govern | 0 expired | Register | ☐ |
| 3 | Exploited-flaw patching | [system](../system.md) | Protect | P0 ≤ 72 h | Scan plus ticket | ☐ |
| 4 | Hardened platforms | [system](../system.md#baseline) | Protect | ≥ 95% | Drift report | ☐ |
| 5 | Edge and management plane | [network](../network.md#baseline) | Protect | 0 public admin | External scan | ☐ |
| 6 | Secure build and dependencies | [software](../software.md#baseline) | Protect | Signed 100% | Provenance | ☐ |
| 7 | Firmware and boot trust | [hardware](../hardware.md#baseline) | Protect | ≥ 98% | Attestation | ☐ |
| 8 | Cloud and SaaS posture | [service](../service.md#baseline) | Protect | 0 public data | Posture report | ☐ |
| 9 | Cryptography and PQC | [protocol](../protocol.md#baseline) | Protect | Inventory done | CBOM | ☐ |
| 10 | MFA, privilege, third parties | [identity](../identity.md#baseline) | Protect | MFA 100% | IdP export | ☐ |
| 11 | AI agent control | [identity](../identity.md) | Govern | 100% inventoried | Agent register | ☐ |
| 12 | Logging and detection | [system](../system.md#baseline) | Detect | ≥ 98% | SIEM coverage | ☐ |
| 13 | Incident and reporting | [resilience](../resilience.md) | Respond | Clocks met | Exercise record | ☐ |
| 14 | Recovery | [resilience](../resilience.md#baseline) | Recover | Restores pass | Test log | ☐ |

## Fix clock at a glance
| Tier | System | Network edge | Software |
|---|---|---|---|
| P0 contain / fix | 24 h / 72 h | 4 h / 72 h | 24 h / 72 h |
| P1 fix | 14 d | 7 d | 14 d |
| P2 fix | 30 d | 30 d | 30 d |
| P3 fix | 90 d | 90 d | 90 d |

Hardware, service and protocol items follow the system tiers unless the volume sets a shorter one.

## Weakness class index
[SC01](../system.md#sc01) · [SC02](../system.md#sc02) · [SC03](../system.md#sc03) · [SC04](../system.md#sc04) · [SC05](../system.md#sc05) · [SC06](../system.md#sc06) · [SC07](../system.md#sc07) · [SC08](../system.md#sc08) · [SC09](../system.md#sc09) · [SC10](../system.md#sc10) · [SC11](../system.md#sc11) · [SC12](../system.md#sc12)

## Order of work
1. Exploited and exposed flaws; close public management. 2. Phishing-resistant MFA. 3. Restorable backups. 4. Inventory and logging. 5. Everything else by risk.

<a id="cve"></a>
## Finding one CVE
`zgrep '^CVE-2021-44228,' cve/*.csv.gz` shows its volume, class, cve.org, NVD and up to three reference URLs.

## Refresh
Scripts are in `tools/`. Run `run.py`, `sw.py` (needs your v4 CSV), `refs.py`, then `build.py`, from one working folder (see paths at the top of each script).
