# resilience.md — CISO Manual, Volume 8: Crown Jewels, Incidents, Reporting, Proof

[← Master list](README.md) · all CVE links: [see master](README.md#cve)

## Taxonomy

```mermaid
flowchart LR
  R["Resilience"]
  R --> G0["Prepare"]
  G0 --> L0_0["Crown jewels"]
  G0 --> L0_1["Backups"]
  R --> G1["Respond"]
  G1 --> L1_0["Containment"]
  G1 --> L1_1["Ransomware"]
  G1 --> L1_2["Reporting clocks"]
  R --> G2["Prove"]
  G2 --> L2_0["Tests"]
  G2 --> L2_1["Mapping accuracy"]
  G2 --> L2_2["Funding"]
```


<a id="baseline"></a>
## 1. Crown jewels
List critical business processes and data; set RTO and RPO for each; name who may disconnect a system without further approval.

## 2. Incident and ransomware runbook
1. Declare, start a timestamped log, engage counsel.
2. Contain: isolate, revoke identities, protect backups first.
3. Preserve evidence before rebuilding.
4. Extortion: decision owner named in advance; sanctions screening, counsel, insurer and law enforcement before any payment discussion.
5. Restore from clean, verified backups in business order.
6. Report, communicate, learn.

## 3. Reporting clocks (confirm applicability with counsel)
| Regime | Clock | Source |
|---|---|---|
| SEC Form 8-K 1.05 | 4 business days after materiality determination | [overview](https://erdalozkaya.com/us-cybersecurity-regulations-in-2027/) |
| NYDFS Part 500 | 72 h; extortion payment 24 h | [summary](https://cyberdefenders.org/blog/cyber-incident-reporting-deadlines/) |
| CIRCIA (not yet effective; final rule in review 1 Oct 2026) | 72 h; ransom 24 h | [status](https://www.womblebonddickinson.com/us/insights/federal-government/102oapk/circia-final-rule-nears-completion-prepare-now-for-new-cyber-incident-reporting) |
| GDPR | 72 h to authority | [Skadden](https://www.skadden.com/insights/publications/2026/10/the-new-cyber-incident-response-playbook) |
| NIS2 / DORA / CRA | early warnings as short as 24 h or less | same Skadden source |
| Insurers, US states | state insurance data security and breach laws | counsel |

## 4. Proof
| ID | Test | Frequency |
|---|---|---|
| R1 | Restore from immutable backup | Quarterly |
| R2 | Executive tabletop | Twice yearly |
| R3 | Red team against baselines | Yearly |
| R4 | Hand-check 300 random CVE mappings per volume, record precision | Once, then yearly |
| R5 | Exception register review | Monthly |

## 5. Funding and sequencing
Short deadlines need automation, on-call staff and pre-approved emergency change windows. Fund those before committing to the SLAs.
