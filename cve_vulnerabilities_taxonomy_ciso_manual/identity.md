# identity.md — CISO Manual, Volume 7: Identity, People, Third Parties and AI Agents

[← Master list](README.md) · all CVE links: [see master](README.md#cve)

These risks mostly have **no CVE**. Related CVEs sit in the other volumes (SC05 and family F9).

## Taxonomy

```mermaid
flowchart LR
  R["Non-CVE risk"]
  R --> G0["Identity"]
  G0 --> L0_0["Phishing and MFA"]
  G0 --> L0_1["Sessions and tokens"]
  G0 --> L0_2["Privilege and machine identity"]
  R --> G1["People"]
  G1 --> L1_0["Social engineering"]
  G1 --> L1_1["Fraud and deepfakes"]
  G1 --> L1_2["Insider"]
  R --> G2["External"]
  G2 --> L2_0["Third parties"]
  G2 --> L2_1["Misconfiguration"]
  R --> G3["AI agents"]
  G3 --> L3_0["Prompt injection"]
  G3 --> L3_1["Excess tool access"]
```


<a id="baseline"></a>
## Controls
| ID | Threat | Control | Metric |
|---|---|---|---|
| I1 | Phishing, adversary-in-the-middle | Phishing-resistant MFA (passkeys, FIDO2) | % users covered |
| I2 | Help-desk impersonation | Verified recovery: live proof, manager approval, delay for privileged accounts | Test calls refused 100% |
| I3 | Stolen sessions and tokens | Device-bound sessions, short life, revoke on risk | Time to revoke |
| I4 | Over-privilege | Just-in-time access, quarterly recertification | Standing admins |
| I5 | Service and machine identities | Owner, vault, rotation, workload identity | % unowned |
| I6 | Joiner, mover, leaver | Automated from HR | Leaver access removed ≤ 1 h |
| I7 | Payment and data fraud, deepfakes | Out-of-band callback, dual approval | Exceptions |
| I8 | Insider | Least privilege, data-loss monitoring, fair lawful process | Alert triage time |
| I9 | Misconfiguration | Policy as code, posture management | Open critical drift |
| I10 | Third and fourth parties | Tiering, evidence, notice clauses, access removal | Tier 1 reviewed yearly |
| I11 | Social engineering | Role-based drills, blame-free reporting | Report rate |

## AI agents
| ID | Control |
|---|---|
| A1 | Inventory every agent, model, tool and data source, with an owner |
| A2 | Own identity per agent; never a borrowed human credential |
| A3 | Least-privilege tools; human approval for irreversible actions |
| A4 | Treat retrieved content and model output as untrusted |
| A5 | Sandbox, egress allow-list, spend and rate limits |
| A6 | Full action logs and a tested kill switch |
