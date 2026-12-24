# service.md — CISO Manual, Volume 5: Services (SaaS, PaaS, IaaS, hosted and managed)

@@TAX@@

## 1. What the record says
@@STATS@@

Many provider-side flaws are fixed without a CVE, so this count badly understates service risk. Customer-side misconfiguration has no CVE at all.

## 2. Doctrine
The provider secures its platform; **you** still own identity, data, configuration and the decision to use it.

<a id="baseline"></a>
## 3. Baseline
| ID | Control | Done means |
|---|---|---|
| V1 | Inventory of services, owners, data classes, integrations | Includes shadow IT and OAuth grants |
| V2 | Single sign-on, phishing-resistant MFA, automated deprovisioning | No local accounts but break-glass |
| V3 | Posture management against a written baseline | Drift fixed within SLA |
| V4 | Audit logs exported to your SIEM | Retention ≥ 1 year |
| V5 | Public sharing and public storage denied by guardrail | Exceptions expire |
| V6 | Token and key lifecycle | Short-lived workload identity |
| V7 | Independent backup and exit plan | Restore tested |
| V8 | Contract: incident notice time, audit rights, data location, deletion | Signed |

## 4. Playbooks
| Scenario | Action |
|---|---|
| Provider discloses a flaw | Confirm exposure, pull logs, rotate tokens, record customer action |
| Provider breached | Revoke integrations and keys, assess data, start reporting clocks |
| Provider outage | Invoke degraded mode, communicate, test fallback yearly |
| Leaked key or OAuth grant | Revoke, hunt use, narrow scope |
| Managed service provider | Treat as privileged insider: named accounts, just-in-time access, session recording |
