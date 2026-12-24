# CISO Manual, Volume 5: SERVICE

**Scope:** services the bank runs, buys and depends on: SaaS, cloud, suppliers and security operations
**Owner:** Group CISO. **Co-owner:** COO and Head of Third-Party Risk
**Version:** 1.0, 24 December 2026.

## 0. Act on these first

| Date | Item | Action |
|---|---|---|
| **31 December 2026** | SWIFT Customer Security Programme annual attestation | Confirm it is filed in KYC-SA. |
| Now | Holiday period | Name on-call cover, payment approvers and vendor contacts. |

## 1. Doctrine

Work can be outsourced. Accountability cannot.

| ID | Invariant |
|---|---|
| SV-1 | Every service has an owner, a criticality rating and a recovery target. |
| SV-2 | No supplier gets access or data before assessment and contract. |
| SV-3 | Every critical supplier can be disconnected, and the business has a fallback. |
| SV-4 | No high-risk request is honored on voice, video, chat or email alone. |
| SV-5 | Someone who can act is watching at all hours. |

**Boundaries:** network links in [network.md](network.md), cloud foundation in [infra.md](infra.md), code in [software.md](software.md).

## 2. Coverage test

**Classes:** V1 SaaS. V2 Cloud providers. V3 Critical processors and market utilities. V4 Managed and professional services. V5 Internal IT services. V6 Help desk and contact center. V7 Security operations. V8 AI and agent services.

**Stages:** Inventory, Onboard, Configure, Access, Monitor, Respond, Recover, Exit. 8 x 8 = **64 cells**.

## 3. Controls

| ID | Requirement | Verify |
|---|---|---|
| SVC-INV-1 | Register of services, data held, access granted and key fourth parties | Reconcile with invoices, OAuth grants and egress |
| SVC-ONB-1 | Risk-tiered due diligence. Test evidence for critical suppliers, not questionnaires alone | Assessment file |
| SVC-ONB-2 | Contract: notice within 24 hours, log access, audit, MFA, fix deadlines, data return, disconnect right | Clause checklist |
| SVC-CFG-1 | SaaS security baselines applied and drift-checked | Posture scan |
| SVC-ACC-1 | Single sign-on, phishing-resistant MFA, automatic removal of leavers | Orphan account report |
| SVC-ACC-2 | Help desk resets for privileged users need verified callback and second approver | Social engineering test |
| SVC-MON-1 | 24/7 detection and response with authority to contain | Unannounced exercise |
| SVC-MON-2 | Continuous monitoring of critical suppliers for incidents and exposure | Alert to action record |
| SVC-RSP-1 | Joint incident runbook and out-of-band contacts per critical supplier | Annual joint exercise |
| SVC-REC-1 | Bank-held backup of critical SaaS data and configuration | Restore test |
| SVC-REC-2 | Manual fallback for payments, cards and customer contact | Business rehearsal |
| SVC-EXT-1 | Exit plan, access revoked, data deletion evidenced | Exit record |

## 4. Security operations severity

| Severity | Example | Response starts | Executive told |
|---|---|---|---|
| 1 | Payment fraud in progress, Tier 0 compromise | 15 minutes | Immediately |
| 2 | Contained compromise of Tier 1 | 30 minutes | 4 hours |
| 3 | Single endpoint, no spread | 4 hours | Daily report |

Regulatory notification clocks are in [bank-defense-plan.md](bank-defense-plan.md) section 9.

## 5. Threats

| Threat | Prevent | Detect |
|---|---|---|
| Supplier breach | Least data and access | Supplier and token monitoring |
| Token theft across SaaS | Grant control | Unusual bulk access |
| Help desk deception | Callback and dual approval | Reset anomalies |
| Concentration outage | Fallbacks, exit plans | Synthetic transactions |
| Malicious insider at supplier | Time-boxed recorded access | Session review |
| Analyst fatigue | Staffing, automation | Queue age, turnover |

**Residual risk:** systemic failure of a provider the whole sector uses. Rehearse operating without it.
