# AEGIS: Defending a Bank Against AI-Driven, State-Grade Attackers

**Classification:** Confidential. Board, CEO, CIO, CRO, CISO
**Owner:** Group CISO
**Version:** 1.0, 23 December 2026. Review every 30 days while the threat is moving this fast.

---

## 0. The one-page version

**The problem.** Attack agents now do reconnaissance, exploitation and lateral movement faster than a change board can meet. We will not out-patch them.

**The doctrine.** *Stop racing the exploit. Make a successful exploit worth very little.*

**The honest promise.** No plan is foolproof, and any vendor or CISO who says otherwise should not be believed. This plan aims at something testable: **no single vulnerability, credential, person, vendor or AI agent can move money, destroy the ledger or take the bank offline.**

### Seven invariants

These are engineering guarantees, not policies. Each is tested continuously. A failed test is a Severity 1 incident.

| # | Invariant |
|---|---|
| B-1 | No high-value money movement without two independent authorizations, on separate identities, devices and channels. |
| B-2 | No standing privilege. Admin access is just-in-time, phishing-resistant and time-boxed. |
| B-3 | No internet-reachable asset without a named owner, an identity gate or WAF in blocking mode, and logging. |
| B-4 | No server talks to the internet unless the destination is on its allowlist. |
| B-5 | No single identity or control plane can delete both production and backups. |
| B-6 | Every critical service has a pre-approved way to be shielded, degraded or switched off within 15 minutes. |
| B-7 | No AI agent, ours or a customer's, holds authority we cannot attribute, limit and revoke. |

### Decisions the board must make this week

1. **Pre-authorize containment.** The SOC and its automation may revoke sessions, disable accounts, isolate hosts and close non-critical services without waiting for approval.
2. **Accept planned friction**: payment holds, step-up checks, short outages of non-critical services.
3. **Fund an emergency 90-day program** with a single accountable executive.
4. **Freeze new internet exposure** that has not passed the B-3 gate.
5. **Adopt the invariants** as risk appetite, reported monthly.

---

## 1. Threat picture (as of 23 December 2026)

ARTEX is an open-source framework in which AI agents run intrusions with little human help. It is one of several.

| What is reported | Why it matters to us |
|---|---|
| [Microsoft, CrowdStrike and others](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting) tie ARTEX to China- and North Korea-linked groups and to criminals. | Assume state-grade intent with commodity tooling. |
| One China-nexus campaign hit [200+ organizations in 14+ countries in 11 days](https://www.fastcompany.com/91655107/artex-cybersecurity-explained). | Being "not a priority target" is no defense. |
| Microsoft saw 2,900 failed sign-ins a minute from one address, and privileged cloud access in under three hours ([summary](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting)). | Human-only triage is too slow. |
| South Korean financial firms were breached through a broker loan service and an employee mobile system ([same source](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting)). | Side doors matter as much as internet banking. |
| Group-IB counted [54 financial entities targeted, with 6 banks and 9 payment firms confirmed compromised](https://shieldworkz.com/blogs/artex-and-the-counter-intelligence-trap-who-is-using-it-what-is-emerging-and-what-comes-next). | Our sector is in scope. |
| [Cloudflare](https://blog.cloudflare.com/defending-against-ai-powered-cyber-attacks/) reports a 3,000% rise in incident response calls since 1 December: test sites, forgotten APIs, stolen tokens, business-logic flaws. | Non-production is now production. |
| In one [Eye Security case](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting), agents rewrote their tooling in about three minutes to beat a rate limit, and returned within an hour of first containment. | Containment must be complete, not partial. |
| CISA and the UK NCSC assess that these frameworks change speed and breadth, not the underlying techniques ([summary](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting)). | Fundamentals, enforced at machine speed, still work. |

**Regulatory note.** NYDFS issued an [ARTEX alert](https://www.meilynx.com/resources/financial-services-ai-regulation-tracker) on 21 November. The OCC published an [examiner framework for bank use of AI](https://www.forbes.com/sites/maglaw/2026/12/23/bank-compliance-risks-for-super-intelligence-tools/) on 4 November.

**On zero-days.** Plan for both cases. Most reported agent intrusions use known weaknesses, stolen credentials and misconfiguration. Tooling that turns a vendor patch into a working exploit has also been reported. So every control below must hold when the flaw has **no patch and no signature**.

---

## 2. Architecture: five rings

```mermaid
flowchart LR
  A[Attacker agents] --> R1[Ring 1<br/>Vanish<br/>shrink exposure]
  R1 --> R2[Ring 2<br/>Deny<br/>identity]
  R2 --> R3[Ring 3<br/>Contain<br/>segmentation and egress]
  R3 --> R4[Ring 4<br/>Protect value<br/>money and data]
  R4 --> R5[Ring 5<br/>Survive<br/>recovery]
  D[Detect and respond at machine speed] -.-> R1 & R2 & R3 & R4 & R5
```

### Ring 1: Vanish

- Run continuous outside-in discovery of domains, IPs, APIs, cloud accounts, SaaS tenants, preview URLs and vendor-hosted pages.
- Every asset gets an owner within 24 hours or is taken offline.
- Put dev, test, QA and staging behind identity. Forbid real customer data and production secrets in them.
- Block direct-to-origin access so nothing bypasses the WAF.
- Put WAF managed rules in **blocking** mode. Enforce API schemas and object-level authorization.
- Return generic errors. Remove source maps, debug routes and public API documentation.
- Move admin panels, VPN portals and management interfaces off the open internet.

### Ring 2: Deny (identity is the perimeter)

- FIDO2 or passkeys for all workforce, admins and vendors. Remove SMS, voice and push-approve fallbacks.
- Disable legacy authentication protocols.
- Harden account recovery and help desk resets: verified callback plus second approver for any privileged reset.
- Just-in-time admin from dedicated workstations. Tier 0 (directory, IdP, PKI, hypervisor, backup, payment HSMs) is isolated.
- Inventory every service account, API key, OAuth grant and agent credential. Shorten lifetimes, bind tokens to clients, rotate, revoke unused.
- Block user consent to third-party OAuth apps.
- Scan code, images, logs, tickets and chat for secrets. A found secret is revoked, not just deleted.
- Screen passwords against breach corpora. Rate-limit by identity and token, not only by IP.

### Ring 3: Contain

- Segment by business service: channels, core ledger, payments, cards, trading, corporate IT. Default deny between them.
- Deny server egress by default, including to AI model APIs and webhook services.
- Workload identity and mutual TLS between services. No shared admin accounts.
- Allowlist execution on Tier 0, payment and ATM systems.
- Harden Kubernetes and CI/CD: no privileged pods, signed artifacts only, short-lived runners, two-person merge to production.
- Treat edge appliances as hostile: isolate them, keep their logs off-box, rebuild rather than trust after compromise.

### Ring 4: Protect value

Assume the attacker is inside. They still must not get paid.

- **SWIFT and wires:** isolated enclave, dual control on separate identity, out-of-band confirmation for new or changed beneficiaries, value and velocity limits enforced **outside** the application that submits payments.
- **Real-time rails:** pre-send fraud scoring, mule-account detection, cooling-off periods for new payees, a tested per-rail kill switch.
- **Independent reconciliation:** compare ledger, rail and settlement records near real time, from a system the payment admins cannot alter.
- **Signing:** keys stay in HSMs. The approver sees the real transaction on an independent device, never only on the submitting screen.
- **Data:** tokenize account and identity data, cap export volume per identity, alert on bulk reads.
- **Cryptography:** complete a cryptographic inventory and start post-quantum migration with long-lived secrets first.

### Ring 5: Survive

- Immutable, offline or logically air-gapped backups, with separate identity and separate admins.
- An isolated recovery environment with golden images and infrastructure-as-code.
- A written **Minimum Viable Bank**: balances, card authorization, critical payments, customer contact. Rebuild in that order.
- Manual and degraded-mode procedures, rehearsed by the business, not only IT.
- Restore tests monthly per critical system, full rebuild exercise twice a year.

---

## 3. The zero-day play: Shield, Patch, Prove

You cannot safely patch in seconds. You **can** shield in minutes. These are separate tracks.

| Track | Target | Actions |
|---|---|---|
| **Shield** | Within 4 h | Virtual patch at WAF/IPS, disable the feature, identity-gate or unpublish the service, block egress, raise monitoring, plant a decoy. |
| **Patch** | 72 h (internet-facing, exploited). Goal: 24 h within 12 months. Full table in [system.md](system.md) 5.6 | Rings: canary, 5%, 25%, 100%. Automated health checks and automatic rollback. |
| **Prove** | Same window | Hunt back for prior exploitation. Rotate any secret the system held. Test that the flaw is closed. |

Rules that make this safe:

- **Pre-approve emergency changes** by class, so no meeting is needed.
- **Every shield is reversible** and has an owner and expiry date.
- **Maintain a live asset and software bill of materials** so "are we affected?" takes minutes.
- **Stage all automatic updates**, including security tools and content files. The July 2024 CrowdStrike outage showed that a defender's update can take down a bank's fleet.
- **No shield, no service.** An internet-facing system that cannot be shielded or patched comes offline until it can.

---

## 4. Detect and respond at machine speed

### Detect behavior, not names

User-agent strings and IP lists expire fast. Alert on:

| Signal | Starting threshold |
|---|---|
| Path discovery | 100+ distinct paths a minute with 50+ client errors |
| Secret sweep | One account reads 3+ kinds of secret file in 10 minutes |
| Attack chain | 3+ different attack stages on one host or identity in 15 minutes |
| Password spray | Steady 1 to 2 second rhythm across many users |
| Cloud probing | Bursts of dry-run or denied discovery calls |
| Token abuse | New client fingerprint or bulk export on an existing token |
| Web shells | Scripts created, called once and deleted |
| Decoys | **Any** touch of a canary account, key, file or endpoint |

The first two thresholds follow Microsoft's published guidance, and the third builds on its emphasis on speed. Tune all of them to your own traffic. Pull current indicators from FBI PSA I-120526-PSA, the CISA alert and FS-ISAC.

### Automate the first move

| Trigger | Automatic action | Human follow-up |
|---|---|---|
| Decoy credential used | Block source, isolate host, revoke sessions | Scope within 15 min |
| Suspicious success after spray | Revoke tokens, force re-registration | Review account activity |
| Server makes unapproved egress | Block and snapshot | Forensics |
| Bulk read on a token | Revoke token | Assess data impact |
| Payment anomaly | Hold transaction | Out-of-band verification |

**Guardrails on our own AI:** it may contain and hold. It may not release money, delete data or grant privilege. Every action is logged and reversible. Treat all attacker-supplied text in logs and tickets as possible prompt injection.

### Deception

Seed fake `.env` files, cloud keys, admin accounts, database rows, API routes and AI gateway endpoints. Agents try what they find, which gives high-confidence alerts. **Do not hack back.** It creates legal exposure and may hit an innocent relay.

### Eviction

Contain all footholds together: sessions, tokens, keys, OAuth grants, service accounts, scheduled tasks, web shells, pipelines and tunnels. Then watch for return for at least 30 days.

---

## 5. Attack coverage matrix

| Attack | Primary defense | Backstop |
|---|---|---|
| Zero-day in edge device or web app | Shield track, identity gate | Segmentation, egress deny |
| Password spray, credential stuffing | Passkeys, identity rate limits | Automated token revocation |
| MFA phishing, session theft | Phishing-resistant MFA, bound tokens | Impossible-use detection |
| OAuth and SaaS abuse | Consent lockdown, grant review | Bulk-read limits |
| Business-logic flaws, IDOR, CSRF | Object-level authorization tests | Per-token export caps |
| Forgotten test and preview sites | Outside-in discovery | Identity gate, no real data |
| Cloud key theft | Short-lived workload identity | Guardrail policies, decoy keys |
| Software supply chain | Signed builds, pinned dependencies, delayed adoption | Egress deny, rollback |
| Vendor or MSP compromise | Scoped vendor access, exit plans | Disconnect playbook |
| Active Directory takeover | Tiering, no standing admin | Offline forest recovery |
| Ransomware and wipers | EDR, segmentation | Immutable backups, clean room |
| Data theft and extortion | Tokenization, egress control | Legal and comms playbook |
| Payment fraud, SWIFT heist | B-1, external limits | Reconciliation, rail kill switch |
| ATM jackpotting, card fraud | Allowlisting, host authorization | Network and issuer controls |
| Deepfake executive or vendor fraud | Callback to known numbers, no voice or video approval | Payment holds |
| Deepfake onboarding (KYC) | Layered liveness, document and device checks | Early-life account limits |
| Customer account takeover and scams | Passkeys, device binding, behavioral analytics | Cooling-off, customer alerts |
| Malicious customer AI agents | Agent identification, scoped delegated access | Block and step-up |
| Attacks on our AI systems | No direct authority, input isolation, tool allowlists | Kill switch, spend limits |
| Stolen AI model keys | Vaulted keys, gateway with quotas | Cost anomaly alerts |
| DDoS and DNS attacks | Upstream scrubbing, redundant DNS | Static fallback, degraded mode |
| Insider, fake remote IT worker | In-person or verified hiring, device checks | Least privilege, two-person rule |
| Physical and branch intrusion | Port authentication, site controls | Network anomaly detection |
| Long-dwell espionage | Threat hunting, long log retention | Assume-breach assessments |
| Harvest now, decrypt later | Post-quantum migration | Data minimization |
| Defender tool or update failure | Staged rollout, rollback | Break-glass access |

---

## 6. Lessons already paid for

| Incident | Lesson built into this plan |
|---|---|
| Bangladesh Bank, 2016 | Payment controls must hold when operator credentials are stolen. |
| SolarWinds, 2020 | Trusted updates can be hostile. Restrict egress. |
| Log4Shell, 2021 | You cannot fix what you cannot find. Keep a software inventory. |
| MOVEit, 2023 | One file transfer product can expose thousands. Minimize retained data. |
| Change Healthcare, 2024 | One remote access path without MFA can halt a sector. |
| CrowdStrike outage, 2024 | Automation needs canaries and rollback. |
| Arup deepfake fraud, 2024 | A face on a video call is not authorization. |
| Bybit, 2025 | Verify what is being signed, independently of the signing screen. |
| ARTEX campaigns, 2026 | Speed, side doors and stolen credentials. Contain automatically. |

---

## 7. Execution roadmap

### First 72 hours

- [ ] Stand up a war room with one accountable executive and 24/7 cover.
- [ ] Compromise assessment and threat hunt back to **1 August 2026**.
- [ ] Inventory internet exposure. Close or gate non-production.
- [ ] Switch WAF rules to blocking, starting with the riskiest apps.
- [ ] Enforce phishing-resistant MFA for Tier 0 and remote admins.
- [ ] Rotate exposed and long-lived privileged secrets.
- [ ] Verify backups are immutable and restore one critical system.
- [ ] Sign pre-authorized containment rules.
- [ ] Confirm incident responders, legal counsel and regulator contacts.

### Days 4 to 30

- [ ] Plant decoys in identity, cloud, code and databases.
- [ ] Deploy behavioral detections and the first automated responses.
- [ ] Default-deny egress on payment and Tier 0 servers.
- [ ] Add external payment limits and tested rail kill switches.
- [ ] Review vendor access. Cut what is unused.

### Days 31 to 90

- [ ] Passkeys for all workforce and vendors.
- [ ] Remove standing admin privilege.
- [ ] Run Shield, Patch, Prove as the standard process.
- [ ] Segment core, payments and cards.
- [ ] Full bank-wide exercise with CEO and board.

### Days 91 to 365

- [ ] Clean-room rebuild of the Minimum Viable Bank.
- [ ] Continuous automated attack simulation against every invariant.
- [ ] Passkeys or device binding for customers.
- [ ] Memory-safe languages for new internet-facing code.
- [ ] Post-quantum migration under way for priority systems.

---

## 8. Scorecard

These are proposed targets, not industry benchmarks. Baseline in week one. They show the ramp toward policy. The policy deadlines themselves are in [system.md](system.md) section 5.6, and missing one during the ramp still needs an exception.

| Measure | 30 days | 90 days | 12 months |
|---|---|---|---|
| Unknown or unowned internet assets found per week | Measured | Under 5 | 0 |
| Admins on phishing-resistant MFA | 100% | 100% | 100% |
| All workforce on phishing-resistant MFA | 40% | 100% | 100% |
| Automated containment, identity signals | Under 15 min | Under 5 min | Under 1 min |
| Time to shield an exploited internet flaw | Under 24 h | Under 4 h | Under 1 h |
| Time to patch the same | Under 7 days | Under 72 h | Under 24 h |
| Critical services with tested kill switch | 50% | 100% | 100% |
| Critical restore success | 1 system | 80% | 100% |
| Invariant tests passing | Measured | 90% | 100% |

The board also receives, every month: failed invariants, overdue exceptions with named owners, and the worst realistic loss scenario still open.

---

## 9. Command, people and third parties

**Roles**

| Role | Authority |
|---|---|
| Incident Commander | Runs the response, orders containment |
| Payments Duty Officer | Holds payments, closes rails |
| Technology Lead | Shields, patches, rebuilds |
| Legal and Regulatory Lead | Notifications, privilege, sanctions checks |
| Communications Lead | Customers, staff, media |
| CEO | Business shutdown and crisis decisions |

**Notification clocks** (confirm with counsel for each jurisdiction): US federal banking regulators, 36 hours; NYDFS, 72 hours; SEC material incidents, four business days; EU DORA, staged reporting starting within hours of classification.

**People:** two-deep cover for every critical role, enforced rest, and monthly drills. Burnout is a security failure.

**Vendors:** require phishing-resistant MFA, rapid notification, exploited-flaw shield times, log access and the right to disconnect them. Know your fourth parties for payments, identity and cloud.

---

## 10. How this plan can fail

| Failure | Countermeasure |
|---|---|
| Exceptions pile up | Every exception expires and has an executive owner. |
| Automation causes an outage | Reversible actions, scoped rollout, rate limits on the responder. |
| Controls exist only on paper | Continuous testing against invariants. |
| Legacy core cannot be modernized | Wrap it: broker all access, segment, monitor, limit. |
| Attention fades | Monthly board scorecard, quarterly independent red team. |
| Recovery assumes a clean identity system | Rehearse rebuilding identity first. |

**Residual risk.** A patient state actor may still get in through an unknown flaw, a coerced insider or a compromised supplier. The plan limits what they can take, shortens how long they stay and ensures the bank can rebuild.
