# CISO Manual: Master List

**Version 1.0, 24 December 2026.** Owner: Group CISO.
**Start here:** this page for the view, [CONTROLS.md](CONTROLS.md) for every control, [controls.csv](controls.csv) to track them.

## 1. The manual at a glance

| Vol | Document | Covers | Invariants | Controls | Coverage cells |
|---|---|---|--:|--:|--:|
| Plan | [bank-defense-plan.md](bank-defense-plan.md) | AI-driven attackers, roadmap, crisis roles | 7 | 0 | none |
| 1 | [system.md](system.md) | OS and compute platforms | 7 | 36 | 120 |
| 2A | [network.md](network.md) | Paths and network devices | 6 | 24 | 100 |
| 2B | [infra.md](infra.md) | DNS, keys, storage, backup, cloud, sites | 6 | 10 | 90 |
| 3 | [software.md](software.md) | Code, supply chain, CVE taxonomy | 6 | 18 | 114 |
| 4 | [hardware.md](hardware.md) | Devices, firmware, HSMs | 5 | 13 | 64 |
| 5 | [service.md](service.md) | SaaS, suppliers, security operations | 5 | 12 | 64 |
| 6 | [protocol.md](protocol.md) | Cryptography and protocols | 5 | 10 | 48 |
| | **Total** | | **47** | **123** | **600** |

**Read this honestly:** 123 controls do not yet fill 600 cells. Many controls cover several cells, but nobody has mapped them. Each volume owner MUST map controls to cells and raise the gaps.

## 2. What must always be true

| Question | Invariants |
|---|---|
| Can one person or flaw move money? | [B-1 to B-7](bank-defense-plan.md) |
| Can we trust and rebuild a host? | [SY-1 to SY-7](system.md) |
| Can an intruder move or phone home? | [NW-1 to NW-6](network.md) |
| Can we recover the foundations? | [IF-1 to IF-6](infra.md) |
| Can bad code reach production? | [SW-1 to SW-6](software.md) |
| Can hardware betray us? | [HD-1 to HD-5](hardware.md) |
| Can a supplier or caller get in? | [SV-1 to SV-5](service.md) |
| Can data be read or forged? | [PR-1 to PR-5](protocol.md) |

## 3. Urgent and dated (as of 24 December 2026)

| When | Action | Where |
|---|---|---|
| Now | Check edge devices for exploited CVEs and prior compromise | [network.md](network.md) §0 |
| Now | IIS: patch, restart, hunt, rotate machine keys | [software.md](software.md) §0 |
| Now | Verify Secure Boot 2023 certificates and DNS KSK-2024 trust | [system.md](system.md), [infra.md](infra.md) §0 |
| 31 Dec 2026 | Confirm SWIFT CSP attestation | [service.md](service.md) §0 |
| 12 Jan 2027 | Windows Server 2016 leaves extended support | [system.md](system.md) §0 |
| 15 Mar 2027 | Public TLS certificates capped at 100 days | [infra.md](infra.md) §0 |
| 2030 onward | Post-quantum migration | [protocol.md](protocol.md) §5 |

## 4. One patch clock for the whole bank

| Priority | Condition | Shield | Remediate |
|---|---|---|---|
| P0 | Exposed, exploited, full control | 4 h | 72 h plus forensic triage |
| P1 | Exposed or exploited, serious impact | 24 h | 3 days |
| P2 | Automatable or Tier 0/1 | 72 h | 14 days |
| P3 | All else | Not required | 45 days at most |

A 24-hour P0 remediation is a 12-month goal, not today's policy.

## 5. How to control it

| Cadence | Do | Who |
|---|---|---|
| Daily | Exploited flaws, failed invariants, silent log sources | Security operations |
| Weekly | P0/P1 ageing, new exposure | CISO staff |
| Monthly | Scorecards, restore tests, regenerate CVE map | Volume owners |
| Quarterly | Volume review, red team on one invariant set | CISO, risk committee |
| Yearly | Full recovery exercise, board sign-off | Executive team |

**Track:** fill `tier`, `owner`, `status` (met, failed, exception), `last_evidence` and `exception_expires` in [controls.csv](controls.csv), then run `python3 tools/status.py`. A control is green only with an owner and evidence under 90 days old.

**Change a volume:** edit it, then run `python3 tools/build_master.py`. It rebuilds the register, keeps your tracking entries and reports broken links and duplicate IDs.

**Start with** Tier 0 and payments. Do not try to evidence everything in the first quarter.

## 6. Not yet written

| Gap | Partial cover today |
|---|---|
| Identity | [system.md](system.md) access controls, [bank-defense-plan.md](bank-defense-plan.md) ring 2 |
| Data and privacy | [bank-defense-plan.md](bank-defense-plan.md) ring 4, [protocol.md](protocol.md) |
| People and fraud | [bank-defense-plan.md](bank-defense-plan.md), [service.md](service.md) |
| Governance, budget, insurance, ransom decisions | [bank-defense-plan.md](bank-defense-plan.md) sections 0 and 9 |

## 7. Before relying on this

This is a draft baseline. It has not been validated against your environment or reviewed by legal, compliance or an independent red team. Walk one payment end to end through every volume first.
