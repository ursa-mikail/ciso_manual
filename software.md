# CISO Manual, Volume 3: SOFTWARE

**Scope:** every line of code the bank writes, buys, imports or lets an AI generate
**Owner:** Group CISO. **Co-owner:** CTO / Head of Engineering
**Version:** 1.0, 24 December 2026. Regenerate the CVE data monthly. Review quarterly.
**Keywords:** MUST is mandatory. SHOULD needs a written reason to skip.

---

## 0. Act on these first

| Item | Action |
|---|---|
| **NemesIIS (CVE-2026-142748), IIS2Bleed (CVE-2026-145705), CVE-2026-105519** ([exploitation analysis](https://eset.com/blog/en/research/iis-servers-siege-week-nemesiis-exploitation/)) | Apply both December Microsoft updates, restart, hunt for web shells, then rotate ASP.NET machine keys. [Stolen keys outlast the patch](https://www.helpnetsecurity.com/2026/12/10/nemesiis-cve-2026-142748-exploitation/). |
| **Vite (CVE-2026-140097)** | Find exposed development servers. Patch and take them off the internet. |
| **Package and CI compromises** ([self-spreading npm worm, August](https://www.microsoft.com/en-us/security/blog/2026/08/04/chaindrop); [HashiCorp automation accounts, December](https://thehackernews.com/2026/12/recap-microsoft-iis-0-day-iphone.html)) | Pin versions, block install scripts by default, pause automatic upgrades of affected tools, rotate CI secrets. |

---

## 1. Doctrine

1. **Kill classes, not bugs.** A fix closes one CVE. A safe default closes a family.
2. **Exploitation beats volume.** Rank by what attackers use, not by what scanners count.
3. **All software is untrusted until proven,** including vendor, open-source and AI-written code.
4. **Assume an unfixed flaw exists** in every running application. Design so it yields little.

### Software invariants

| ID | Invariant |
|---|---|
| SW-1 | Every running artifact traces to reviewed source, a known build and a list of components. |
| SW-2 | No person or agent can put code into production alone. |
| SW-3 | No build job holds long-lived production secrets. |
| SW-4 | Every request is authorized on the server, for that object and that action. |
| SW-5 | No known-exploited flaw ships, or stays exposed past its deadline. |
| SW-6 | Every release can be rolled back or switched off. |

**Boundaries:** host patching is in [system.md](system.md), network shielding in [network.md](network.md), pipeline hosting and secrets service in [infra.md](infra.md), firmware in [hardware.md](hardware.md), SaaS and suppliers in [service.md](service.md), cryptographic choices in [protocol.md](protocol.md).

---

## 2. The CVE landscape, 1999 to 2026

### How this was measured

- Source: the official [CVE List](https://github.com/CVEProject/cvelistV5), snapshot of 24 December 2026, and the [CISA Known Exploited Vulnerabilities catalog](https://github.com/cisagov/kev-data) version 2026.12.23.
- 453,561 records, less 19,583 not in published state, leaves **433,978**. Each has exactly one family.
- **247,440 (57%)** are classified from the CWE identifier in the record. **166,470 (38%)** are inferred from the description text. **20,068 (5%)** state no usable weakness (U0, U1, U2).
- Text inference agreed with official CWE labels about **69%** of the time on a 6,000-record sample, measured where a text rule fired. Treat family totals as indicative and individual inferred rows as provisional.
- Years are the year in the CVE ID, not the year of discovery.
- Files: [data/cve_family_map.csv.gz](data/cve_family_map.csv.gz) (every published CVE), [data/cve_stats.json](data/cve_stats.json), [tools/classify_cves.py](tools/classify_cves.py) (uses the CWE 4.14 hierarchy bundled with the `cwe2` package).

### Family table

| ID | Family | 1999-2009 | 2010-2019 | 2020 on | All CVEs | Share | KEV | KEV per 1,000 |
|---|---|--:|--:|--:|--:|--:|--:|--:|
| F01 | Memory safety | 2,217 | 13,995 | 52,528 | 68,740 | 15.8% | 434 | 6.3 |
| F02 | Numeric and calculation | 125 | 373 | 3,657 | 4,155 | 1.0% | 27 | 6.5 |
| F03 | Server-side injection | 14,174 | 16,904 | 33,270 | 64,348 | 14.8% | 350 | 5.4 |
| F04 | Cross-site scripting | 5,434 | 11,278 | 39,335 | 56,047 | 12.9% | 37 | 0.7 |
| F05 | Web request and trust boundary | 880 | 5,872 | 16,411 | 23,163 | 5.3% | 49 | 2.1 |
| F06 | Path, file and search order | 3,530 | 4,066 | 19,088 | 26,684 | 6.1% | 186 | 7.0 |
| F07 | Deserialization and object manipulation | 9 | 299 | 4,439 | 4,747 | 1.1% | 79 | 16.6 |
| F08 | Authentication and session | 2,785 | 9,436 | 17,640 | 29,861 | 6.9% | 180 | 6.0 |
| F09 | Authorization and privilege | 2,150 | 7,962 | 43,946 | 54,058 | 12.5% | 200 | 3.7 |
| F10 | Information exposure | 1,016 | 3,634 | 12,823 | 17,473 | 4.0% | 50 | 2.9 |
| F11 | Cryptography and data protection | 1,052 | 3,133 | 7,057 | 11,242 | 2.6% | 28 | 2.5 |
| F12 | Input validation (generic) | 340 | 1,846 | 8,290 | 10,476 | 2.4% | 84 | 8.0 |
| F13 | Resource exhaustion and lifecycle | 3,779 | 6,988 | 18,022 | 28,789 | 6.6% | 43 | 1.5 |
| F14 | Concurrency and timing | 153 | 442 | 3,851 | 4,446 | 1.0% | 21 | 4.7 |
| F15 | Logic, error handling and workflow | 2 | 220 | 5,526 | 5,748 | 1.3% | 43 | 7.5 |
| F16 | Configuration, defaults and leftovers | 59 | 125 | 953 | 1,137 | 0.3% | 8 | 7.0 |
| F17 | Supply chain and malicious code | 191 | 1,078 | 998 | 2,267 | 0.5% | 16 | 7.1 |
| F18 | Hardware and firmware design | 0 | 10 | 252 | 262 | 0.1% | 3 | 11.5 |
| F19 | AI and model-specific | 0 | 0 | 168 | 168 | 0.0% | 0 | 0.0 |
| F20 | Other CWE | 0 | 5 | 94 | 99 | 0.0% | 0 | 0.0 |
| U1 | Weakness not disclosed | 991 | 3,124 | 741 | 4,856 | 1.1% | 14 | 2.9 |
| U2 | Linux kernel fix, weakness not stated | 0 | 8 | 6,380 | 6,388 | 1.5% | 0 | 0.0 |
| U0 | Unclassified | 1,938 | 3,654 | 3,232 | 8,824 | 2.0% | 15 | 1.7 |
| | **Total** | **40,825** | **94,452** | **298,701** | **433,978** | **100%** | **1,867** | **4.3** |

### What the data says

1. **Volume exploded.** CVE IDs from 2026 number 117,170, against 43,811 for 2025. Any process that reviews each CVE by hand has already failed.
2. **Volume is not risk.** Cross-site scripting is 12.9% of CVEs but 2.0% of KEV entries.
3. **Five families carry most observed exploitation.** Memory safety, injection, authorization, path handling and authentication account for 72% of KEV entries.
4. **Deserialization is small and dangerous.** It has 16.6 KEV entries per 1,000 CVEs, against 4.3 overall.

**Caveats.** Many malicious packages never receive a CVE, so F17 badly understates supply chain risk. Flaws in your own code do not appear at all. KEV records confirmed exploitation that CISA knows about, so it undercounts, and especially for flaws in bespoke web applications. Old CVEs have had longer to be exploited. CVE counts also reflect who reports: more numbering authorities and the Linux kernel's assignment practice inflate recent years.

---

## 3. Coverage test

> **19 weakness families x 6 control points = 114 cells. Each has a control with evidence under 90 days old, or a signed, expiring exception.**

Control points: **Design, Code, Build, Test, Release, Run.** F20, U0, U1 and U2 are handled by the residual rule in section 6.

The [2026 CWE Top 25](https://cwe.mitre.org/top25/archive/2026/2026_cwe_top25.html) all fall inside these families. Use it as the training and test-rule priority list.

---

## 4. Family playbooks

**Priority A** = the five families with most KEV entries, plus deserialization and supply chain.

| Family (key CWEs) | Eliminate by design (MUST) | Prove it | Catch or contain at run time |
|---|---|---|---|
| **F01 Memory** (787, 416, 125, 121, 122) **A** | Memory-safe language for new code. Roadmap for exposed C and C++ | Fuzzing, sanitizers, compiler hardening flags | CFI, ASLR, sandbox, crash triage |
| **F02 Numeric** (190, 191, 369) | Checked arithmetic. Decimal types for money | Boundary and property tests | Reconciliation, limit alerts |
| **F03 Injection** (89, 78, 77, 94) **A** | Parameterized queries, no shell calls, no `eval` | Static and dynamic analysis, blocking | WAF, egress deny, process lineage |
| **F04 XSS** (79) | Auto-escaping templates, strict CSP, Trusted Types | Lint bans on raw HTML sinks | CSP violation reports |
| **F05 Web trust** (352, 918, 601, 444) | Anti-CSRF defaults, outbound URL allowlist, one HTTP parser policy | Abuse-case tests | Block metadata access, egress logs |
| **F06 Path and file** (22, 434, 427) **A** | Server-generated names, storage outside the web root, no execute on uploads | Traversal and upload tests | File integrity, web shell detection |
| **F07 Deserialization** (502, 915, 1321) **A** | Data-only formats, strict schemas, no native object deserialization from input | Banned-API rules | Keys protected and rotatable |
| **F08 Authentication** (306, 287, 288, 798) **A** | One central identity service, deny by default, passkeys | Every route tested unauthenticated | Anomalous login and token use |
| **F09 Authorization** (284, 862, 863, 269) **A** | Central policy engine, object-level checks | Two-user tests on every object type | Bulk and cross-tenant access alerts |
| **F10 Exposure** (200, 532, 209) | Field-level allowlists, generic errors | Response and log scanning | Data loss monitoring |
| **F11 Cryptography** (295, 327, 338, 347) | Approved libraries only, no custom algorithms | Crypto inventory, certificate validation tests | See [protocol.md](protocol.md) |
| **F12 Input validation** (20, 129) | Typed schemas at every boundary | Fuzz APIs against schema | Rejected-input rates |
| **F13 Resource** (400, 770, 401) | Quotas, timeouts, size limits, bounded queues | Load and abuse tests | Rate limits, autoscale caps |
| **F14 Concurrency** (362, 367) | Idempotency keys, atomic ledger operations | Concurrent replay tests on payments | Duplicate transaction detection |
| **F15 Logic** (693, 754, 840) | Threat model and state machine for money flows, fail closed | Misuse cases, red team | Business invariant monitors |
| **F16 Configuration** (1188, 489) | Secure defaults in templates, no debug in production | Configuration as code scans | Drift detection |
| **F17 Supply chain** (506, 494, 829) **A** | Section 5 | Provenance verification | Egress deny, behavior monitoring |
| **F18 Hardware and firmware** | See [hardware.md](hardware.md) | Firmware inventory | Attestation |
| **F19 AI and models** (1427) | No direct authority from model output, tool allowlists, isolate untrusted input | Adversarial and injection testing | Action logging, spend limits, kill switch |

### Run column defaults

Every exposed application MUST also have: logging of authentication and authorization decisions, a virtual patch path, a feature kill switch and an owner on call.

---

## 5. Lifecycle controls

### Design
| ID | Requirement | Evidence |
|---|---|---|
| SW-DES-1 | Threat model for new services and material changes | Linked to the change record |
| SW-DES-2 | Approved frameworks that make Priority A safe by default | Adoption rate per service |

### Code
| ID | Requirement | Evidence |
|---|---|---|
| SW-COD-1 | Protected branches, signed commits, independent review | Policy test |
| SW-COD-2 | Secret scanning before commit and on push | Seeded secret is blocked |
| SW-COD-3 | AI-generated code gets the same review and tests. A second model is not a second person | Review records |

### Build and supply chain
| ID | Requirement | Evidence |
|---|---|---|
| SW-BLD-1 | Dependencies come through an internal proxy, pinned with hashes | Direct registry access fails |
| SW-BLD-2 | Delay adoption of new releases by at least 14 days. Security fixes use an expedited review | Proxy policy |
| SW-BLD-3 | Install scripts off by default | Build configuration |
| SW-BLD-4 | Short-lived, isolated runners with short-lived credentials and egress allowlist | Exfiltration test fails |
| SW-BLD-5 | CI actions and images pinned by digest | Pipeline lint |
| SW-BLD-6 | SBOM and signed provenance per artifact, aiming at [SLSA](https://slsa.dev/) Build Level 3 | Admission control rejects unsigned |

### Test
| ID | Requirement | Evidence |
|---|---|---|
| SW-TST-1 | Static, dependency, secret and infrastructure scans on every change | Pipeline logs |
| SW-TST-2 | Dynamic and API authorization testing for exposed services | Test report |
| SW-TST-3 | Independent penetration test yearly and after major change for Tier 0/1 | Findings tracked to closure |

### Release and run
| ID | Requirement | Evidence |
|---|---|---|
| SW-REL-1 | Staged rollout with automatic rollback | Drill |
| SW-RUN-1 | Live inventory answers "where is component X?" within 15 minutes | Timed drill |
| SW-RUN-2 | No unsupported runtime, framework or library in exposed services | Support-date report |
| SW-RUN-3 | Published vulnerability disclosure channel | Test submission |

Use [NIST SSDF (SP 800-218)](https://csrc.nist.gov/projects/ssdf) as the process baseline and [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) as the application test standard.

---

## 6. Triage: from 400,000 CVEs to today's list

Apply in order. Stop at the first match.

| Step | Question | Result |
|---|---|---|
| 1 | Do we run the affected component? | No: record and close. Unknown: inventory failure, escalate |
| 2 | Is it in KEV, or exploited against us or peers? | P0 if exposed with full control, else P1 |
| 3 | Is it exposed and automatable? | P1 |
| 4 | High exploitation probability ([EPSS](https://www.first.org/epss/)), or Tier 0/1? | P2 |
| 5 | Otherwise | P3 |

Deadlines are in [system.md](system.md) section 5.6.

- **Reachability** may lower priority by one step, with evidence. It never lowers a KEV item on an exposed service.
- **Severity score alone** never sets priority.
- **Residual rule:** a U0, U1, U2 or F20 record gets the same five steps. A missing weakness label is not low risk.
- **Malicious packages are incidents, not patches.** Isolate, rotate secrets and rebuild.
- **Vendor software:** contracts MUST require an SBOM, exploited-flaw notification within 24 hours and a fix or mitigation deadline.

---

## 7. Compromise playbook

1. Declare. Freeze the affected pipeline and deployments.
2. Shield: disable the feature, block the route or remove exposure.
3. Preserve logs, artifacts and runner images.
4. Find every build and host that received the bad code, using SBOM and provenance.
5. Rotate every secret those could read, including signing and machine keys.
6. Rebuild from clean source on clean runners.
7. Fix the class, not only the instance. Add a test that fails on recurrence.
8. Report on the regulatory clock.

---

## 8. Scorecard

| Measure | Target |
|---|---|
| Services with owner, SBOM and provenance | 100% Tier 0/1 |
| P0 and P1 closed on time | 100% |
| New exposed code on secure-by-default frameworks | 100% |
| Recurrence of a fixed weakness in the same service | 0 |
| Long-lived CI secrets | 0 |
| Coverage cells without fresh evidence | 0 |

---

## 9. Definition of done

- [ ] All 114 cells filled or excepted
- [ ] Invariants SW-1 to SW-6 tested
- [ ] A simulated malicious dependency was stopped
- [ ] A "where is component X?" drill met 15 minutes
- [ ] CVE map regenerated within the last 31 days

**Residual risk.** Unknown flaws, trusted-maintainer compromise and business logic no tool understands. The answer is containment, review by people and tested rollback.

**Next:** [hardware.md](hardware.md)
