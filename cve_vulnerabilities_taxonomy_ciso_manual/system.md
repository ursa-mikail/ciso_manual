# system.md — CISO Manual, Volume 1: Systems

[← Master list](README.md) · all CVE links: [cve/system.csv.gz](cve/system.csv.gz)

**Scope:** operating systems, kernels, hypervisors, container runtimes, privileged system services, drivers, endpoints, servers and mobile OS.
**Data as of:** 24 Dec 2026 · CVEProject/cvelistV5 · CISA KEV 2026.12.23 · **Review:** quarterly, and after any system-level incident

---

## Taxonomy

```mermaid
flowchart LR
  R["System CVEs"]
  R --> G0["Memory"]
  G0 --> L0_0["SC01 Spatial memory: 12,234"]
  G0 --> L0_1["SC02 Temporal memory: 11,419"]
  G0 --> L0_2["SC03 Integer: 1,405"]
  R --> G1["Access"]
  G1 --> L1_0["SC04 Privilege / access: 9,811"]
  G1 --> L1_1["SC05 Authentication: 1,616"]
  G1 --> L1_2["SC06 Path / link: 1,574"]
  R --> G2["Input"]
  G2 --> L2_0["SC07 Injection: 1,949"]
  G2 --> L2_1["SC12 Parsing / SSRF: 193"]
  R --> G3["Behaviour"]
  G3 --> L3_0["SC08 Races: 2,113"]
  G3 --> L3_1["SC09 Availability: 3,845"]
  G3 --> L3_2["SC10 Info leak: 2,239"]
  G3 --> L3_3["SC11 Crypto / trust: 715"]
  R --> G4["Other"]
  G4 --> L4_0["SC00 Unclassified: 11,951"]
```

## 0. The promise, stated honestly

No plan is breach-proof: unknown flaws exist, and CVE records only what was reported and assigned. What this manual guarantees is **no orphans**:

1. Every published CVE is routed to a domain volume and, for systems, to a control (SC01–SC12).
2. A CVE that fits no control lands in **SC00**, which is covered by the universal baseline (§3). It is never dropped.
3. Every control has a test. An untested control counts as absent.
4. Prevention is assumed to fail, so every control also has detection and recovery.

**Design rule:** kill vulnerability classes first, shrink exposure second, patch third, detect and recover always.

## 1. What the record says

453,786 records scanned: 434,197 published, 19,589 rejected. CVE numbering starts in 1999 (including some older flaws).

| Domain | Published CVEs | In KEV | Volume |
|---|---:|---:|---|
| Software | 312,549 | 984 | software.md |
| **System** | **61,064** | **483** | **this file** |
| Network / infra | 26,713 | 283 | network.md |
| Hardware / firmware | 25,599 | 77 | hardware.md |
| Protocol / algorithm | 4,461 | 14 | protocol.md |
| Service | 3,811 | 26 | service.md |

**Read this before quoting numbers.** Domain and control are assigned by rules (CWE first, then wording), not by hand review, and their precision has not been measured. Of system CVEs, 20,707 are mapped by CWE, 28,406 by wording and 11,951 (19.6%) are SC00. 31,832 carry no CVSS score in the record, so never prioritise on CVSS alone. Example of a limit: EternalBlue (CVE-2017-0144) is a memory bug, but its public text does not say so, so it sits in SC00.

### System CVEs by control

| ID | Class | CVEs | KEV | Critical (≥9) | High (7–8.9) |
|---|---|---:|---:|---:|---:|
| SC01 | Spatial memory safety | 12,234 | 115 | 504 | 3,654 |
| SC02 | Temporal memory safety, object lifetime | 11,419 | 95 | 405 | 3,846 |
| SC03 | Integer and arithmetic | 1,405 | 17 | 74 | 568 |
| SC04 | Privilege and access control | 9,811 | 94 | 207 | 2,947 |
| SC05 | Authentication and credentials | 1,616 | 17 | 128 | 333 |
| SC06 | Path, link and search order | 1,574 | 26 | 58 | 728 |
| SC07 | Command and input injection | 1,949 | 35 | 181 | 771 |
| SC08 | Concurrency and races | 2,113 | 11 | 49 | 891 |
| SC09 | Availability | 3,845 | 5 | 47 | 597 |
| SC10 | Information leak | 2,239 | 10 | 37 | 181 |
| SC11 | Crypto, trust and update integrity | 715 | 3 | 40 | 208 |
| SC12 | Unsafe parsing, objects, server requests | 193 | 4 | 24 | 82 |
| SC00 | Unclassified | 11,951 | 51 | 305 | 2,250 |

### By era (CVE ID year)

| Era | System CVEs | Leading classes | Lesson that still binds |
|---|---:|---|---|
| 1999–2004 | 1,243 | SC00, SC01, SC04 | Network-reachable daemons spread worms: turn off what you do not use. |
| 2005–2009 | 2,809 | SC01, SC09, SC00 | Exploit mitigations (ASLR, DEP) and patch cadence become mandatory. |
| 2010–2014 | 3,538 | SC01, SC00, SC09 | Shellshock: old trusted components are attack surface. |
| 2015–2019 | 9,794 | SC01, SC04, SC02 | EternalBlue, Dirty COW: a fix that is not deployed protects nobody. |
| 2020–2024 | 18,351 | SC02, SC04, SC00 | sudo, polkit, nf_tables: assume local users can become root. |
| 2025–26 | 25,329 | SC00, SC02, SC01 | Two years exceed any earlier five: triage must be automated. |

## 2. Governance

| Role | Accountable for |
|---|---|
| CISO | Risk appetite, exceptions above High, board reporting |
| Platform owners (Windows, Linux, Apple, mobile, virtualisation) | Baselines, patching, evidence |
| Vulnerability management | Intake, triage, SLA clock |
| Detection & response | Detections, forensic triage, containment |
| Internal audit / red team | Independent testing of §5 |

**Non-negotiables:** no asset without an owner; no unsupported OS without a dated exit plan and isolation; no permanent exception; no shared local admin password; no production change without a rollback.

<a id="baseline"></a>
## 3. Universal baseline (covers every system CVE, SC00 included)

| # | Control | Done means | Target |
|---|---|---|---|
| B1 | Inventory: OS, build, kernel, drivers, packages, owner, exposure | Reconciled daily against EDR, CMDB, cloud and DHCP | ≥ 98% |
| B2 | Hardened golden images (CIS or DISA STIG), rebuilt not repaired | Drift detected and reverted | ≥ 95% compliant |
| B3 | Patching in rings: canary → 10% → all | SLA in §4 met | ≥ 95% in SLA |
| B4 | Least privilege: no standing admin, MFA for all admin paths | Just-in-time elevation, unique local passwords (Windows LAPS) | 100% |
| B5 | Attack surface: remove unused services, modules, ports | Default-deny host firewall | 100% of servers |
| B6 | Application control: only trusted code runs | WDAC/App Control, fapolicyd, Gatekeeper, enforced | Tier 0 first, then all servers |
| B7 | Boot and kernel integrity | Secure Boot, TPM measured boot, signed modules, disk encryption | ≥ 98% |
| B8 | Telemetry off-host | EDR plus auditd/Sysmon to central, tamper-alerted | ≥ 98%, 1-year retention |
| B9 | Segmentation and tiering | Tier 0 admin only from dedicated workstations | No exceptions |
| B10 | Recovery | Immutable, offline-capable backups; restore tested | Quarterly pass |

## 4. Triage and remediation SLA

Signals, in order: **exploited (KEV or own telemetry) → exposed → automatable → technical impact → asset tier**. EPSS and CVSS break ties.

| Tier | Condition | Contain | Fix |
|---|---|---|---|
| P0 | Exploited, exposed, full control | 24 h | 72 h, plus compromise assessment |
| P1 | Exploited (other), or exposed critical | 72 h | 14 days |
| P2 | High on Tier 0/1, or public exploit | 7 days | 30 days |
| P3 | Everything else | — | Next cycle, ≤ 90 days |

"Fix" means patch, remove, disable or isolate, verified by rescan. CISA BOD 26-04 uses a comparable risk model for US federal agencies; these tiers are this manual's own, not a copy.

**Zero-day, no patch:** (1) identify affected assets from B1; (2) cut exposure; (3) disable the vulnerable feature or module; (4) deploy detection; (5) hunt backwards at least 30 days; (6) set a daily review until patched.

## 5. Control playbooks

<a id="sc01"></a>
### SC01 · Spatial memory safety
- **Eliminate:** memory-safe languages for new system code (Rust, Go, Swift); require suppliers to publish a memory-safety roadmap.
- **Harden:** ASLR, DEP/NX, CFG/CET/PAC/BTI/MTE where supported; compile with `-fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now`; fuzz with ASan.
- **Detect:** crash clusters, child processes from network daemons, RWX memory allocation.
- **Test:** `checksec` on shipped binaries; Exploit Protection policy export on Windows.

<a id="sc02"></a>
### SC02 · Temporal safety and lifetime
- **Eliminate:** ownership-safe languages; hardened allocators.
- **Harden:** restrict reachable kernel surface: `kernel.unprivileged_bpf_disabled=1`, limit unprivileged user namespaces, blacklist unused modules, seccomp; browser and hypervisor auto-update.
- **Detect:** kernel oops/bugcheck trends; unexpected module loads.
- **Test:** unprivileged process cannot reach disabled subsystems.

<a id="sc03"></a>
### SC03 · Integer and arithmetic
- **Eliminate:** checked arithmetic (`__builtin_mul_overflow`, Rust `checked_*`); validate lengths before allocation.
- **Harden/test:** UBSan and fuzzing in CI; kernel `panic_on_oops` where availability design allows.

<a id="sc04"></a>
### SC04 · Privilege and access control
- **Eliminate:** remove SUID binaries and local admin rights you do not need.
- **Harden:** SELinux/AppArmor enforcing; UAC, Credential Guard, LSA protection, vulnerable-driver blocklist; `sudo` allow-lists, no wildcard rules.
- **Detect:** new admins, SUID files or services; token manipulation; `sudoers` changes.
- **Test:** quarterly local privilege-escalation exercise from a standard user.

<a id="sc05"></a>
### SC05 · Authentication and credentials
- **Eliminate:** passwordless or phishing-resistant MFA; no default or hard-coded secrets.
- **Harden:** SSH keys or certificates only, `PermitRootLogin no`; RDP with NLA behind a gateway; disable NTLMv1 and audit toward Kerberos.
- **Detect:** password spray, impossible logons, service accounts used interactively.
- **Test:** secret scan of images; attempt password login and expect refusal.

<a id="sc06"></a>
### SC06 · Path, link and search order
- **Harden:** `fs.protected_symlinks=1`, `fs.protected_hardlinks=1`, private temp directories; quoted service paths; no user-writable directory in privileged search paths.
- **Detect:** DLL loads from user-writable locations; link creation targeting system files.
- **Test:** ACL sweep of service binaries and PATH entries.

<a id="sc07"></a>
### SC07 · Command and input injection
- **Eliminate:** no shell from privileged code; pass argument arrays.
- **Harden:** constrained PowerShell with script-block logging; patch shells and management agents as Tier 0.
- **Detect:** management or web processes spawning `sh`, `bash`, `cmd`, `powershell`.
- **Test:** injection cases against every admin interface.

<a id="sc08"></a>
### SC08 · Races and concurrency
- **Eliminate:** atomic, descriptor-based file operations (`openat2`, `O_NOFOLLOW`).
- **Harden:** race bugs are hard to block, so **patch speed is the control**; use live patching for kernels.
- **Test:** ThreadSanitizer/KCSAN for code you own; measure reboot-pending age.

<a id="sc09"></a>
### SC09 · Availability
- **Harden:** cgroup, quota and rate limits; watchdogs; N+1 across failure domains; staged updates, including security-agent content.
- **Detect:** crash loops, resource exhaustion.
- **Test:** kill a node; restore from backup inside RTO.

<a id="sc10"></a>
### SC10 · Information leak
- **Harden:** `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, restricted ptrace, encrypted or disabled crash dumps and swap; verify TLS certificates in managed mobile apps.
- **Detect:** access to credential stores and dumps.
- **Test:** unprivileged read attempts on secrets and kernel addresses.

<a id="sc11"></a>
### SC11 · Crypto, trust and update integrity
- **Eliminate:** only signed packages from pinned repositories; SBOM and provenance for images.
- **Harden:** maintain revocation lists (Secure Boot DBX), retire weak algorithms, plan post-quantum migration (ML-KEM, ML-DSA) for long-lived trust.
- **Detect/test:** unsigned install attempts must fail and alert.

<a id="sc12"></a>
### SC12 · Unsafe parsing, objects and server requests
- **Harden:** sandbox parsers and preview handlers; disable unused file handlers; block server egress by default, including cloud metadata paths.
- **Test:** malformed-file and SSRF cases against local agents and consoles.

<a id="sc00"></a>
### SC00 · Unclassified
Apply §3 and §4 in full. Each quarter, hand-review SC00 items that are in KEV (51) and re-map them; improve the rules in `scan.py`.

## 6. Platform minimums

| Platform | Minimum |
|---|---|
| Windows | CIS/STIG, Credential Guard, LSA protection, ASR rules, App Control, LAPS, SMBv1 removed, SMB signing |
| Linux | SELinux/AppArmor, signed modules, lockdown mode, auditd, live patching, sysctls in §5 |
| macOS | MDM, SIP, Gatekeeper, FileVault, rapid updates |
| iOS / Android | MDM, minimum OS version gate, no jailbroken/rooted access, Play Protect or app vetting |
| Hypervisors | Isolated management network, MFA, no domain-join shortcuts to Tier 0, patch as Tier 0 |
| Containers | Rootless, no privileged pods, read-only root, seccomp, admission control, patched runtime |
| Legacy / OT hosts | Dated exit, isolation, allow-listing, one-way or brokered access |

## 7. Detect and respond

1. **Declare** on: exploitation of a KEV item, EDR tampering, unknown kernel module or driver, Tier 0 anomaly.
2. **Contain:** isolate host, revoke sessions and keys; capture memory **before** reboot.
3. **Eradicate:** reimage from golden image; rotate secrets; check firmware when kernel-level access occurred.
4. **Recover:** restore from verified backup; heightened monitoring for 30 days.
5. **Learn:** map to SC ID, record which control failed, add a test.

## 8. Metrics for the board

| Metric | Target |
|---|---|
| Inventory and EDR coverage | ≥ 98% |
| P0 fixed within 72 h | 100% |
| Exploited CVEs open past SLA | 0 |
| Unsupported OS instances | Falling to 0 |
| Standing admin accounts | 0 outside break-glass |
| Restore test success | 100% |
| Exceptions past expiry | 0 |

**Exception record:** asset, CVE, reason, compensating control, owner, approver, expiry (≤ 90 days).

## 9. First 90 days

- **Days 0–30:** B1 inventory; clear exposed KEV items; isolate unsupported systems; EDR gaps.
- **Days 31–60:** golden images; admin tiering and MFA; SLA dashboard; backup restore test.
- **Days 61–90:** application control on Tier 0; privilege-escalation exercise; zero-day tabletop; first board report.

## 10. Keep coverage true

```bash
git clone --depth 1 https://github.com/CVEProject/cvelistV5.git
curl -sSo kev.json https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json
python3 tools/run.py cvelistV5/cves kev.json cve_domain_map.csv.gz   # resumable
```
Run it daily. Alert on every new KEV row in any domain, and on growth in SC00. Delete `parts/` before each fresh run.

`cve/*.csv.gz` hold one row per record: ID, state, domain, control, mapping basis, CWEs, CVSS, KEV flag.

---

## Appendix · Known-exploited CVEs with references (483)

| Class | CVE | NVD | Product | Reference |
|---|---|---|---|---|
| SC00 | [CVE-2009-1537](https://www.cve.org/CVERecord?id=CVE-2009-1537) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2009-1537) | Microsoft DirectX | [advisory](https://docs.microsoft.com/en-us/security-updates/securitybulletins/2009/ms09-028) |
| SC00 | [CVE-2011-3402](https://www.cve.org/CVERecord?id=CVE-2011-3402) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2011-3402) | Microsoft Windows | [advisory](http://secunia.com/advisories/49121) |
| SC00 | [CVE-2013-0648](https://www.cve.org/CVERecord?id=CVE-2013-0648) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2013-0648) | Adobe Flash Player | [advisory](http://rhn.redhat.com/errata/RHSA-2013-0574.html) |
| SC00 | [CVE-2014-4114](https://www.cve.org/CVERecord?id=CVE-2014-4114) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-4114) | Microsoft Windows | [advisory](http://blogs.technet.com/b/srd/archive/2014/10/14/accessing-risk-for-the-october-2014-security-updates.aspx) |
| SC00 | [CVE-2014-6352](https://www.cve.org/CVERecord?id=CVE-2014-6352) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-6352) | Microsoft Windows | [advisory](https://exchange.xforce.ibmcloud.com/vulnerabilities/97714) |
| SC00 | [CVE-2015-0311](https://www.cve.org/CVERecord?id=CVE-2015-0311) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-0311) | Adobe Flash Player | [advisory](http://security.gentoo.org/glsa/glsa-201502-02.xml) |
| SC00 | [CVE-2015-7645](https://www.cve.org/CVERecord?id=CVE-2015-7645) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-7645) | Adobe Flash Player | [advisory](http://rhn.redhat.com/errata/RHSA-2015-1913.html) |
| SC00 | [CVE-2016-0185](https://www.cve.org/CVERecord?id=CVE-2016-0185) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-0185) | Microsoft Windows | [advisory](https://docs.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-059) |
| SC00 | [CVE-2016-3393](https://www.cve.org/CVERecord?id=CVE-2016-3393) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-3393) | Microsoft Windows | [advisory](http://www.securitytracker.com/id/1036988) |
| SC00 | [CVE-2016-7256](https://www.cve.org/CVERecord?id=CVE-2016-7256) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-7256) | Microsoft Windows | [advisory](https://twitter.com/da5ch0/status/820161895269277696) |
| SC00 | [CVE-2017-0143](https://www.cve.org/CVERecord?id=CVE-2017-0143) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-0143) | Microsoft Windows | [advisory](https://www.exploit-db.com/exploits/41891/) |
| SC00 | [CVE-2017-0144](https://www.cve.org/CVERecord?id=CVE-2017-0144) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-0144) | Microsoft SMBv1 | [advisory](https://www.exploit-db.com/exploits/42031/) |
| SC00 | [CVE-2017-0145](https://www.cve.org/CVERecord?id=CVE-2017-0145) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-0145) | Microsoft SMBv1 | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2017-0145) |
| SC00 | [CVE-2017-0146](https://www.cve.org/CVERecord?id=CVE-2017-0146) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-0146) | Microsoft Windows | [advisory](http://www.securityfocus.com/bid/96707) |
| SC00 | [CVE-2017-0199](https://www.cve.org/CVERecord?id=CVE-2017-0199) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-0199) | Microsoft Office and WordPad | [advisory](http://www.securityfocus.com/bid/97498) |
| SC00 | [CVE-2017-8464](https://www.cve.org/CVERecord?id=CVE-2017-8464) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-8464) | Microsoft Windows | [advisory](https://www.exploit-db.com/exploits/42382/) |
| SC00 | [CVE-2017-17562](https://www.cve.org/CVERecord?id=CVE-2017-17562) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-17562) | Embedthis GoAhead | [advisory](https://github.com/elttam/advisories/tree/master/CVE-2017-17562) |
| SC00 | [CVE-2019-0903](https://www.cve.org/CVERecord?id=CVE-2019-0903) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-0903) | Microsoft Graphics Device Interface (GDI) | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0903) |
| SC00 | [CVE-2019-6223](https://www.cve.org/CVERecord?id=CVE-2019-6223) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-6223) | Apple iOS and macOS | [advisory](https://support.apple.com/HT209521) |
| SC00 | [CVE-2020-9934](https://www.cve.org/CVERecord?id=CVE-2020-9934) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-9934) | Apple iOS, iPadOS, and macOS | [advisory](https://support.apple.com/HT211289) |
| SC00 | [CVE-2021-1647](https://www.cve.org/CVERecord?id=CVE-2021-1647) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-1647) | Microsoft Defender | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-1647) |
| SC00 | [CVE-2021-1675](https://www.cve.org/CVERecord?id=CVE-2021-1675) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-1675) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-1675) |
| SC00 | [CVE-2021-1870](https://www.cve.org/CVERecord?id=CVE-2021-1870) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-1870) | Apple iOS, iPadOS, and macOS | [advisory](https://support.apple.com/en-us/HT212147) |
| SC00 | [CVE-2021-1871](https://www.cve.org/CVERecord?id=CVE-2021-1871) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-1871) | Apple iOS, iPadOS, and macOS | [advisory](https://support.apple.com/en-us/HT212147) |
| SC00 | [CVE-2021-36942](https://www.cve.org/CVERecord?id=CVE-2021-36942) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-36942) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-36942) |
| SC00 | [CVE-2021-43890](https://www.cve.org/CVERecord?id=CVE-2021-43890) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-43890) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-43890) |
| SC00 | [CVE-2022-34713](https://www.cve.org/CVERecord?id=CVE-2022-34713) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-34713) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-34713) |
| SC00 | [CVE-2022-41049](https://www.cve.org/CVERecord?id=CVE-2022-41049) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-41049) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-41049) |
| SC00 | [CVE-2022-44698](https://www.cve.org/CVERecord?id=CVE-2022-44698) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-44698) | Microsoft Defender | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-44698) |
| SC00 | [CVE-2023-32049](https://www.cve.org/CVERecord?id=CVE-2023-32049) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-32049) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-32049) |
| SC00 | [CVE-2023-32409](https://www.cve.org/CVERecord?id=CVE-2023-32409) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-32409) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213758) |
| SC00 | [CVE-2023-36025](https://www.cve.org/CVERecord?id=CVE-2023-36025) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-36025) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-36025) |
| SC00 | [CVE-2023-36584](https://www.cve.org/CVERecord?id=CVE-2023-36584) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-36584) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-36584) |
| SC00 | [CVE-2023-37450](https://www.cve.org/CVERecord?id=CVE-2023-37450) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-37450) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213826) |
| SC00 | [CVE-2023-38606](https://www.cve.org/CVERecord?id=CVE-2023-38606) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-38606) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213846) |
| SC00 | [CVE-2023-41990](https://www.cve.org/CVERecord?id=CVE-2023-41990) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-41990) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213606) |
| SC00 | [CVE-2024-21412](https://www.cve.org/CVERecord?id=CVE-2024-21412) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-21412) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-21412) |
| SC00 | [CVE-2024-29988](https://www.cve.org/CVERecord?id=CVE-2024-29988) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-29988) | Microsoft SmartScreen Prompt | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-29988) |
| SC00 | [CVE-2024-38112](https://www.cve.org/CVERecord?id=CVE-2024-38112) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-38112) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38112) |
| SC00 | [CVE-2024-38213](https://www.cve.org/CVERecord?id=CVE-2024-38213) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-38213) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38213) |
| SC00 | [CVE-2024-38217](https://www.cve.org/CVERecord?id=CVE-2024-38217) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-38217) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38217) |
| SC00 | [CVE-2024-43461](https://www.cve.org/CVERecord?id=CVE-2024-43461) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-43461) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-43461) |
| SC00 | [CVE-2024-43572](https://www.cve.org/CVERecord?id=CVE-2024-43572) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-43572) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-43572) |
| SC00 | [CVE-2024-44308](https://www.cve.org/CVERecord?id=CVE-2024-44308) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-44308) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/121752) |
| SC00 | [CVE-2025-26633](https://www.cve.org/CVERecord?id=CVE-2025-26633) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-26633) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26633) |
| SC00 | [CVE-2025-43200](https://www.cve.org/CVERecord?id=CVE-2025-43200) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-43200) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/122173) |
| SC00 | [CVE-2026-21510](https://www.cve.org/CVERecord?id=CVE-2026-21510) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-21510) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-21510) |
| SC00 | [CVE-2026-21513](https://www.cve.org/CVERecord?id=CVE-2026-21513) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-21513) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-21513) |
| SC00 | [CVE-2026-31431](https://www.cve.org/CVERecord?id=CVE-2026-31431) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-31431) | Linux Kernel | [advisory](https://git.kernel.org/stable/c/893d22e0135fa394db81df88697fba6032747667) |
| SC00 | [CVE-2026-32202](https://www.cve.org/CVERecord?id=CVE-2026-32202) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-32202) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-32202) |
| SC00 | [CVE-2026-46300](https://www.cve.org/CVERecord?id=CVE-2026-46300) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-46300) | Linux Kernel | [advisory](https://git.kernel.org/stable/c/3599e6b3cc1ada96883d496a50a210d3afbb6987) |
| SC01 | [CVE-2004-0210](https://www.cve.org/CVERecord?id=CVE-2004-0210) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2004-0210) | Microsoft Windows | [advisory](http://www.us-cert.gov/cas/techalerts/TA04-196A.html) |
| SC01 | [CVE-2008-0015](https://www.cve.org/CVERecord?id=CVE-2008-0015) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2008-0015) | Microsoft Windows | [advisory](http://www.securityfocus.com/bid/35558) |
| SC01 | [CVE-2008-4250](https://www.cve.org/CVERecord?id=CVE-2008-4250) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2008-4250) | Microsoft Windows | [advisory](http://marc.info/?l=bugtraq&m=122703006921213&w=2) |
| SC01 | [CVE-2009-3953](https://www.cve.org/CVERecord?id=CVE-2009-3953) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2009-3953) | Adobe Acrobat and Reader | [advisory](http://www.metasploit.com/modules/exploit/windows/fileformat/adobe_u3d_meshdecl) |
| SC01 | [CVE-2010-1297](https://www.cve.org/CVERecord?id=CVE-2010-1297) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2010-1297) | Adobe Flash Player | [advisory](http://www.vupen.com/english/advisories/2010/1636) |
| SC01 | [CVE-2010-2883](https://www.cve.org/CVERecord?id=CVE-2010-2883) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2010-2883) | Adobe Acrobat and Reader | [advisory](http://lists.opensuse.org/opensuse-security-announce/2010-10/msg00001.html) |
| SC01 | [CVE-2010-4398](https://www.cve.org/CVERecord?id=CVE-2010-4398) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2010-4398) | Microsoft Windows | [advisory](http://isc.sans.edu/diary.html?storyid=9988) |
| SC01 | [CVE-2011-2462](https://www.cve.org/CVERecord?id=CVE-2011-2462) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2011-2462) | Adobe Reader and Acrobat | [advisory](http://lists.opensuse.org/opensuse-security-announce/2012-01/msg00020.html) |
| SC01 | [CVE-2012-0754](https://www.cve.org/CVERecord?id=CVE-2012-0754) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2012-0754) | Adobe Flash Player | [advisory](https://oval.cisecurity.org/repository/search/definition/oval%3Aorg.mitre.oval%3Adef%3A15973) |
| SC01 | [CVE-2012-2034](https://www.cve.org/CVERecord?id=CVE-2012-2034) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2012-2034) | Adobe Flash Player | [advisory](http://rhn.redhat.com/errata/RHSA-2012-0722.html) |
| SC01 | [CVE-2013-3660](https://www.cve.org/CVERecord?id=CVE-2013-3660) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2013-3660) | Microsoft Win32k | [advisory](http://archives.neohapsis.com/archives/fulldisclosure/2013-05/0094.html) |
| SC01 | [CVE-2013-3918](https://www.cve.org/CVERecord?id=CVE-2013-3918) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2013-3918) | Microsoft Windows | [advisory](http://www.us-cert.gov/ncas/alerts/TA13-317A) |
| SC01 | [CVE-2014-6332](https://www.cve.org/CVERecord?id=CVE-2014-6332) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-6332) | Microsoft Windows | [advisory](https://www.exploit-db.com/exploits/37668/) |
| SC01 | [CVE-2014-9163](https://www.cve.org/CVERecord?id=CVE-2014-9163) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-9163) | Adobe Flash Player | [advisory](http://helpx.adobe.com/security/products/flash-player/apsb14-27.html) |
| SC01 | [CVE-2015-2387](https://www.cve.org/CVERecord?id=CVE-2015-2387) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-2387) | Microsoft ATM Font Driver | [advisory](https://docs.microsoft.com/en-us/security-updates/securitybulletins/2015/ms15-077) |
| SC01 | [CVE-2015-2426](https://www.cve.org/CVERecord?id=CVE-2015-2426) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-2426) | Microsoft Windows | [advisory](http://www.securitytracker.com/id/1032991) |
| SC01 | [CVE-2015-2546](https://www.cve.org/CVERecord?id=CVE-2015-2546) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-2546) | Microsoft Win32k | [advisory](http://www.securitytracker.com/id/1033485) |
| SC01 | [CVE-2015-3043](https://www.cve.org/CVERecord?id=CVE-2015-3043) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-3043) | Adobe Flash Player | [advisory](http://lists.opensuse.org/opensuse-security-announce/2015-04/msg00010.html) |
| SC01 | [CVE-2015-3113](https://www.cve.org/CVERecord?id=CVE-2015-3113) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-3113) | Adobe Flash Player | [advisory](http://marc.info/?l=bugtraq&m=144050155601375&w=2) |
| SC01 | [CVE-2016-0099](https://www.cve.org/CVERecord?id=CVE-2016-0099) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-0099) | Microsoft Windows | [advisory](https://www.exploit-db.com/exploits/40107/) |
| SC01 | [CVE-2016-5198](https://www.cve.org/CVERecord?id=CVE-2016-5198) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-5198) | Google Chromium V8 | [advisory](https://crbug.com/659475) |
| SC01 | [CVE-2017-0022](https://www.cve.org/CVERecord?id=CVE-2017-0022) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-0022) | Microsoft XML Core Services | [advisory](http://www.securityfocus.com/bid/96069) |
| SC01 | [CVE-2017-0101](https://www.cve.org/CVERecord?id=CVE-2017-0101) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-0101) | Microsoft Windows | [advisory](https://www.exploit-db.com/exploits/44479/) |
| SC01 | [CVE-2017-5030](https://www.cve.org/CVERecord?id=CVE-2017-5030) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-5030) | Google Chromium V8 | [advisory](https://chromereleases.googleblog.com/2017/03/stable-channel-update-for-desktop.html) |
| SC01 | [CVE-2017-7269](https://www.cve.org/CVERecord?id=CVE-2017-7269) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-7269) | Microsoft Internet Information Services (IIS) | [advisory](https://www.exploit-db.com/exploits/41992/) |
| SC01 | [CVE-2017-8540](https://www.cve.org/CVERecord?id=CVE-2017-8540) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-8540) | Microsoft Malware Protection Engine | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2017-8540) |
| SC01 | [CVE-2018-4344](https://www.cve.org/CVERecord?id=CVE-2018-4344) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-4344) | Apple Multiple Products | [advisory](https://support.apple.com/kb/HT209107) |
| SC01 | [CVE-2018-8174](https://www.cve.org/CVERecord?id=CVE-2018-8174) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-8174) | Microsoft Windows | [advisory](https://www.exploit-db.com/exploits/44741/) |
| SC01 | [CVE-2019-1214](https://www.cve.org/CVERecord?id=CVE-2019-1214) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1214) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1214) |
| SC01 | [CVE-2019-1367](https://www.cve.org/CVERecord?id=CVE-2019-1367) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1367) | Microsoft Internet Explorer | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1367) |
| SC01 | [CVE-2019-3568](https://www.cve.org/CVERecord?id=CVE-2019-3568) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-3568) | Meta Platforms WhatsApp | [advisory](https://www.facebook.com/security/advisories/cve-2019-3568) |
| SC01 | [CVE-2019-5544](https://www.cve.org/CVERecord?id=CVE-2019-5544) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-5544) | VMware VMware ESXi and Horizon DaaS | [advisory](http://www.vmware.com/security/advisories/VMSA-2019-0022.html) |
| SC01 | [CVE-2019-7286](https://www.cve.org/CVERecord?id=CVE-2019-7286) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-7286) | Apple Multiple Products | [advisory](https://support.apple.com/HT209601) |
| SC01 | [CVE-2020-0796](https://www.cve.org/CVERecord?id=CVE-2020-0796) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-0796) | Microsoft SMBv3 | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-0796) |
| SC01 | [CVE-2020-0938](https://www.cve.org/CVERecord?id=CVE-2020-0938) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-0938) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-0938) |
| SC01 | [CVE-2020-0968](https://www.cve.org/CVERecord?id=CVE-2020-0968) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-0968) | Microsoft Internet Explorer | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-0968) |
| SC01 | [CVE-2020-0986](https://www.cve.org/CVERecord?id=CVE-2020-0986) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-0986) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-0986) |
| SC01 | [CVE-2020-1020](https://www.cve.org/CVERecord?id=CVE-2020-1020) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-1020) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-1020) |
| SC01 | [CVE-2020-1027](https://www.cve.org/CVERecord?id=CVE-2020-1027) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-1027) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-1027) |
| SC01 | [CVE-2020-1054](https://www.cve.org/CVERecord?id=CVE-2020-1054) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-1054) | Microsoft Win32k | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2020-1054) |
| SC01 | [CVE-2020-3837](https://www.cve.org/CVERecord?id=CVE-2020-3837) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-3837) | Apple Multiple Products | [advisory](https://support.apple.com/HT210919) |
| SC01 | [CVE-2020-9818](https://www.cve.org/CVERecord?id=CVE-2020-9818) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-9818) | Apple iOS, iPadOS, and watchOS | [advisory](https://support.apple.com/HT211168) |
| SC01 | [CVE-2020-9819](https://www.cve.org/CVERecord?id=CVE-2020-9819) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-9819) | Apple iOS, iPadOS, and watchOS | [advisory](https://support.apple.com/HT211168) |
| SC01 | [CVE-2020-9907](https://www.cve.org/CVERecord?id=CVE-2020-9907) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-9907) | Apple Multiple Products | [advisory](https://support.apple.com/HT211288) |
| SC01 | [CVE-2020-14871](https://www.cve.org/CVERecord?id=CVE-2020-14871) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-14871) | Oracle Solaris and Zettabyte File System (ZFS) | [advisory](https://www.oracle.com/security-alerts/cpuoct2020.html) |
| SC01 | [CVE-2020-16010](https://www.cve.org/CVERecord?id=CVE-2020-16010) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-16010) | Google Chrome for Android UI | [advisory](https://crbug.com/1144368) |
| SC01 | [CVE-2020-17087](https://www.cve.org/CVERecord?id=CVE-2020-17087) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-17087) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-17087) |
| SC01 | [CVE-2020-27930](https://www.cve.org/CVERecord?id=CVE-2020-27930) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-27930) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT211931) |
| SC01 | [CVE-2021-1732](https://www.cve.org/CVERecord?id=CVE-2021-1732) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-1732) | Microsoft Win32k | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-1732) |
| SC01 | [CVE-2021-4034](https://www.cve.org/CVERecord?id=CVE-2021-4034) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-4034) | Red Hat Polkit | [advisory](https://access.redhat.com/security/vulnerabilities/RHSB-2022-001) |
| SC01 | [CVE-2021-22555](https://www.cve.org/CVERecord?id=CVE-2021-22555) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-22555) | Linux Kernel | [advisory](https://github.com/google/security-research/security/advisories/GHSA-xxx5-8mvq-3528) |
| SC01 | [CVE-2021-28310](https://www.cve.org/CVERecord?id=CVE-2021-28310) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-28310) | Microsoft Win32k | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-28310) |
| SC01 | [CVE-2021-28664](https://www.cve.org/CVERecord?id=CVE-2021-28664) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-28664) | Arm Mali Graphics Processing Unit (GPU) | [advisory](https://developer.arm.com/support/arm-security-updates) |
| SC01 | [CVE-2021-30665](https://www.cve.org/CVERecord?id=CVE-2021-30665) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-30665) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT212532) |
| SC01 | [CVE-2021-30807](https://www.cve.org/CVERecord?id=CVE-2021-30807) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-30807) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT212622) |
| SC01 | [CVE-2021-30883](https://www.cve.org/CVERecord?id=CVE-2021-30883) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-30883) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT212869) |
| SC01 | [CVE-2021-30900](https://www.cve.org/CVERecord?id=CVE-2021-30900) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-30900) | Apple iOS, iPadOS, and macOS | [advisory](https://support.apple.com/kb/HT212872) |
| SC01 | [CVE-2021-30983](https://www.cve.org/CVERecord?id=CVE-2021-30983) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-30983) | Apple iOS and iPadOS | [advisory](https://support.apple.com/en-us/HT212976) |
| SC01 | [CVE-2021-31979](https://www.cve.org/CVERecord?id=CVE-2021-31979) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-31979) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-31979) |
| SC01 | [CVE-2021-33742](https://www.cve.org/CVERecord?id=CVE-2021-33742) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-33742) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-33742) |
| SC01 | [CVE-2021-34448](https://www.cve.org/CVERecord?id=CVE-2021-34448) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-34448) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34448) |
| SC01 | [CVE-2021-39793](https://www.cve.org/CVERecord?id=CVE-2021-39793) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-39793) | Google Pixel | [advisory](https://source.android.com/security/bulletin/pixel/2022-03-01) |
| SC01 | [CVE-2022-0995](https://www.cve.org/CVERecord?id=CVE-2022-0995) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-0995) | Linux Kernel | [advisory](https://bugzilla.redhat.com/show_bug.cgi?id=2063786) |
| SC01 | [CVE-2022-21882](https://www.cve.org/CVERecord?id=CVE-2022-21882) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-21882) | Microsoft Win32k | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-21882) |
| SC01 | [CVE-2022-21971](https://www.cve.org/CVERecord?id=CVE-2022-21971) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-21971) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-21971) |
| SC01 | [CVE-2022-22587](https://www.cve.org/CVERecord?id=CVE-2022-22587) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-22587) | Apple iOS and macOS | [advisory](https://support.apple.com/en-us/HT213055) |
| SC01 | [CVE-2022-22674](https://www.cve.org/CVERecord?id=CVE-2022-22674) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-22674) | Apple macOS | [advisory](https://support.apple.com/en-us/HT213255) |
| SC01 | [CVE-2022-22675](https://www.cve.org/CVERecord?id=CVE-2022-22675) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-22675) | Apple macOS | [advisory](https://support.apple.com/en-us/HT213256) |
| SC01 | [CVE-2022-22706](https://www.cve.org/CVERecord?id=CVE-2022-22706) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-22706) | Arm Mali Graphics Processing Unit (GPU) | [advisory](https://developer.arm.com/support/arm-security-updates) |
| SC01 | [CVE-2022-24521](https://www.cve.org/CVERecord?id=CVE-2022-24521) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-24521) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-24521) |
| SC01 | [CVE-2022-26771](https://www.cve.org/CVERecord?id=CVE-2022-26771) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-26771) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213258) |
| SC01 | [CVE-2022-32793](https://www.cve.org/CVERecord?id=CVE-2022-32793) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-32793) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213345) |
| SC01 | [CVE-2022-32893](https://www.cve.org/CVERecord?id=CVE-2022-32893) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-32893) | Apple iOS and macOS | [advisory](https://support.apple.com/en-us/HT213414) |
| SC01 | [CVE-2022-32894](https://www.cve.org/CVERecord?id=CVE-2022-32894) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-32894) | Apple iOS and macOS | [advisory](https://support.apple.com/en-us/HT213412) |
| SC01 | [CVE-2022-32917](https://www.cve.org/CVERecord?id=CVE-2022-32917) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-32917) | Apple iOS, iPadOS, and macOS | [advisory](https://support.apple.com/en-us/HT213446) |
| SC01 | [CVE-2022-37969](https://www.cve.org/CVERecord?id=CVE-2022-37969) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-37969) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-37969) |
| SC01 | [CVE-2022-41073](https://www.cve.org/CVERecord?id=CVE-2022-41073) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-41073) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-41073) |
| SC01 | [CVE-2022-41125](https://www.cve.org/CVERecord?id=CVE-2022-41125) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-41125) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-41125) |
| SC01 | [CVE-2022-41128](https://www.cve.org/CVERecord?id=CVE-2022-41128) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-41128) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-41128) |
| SC01 | [CVE-2022-42827](https://www.cve.org/CVERecord?id=CVE-2022-42827) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-42827) | Apple iOS and iPadOS | [advisory](https://support.apple.com/en-us/HT213489) |
| SC01 | [CVE-2022-48503](https://www.cve.org/CVERecord?id=CVE-2022-48503) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-48503) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213345) |
| SC01 | [CVE-2023-4911](https://www.cve.org/CVERecord?id=CVE-2023-4911) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-4911) | GNU GNU C Library | [advisory](https://access.redhat.com/errata/RHSA-2023:5453) |
| SC01 | [CVE-2023-23376](https://www.cve.org/CVERecord?id=CVE-2023-23376) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-23376) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-23376) |
| SC01 | [CVE-2023-28204](https://www.cve.org/CVERecord?id=CVE-2023-28204) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-28204) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213758) |
| SC01 | [CVE-2023-28206](https://www.cve.org/CVERecord?id=CVE-2023-28206) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-28206) | Apple iOS, iPadOS, and macOS | [advisory](https://support.apple.com/en-us/HT213723) |
| SC01 | [CVE-2023-28252](https://www.cve.org/CVERecord?id=CVE-2023-28252) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-28252) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-28252) |
| SC01 | [CVE-2023-32435](https://www.cve.org/CVERecord?id=CVE-2023-32435) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-32435) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213670) |
| SC01 | [CVE-2023-36036](https://www.cve.org/CVERecord?id=CVE-2023-36036) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-36036) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-36036) |
| SC01 | [CVE-2023-36424](https://www.cve.org/CVERecord?id=CVE-2023-36424) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-36424) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-36424) |
| SC01 | [CVE-2023-41064](https://www.cve.org/CVERecord?id=CVE-2023-41064) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-41064) | Apple iOS, iPadOS, and macOS | [advisory](https://support.apple.com/en-us/HT213914) |
| SC01 | [CVE-2023-42916](https://www.cve.org/CVERecord?id=CVE-2023-42916) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-42916) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT214033) |
| SC01 | [CVE-2023-42917](https://www.cve.org/CVERecord?id=CVE-2023-42917) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-42917) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT214033) |
| SC01 | [CVE-2024-23225](https://www.cve.org/CVERecord?id=CVE-2024-23225) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-23225) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/120880) |
| SC01 | [CVE-2024-23296](https://www.cve.org/CVERecord?id=CVE-2024-23296) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-23296) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/120881) |
| SC01 | [CVE-2024-30051](https://www.cve.org/CVERecord?id=CVE-2024-30051) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-30051) | Microsoft DWM Core Library | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-30051) |
| SC01 | [CVE-2024-49138](https://www.cve.org/CVERecord?id=CVE-2024-49138) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-49138) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-49138) |
| SC01 | [CVE-2024-53104](https://www.cve.org/CVERecord?id=CVE-2024-53104) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-53104) | Linux Kernel | [advisory](https://git.kernel.org/stable/c/95edf13a48e75dc2cc5b0bc57bf90d6948a22fe8) |
| SC01 | [CVE-2024-53150](https://www.cve.org/CVERecord?id=CVE-2024-53150) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-53150) | Linux Kernel | [advisory](https://git.kernel.org/stable/c/a632bdcb359fd8145e86486ff8612da98e239acd) |
| SC01 | [CVE-2024-53197](https://www.cve.org/CVERecord?id=CVE-2024-53197) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-53197) | Linux Kernel | [advisory](https://git.kernel.org/stable/c/0b4ea4bfe16566b84645ded1403756a2dc4e0f19) |
| SC01 | [CVE-2025-21333](https://www.cve.org/CVERecord?id=CVE-2025-21333) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-21333) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-21333) |
| SC01 | [CVE-2025-21418](https://www.cve.org/CVERecord?id=CVE-2025-21418) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-21418) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-21418) |
| SC01 | [CVE-2025-22226](https://www.cve.org/CVERecord?id=CVE-2025-22226) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-22226) | VMware ESXi, Workstation, and Fusion | [advisory](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/25390) |
| SC01 | [CVE-2025-24201](https://www.cve.org/CVERecord?id=CVE-2025-24201) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-24201) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/122281) |
| SC01 | [CVE-2025-24991](https://www.cve.org/CVERecord?id=CVE-2025-24991) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-24991) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-24991) |
| SC01 | [CVE-2025-24993](https://www.cve.org/CVERecord?id=CVE-2025-24993) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-24993) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-24993) |
| SC01 | [CVE-2025-31200](https://www.cve.org/CVERecord?id=CVE-2025-31200) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-31200) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/122282) |
| SC01 | [CVE-2025-31277](https://www.cve.org/CVERecord?id=CVE-2025-31277) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-31277) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/124147) |
| SC01 | [CVE-2025-43300](https://www.cve.org/CVERecord?id=CVE-2025-43300) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-43300) | Apple iOS, iPadOS, and macOS | [advisory](https://support.apple.com/en-us/124925) |
| SC01 | [CVE-2025-43520](https://www.cve.org/CVERecord?id=CVE-2025-43520) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-43520) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/125632) |
| SC01 | [CVE-2026-20700](https://www.cve.org/CVERecord?id=CVE-2026-20700) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-20700) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/126346) |
| SC01 | [CVE-2026-53266](https://www.cve.org/CVERecord?id=CVE-2026-53266) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-53266) | Linux Kernel | [advisory](https://git.kernel.org/stable/c/bf84ad7c7a9ede46e31afaa41a1ba06a159e8c87) |
| SC01 | [CVE-2026-53362](https://www.cve.org/CVERecord?id=CVE-2026-53362) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-53362) | Linux Kernel | [advisory](https://git.kernel.org/stable/c/14200d435af9a9eeb444f529fc2f689a236b7962) |
| SC01 | [CVE-2026-85880](https://www.cve.org/CVERecord?id=CVE-2026-85880) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-85880) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-85880) |
| SC01 | [CVE-2026-86950](https://www.cve.org/CVERecord?id=CVE-2026-86950) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-86950) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/149225) |
| SC01 | [CVE-2026-145705](https://www.cve.org/CVERecord?id=CVE-2026-145705) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-145705) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705) |
| SC02 | [CVE-2009-4324](https://www.cve.org/CVERecord?id=CVE-2009-4324) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2009-4324) | Adobe Acrobat and Reader | [advisory](http://www.securityfocus.com/bid/37331) |
| SC02 | [CVE-2010-0249](https://www.cve.org/CVERecord?id=CVE-2010-0249) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2010-0249) | Microsoft Internet Explorer | [advisory](http://www.microsoft.com/technet/security/advisory/979352.mspx) |
| SC02 | [CVE-2011-0611](https://www.cve.org/CVERecord?id=CVE-2011-0611) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2011-0611) | Adobe Flash Player | [advisory](http://bugix-security.blogspot.com/2011/04/cve-2011-0611-adobe-flash-zero-day.html) |
| SC02 | [CVE-2014-0496](https://www.cve.org/CVERecord?id=CVE-2014-0496) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-0496) | Adobe Reader and Acrobat | [advisory](http://www.securitytracker.com/id/1029604) |
| SC02 | [CVE-2014-0502](https://www.cve.org/CVERecord?id=CVE-2014-0502) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-0502) | Adobe Flash Player | [advisory](http://lists.opensuse.org/opensuse-security-announce/2014-02/msg00015.html) |
| SC02 | [CVE-2014-8439](https://www.cve.org/CVERecord?id=CVE-2014-8439) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-8439) | Adobe Flash Player | [advisory](https://exchange.xforce.ibmcloud.com/vulnerabilities/98932) |
| SC02 | [CVE-2015-0313](https://www.cve.org/CVERecord?id=CVE-2015-0313) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-0313) | Adobe Flash Player | [advisory](http://www.securitytracker.com/id/1031686) |
| SC02 | [CVE-2015-2360](https://www.cve.org/CVERecord?id=CVE-2015-2360) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-2360) | Microsoft Win32k | [advisory](http://www.securitytracker.com/id/1032525) |
| SC02 | [CVE-2015-5119](https://www.cve.org/CVERecord?id=CVE-2015-5119) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-5119) | Adobe Flash Player | [advisory](http://www.securitytracker.com/id/1032809) |
| SC02 | [CVE-2015-5122](https://www.cve.org/CVERecord?id=CVE-2015-5122) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-5122) | Adobe Flash Player | [advisory](http://www.securitytracker.com/id/1032890) |
| SC02 | [CVE-2015-5123](https://www.cve.org/CVERecord?id=CVE-2015-5123) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-5123) | Adobe Flash Player | [advisory](http://www.securitytracker.com/id/1032890) |
| SC02 | [CVE-2016-0984](https://www.cve.org/CVERecord?id=CVE-2016-0984) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-0984) | Adobe Flash Player and AIR | [advisory](https://www.exploit-db.com/exploits/39462/) |
| SC02 | [CVE-2016-7855](https://www.cve.org/CVERecord?id=CVE-2016-7855) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-7855) | Adobe Flash Player | [advisory](https://security.gentoo.org/glsa/201610-10) |
| SC02 | [CVE-2017-0263](https://www.cve.org/CVERecord?id=CVE-2017-0263) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-0263) | Microsoft Win32k | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2017-0263) |
| SC02 | [CVE-2017-5070](https://www.cve.org/CVERecord?id=CVE-2017-5070) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-5070) | Google Chromium V8 | [advisory](http://www.securityfocus.com/bid/98861) |
| SC02 | [CVE-2018-8120](https://www.cve.org/CVERecord?id=CVE-2018-8120) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-8120) | Microsoft Win32k | [advisory](https://www.exploit-db.com/exploits/45653/) |
| SC02 | [CVE-2018-8405](https://www.cve.org/CVERecord?id=CVE-2018-8405) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-8405) | Microsoft DirectX Graphics Kernel (DXGKRNL) | [advisory](http://www.securityfocus.com/bid/105011) |
| SC02 | [CVE-2018-8406](https://www.cve.org/CVERecord?id=CVE-2018-8406) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-8406) | Microsoft DirectX Graphics Kernel (DXGKRNL) | [advisory](http://www.securityfocus.com/bid/105012) |
| SC02 | [CVE-2018-8453](https://www.cve.org/CVERecord?id=CVE-2018-8453) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-8453) | Microsoft Win32k | [advisory](http://www.securitytracker.com/id/1041828) |
| SC02 | [CVE-2018-8611](https://www.cve.org/CVERecord?id=CVE-2018-8611) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-8611) | Microsoft Windows | [advisory](http://www.securityfocus.com/bid/106082) |
| SC02 | [CVE-2018-8639](https://www.cve.org/CVERecord?id=CVE-2018-8639) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-8639) | Microsoft Windows | [advisory](http://www.securityfocus.com/bid/106093) |
| SC02 | [CVE-2019-0708](https://www.cve.org/CVERecord?id=CVE-2019-0708) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-0708) | Microsoft Remote Desktop Services | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0708) |
| SC02 | [CVE-2019-0797](https://www.cve.org/CVERecord?id=CVE-2019-0797) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-0797) | Microsoft Win32k | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0797) |
| SC02 | [CVE-2019-0803](https://www.cve.org/CVERecord?id=CVE-2019-0803) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-0803) | Microsoft Win32k | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0803) |
| SC02 | [CVE-2019-0808](https://www.cve.org/CVERecord?id=CVE-2019-0808) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-0808) | Microsoft Win32k | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0808) |
| SC02 | [CVE-2019-0859](https://www.cve.org/CVERecord?id=CVE-2019-0859) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-0859) | Microsoft Win32k | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0859) |
| SC02 | [CVE-2019-1132](https://www.cve.org/CVERecord?id=CVE-2019-1132) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1132) | Microsoft Win32k | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1132) |
| SC02 | [CVE-2019-1429](https://www.cve.org/CVERecord?id=CVE-2019-1429) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1429) | Microsoft Internet Explorer | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1429) |
| SC02 | [CVE-2019-1458](https://www.cve.org/CVERecord?id=CVE-2019-1458) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1458) | Microsoft Win32k | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1458) |
| SC02 | [CVE-2019-2215](https://www.cve.org/CVERecord?id=CVE-2019-2215) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-2215) | Android Android Kernel | [advisory](https://source.android.com/security/bulletin/2019-10-01) |
| SC02 | [CVE-2019-8506](https://www.cve.org/CVERecord?id=CVE-2019-8506) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-8506) | Apple Multiple Products | [advisory](https://support.apple.com/HT209599) |
| SC02 | [CVE-2019-8526](https://www.cve.org/CVERecord?id=CVE-2019-8526) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-8526) | Apple macOS | [advisory](https://support.apple.com/HT209600) |
| SC02 | [CVE-2019-8605](https://www.cve.org/CVERecord?id=CVE-2019-8605) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-8605) | Apple Multiple Products | [advisory](https://support.apple.com/HT210118) |
| SC02 | [CVE-2020-0674](https://www.cve.org/CVERecord?id=CVE-2020-0674) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-0674) | Microsoft Internet Explorer | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-0674) |
| SC02 | [CVE-2020-3992](https://www.cve.org/CVERecord?id=CVE-2020-3992) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-3992) | VMware ESXi | [advisory](https://www.vmware.com/security/advisories/VMSA-2020-0023.html) |
| SC02 | [CVE-2020-9859](https://www.cve.org/CVERecord?id=CVE-2020-9859) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-9859) | Apple Multiple Products | [advisory](https://support.apple.com/HT211214) |
| SC02 | [CVE-2020-27932](https://www.cve.org/CVERecord?id=CVE-2020-27932) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-27932) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT211931) |
| SC02 | [CVE-2020-27950](https://www.cve.org/CVERecord?id=CVE-2020-27950) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-27950) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT211931) |
| SC02 | [CVE-2021-0920](https://www.cve.org/CVERecord?id=CVE-2021-0920) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-0920) | Android Kernel | [advisory](https://source.android.com/security/bulletin/2021-11-01) |
| SC02 | [CVE-2021-1048](https://www.cve.org/CVERecord?id=CVE-2021-1048) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-1048) | Android Kernel | [advisory](https://source.android.com/security/bulletin/2021-11-01) |
| SC02 | [CVE-2021-1789](https://www.cve.org/CVERecord?id=CVE-2021-1789) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-1789) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT212147) |
| SC02 | [CVE-2021-22600](https://www.cve.org/CVERecord?id=CVE-2021-22600) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-22600) | Linux Kernel | [advisory](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit?id=ec6af094ea28f0f2dda1a6a33b14cd57e36a9755) |
| SC02 | [CVE-2021-28663](https://www.cve.org/CVERecord?id=CVE-2021-28663) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-28663) | Arm Mali Graphics Processing Unit (GPU) | [advisory](https://developer.arm.com/support/arm-security-updates) |
| SC02 | [CVE-2021-29256](https://www.cve.org/CVERecord?id=CVE-2021-29256) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-29256) | Arm Mali Graphics Processing Unit (GPU) | [advisory](https://developer.arm.com/support/arm-security-updates/mali-gpu-kernel-driver) |
| SC02 | [CVE-2021-30661](https://www.cve.org/CVERecord?id=CVE-2021-30661) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-30661) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT212317) |
| SC02 | [CVE-2021-30858](https://www.cve.org/CVERecord?id=CVE-2021-30858) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-30858) | Apple iOS, iPadOS, and macOS | [advisory](https://support.apple.com/en-us/HT212804) |
| SC02 | [CVE-2021-30869](https://www.cve.org/CVERecord?id=CVE-2021-30869) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-30869) | Apple iOS, iPadOS, and macOS | [advisory](https://support.apple.com/en-us/HT212147) |
| SC02 | [CVE-2021-31166](https://www.cve.org/CVERecord?id=CVE-2021-31166) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-31166) | Microsoft HTTP Protocol Stack | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-31166) |
| SC02 | [CVE-2021-34486](https://www.cve.org/CVERecord?id=CVE-2021-34486) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-34486) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34486) |
| SC02 | [CVE-2021-40449](https://www.cve.org/CVERecord?id=CVE-2021-40449) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-40449) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-40449) |
| SC02 | [CVE-2022-0847](https://www.cve.org/CVERecord?id=CVE-2022-0847) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-0847) | Linux Kernel | [advisory](https://bugzilla.redhat.com/show_bug.cgi?id=2060795) |
| SC02 | [CVE-2022-2586](https://www.cve.org/CVERecord?id=CVE-2022-2586) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-2586) | Linux Kernel | [advisory](https://ubuntu.com/security/notices/USN-5564-1) |
| SC02 | [CVE-2022-22620](https://www.cve.org/CVERecord?id=CVE-2022-22620) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-22620) | Apple iOS, iPadOS, and macOS | [advisory](https://support.apple.com/en-us/HT213091) |
| SC02 | [CVE-2022-26485](https://www.cve.org/CVERecord?id=CVE-2022-26485) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-26485) | Mozilla Firefox | [advisory](https://www.mozilla.org/security/advisories/mfsa2022-09/) |
| SC02 | [CVE-2022-26486](https://www.cve.org/CVERecord?id=CVE-2022-26486) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-26486) | Mozilla Firefox | [advisory](https://www.mozilla.org/security/advisories/mfsa2022-09/) |
| SC02 | [CVE-2022-38181](https://www.cve.org/CVERecord?id=CVE-2022-38181) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-38181) | Arm Mali Graphics Processing Unit (GPU) | [advisory](https://developer.arm.com/support/arm-security-updates) |
| SC02 | [CVE-2022-41033](https://www.cve.org/CVERecord?id=CVE-2022-41033) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-41033) | Microsoft Windows COM+ Event System Service | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-41033) |
| SC02 | [CVE-2022-42856](https://www.cve.org/CVERecord?id=CVE-2022-42856) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-42856) | Apple iOS | [advisory](https://support.apple.com/en-us/HT213535) |
| SC02 | [CVE-2023-0266](https://www.cve.org/CVERecord?id=CVE-2023-0266) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-0266) | Linux Kernel | [advisory](https://github.com/torvalds/linux/commit/becf9e5d553c2389d857a3c178ce80fdb34a02e1) |
| SC02 | [CVE-2023-4211](https://www.cve.org/CVERecord?id=CVE-2023-4211) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-4211) | Arm Mali GPU Kernel Driver | [advisory](https://developer.arm.com/Arm%20Security%20Center/Mali%20GPU%20Driver%20Vulnerabilities) |
| SC02 | [CVE-2023-21674](https://www.cve.org/CVERecord?id=CVE-2023-21674) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-21674) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-21674) |
| SC02 | [CVE-2023-23529](https://www.cve.org/CVERecord?id=CVE-2023-23529) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-23529) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213635) |
| SC02 | [CVE-2023-26083](https://www.cve.org/CVERecord?id=CVE-2023-26083) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-26083) | Arm Mali Graphics Processing Unit (GPU) | [advisory](https://developer.arm.com/Arm%20Security%20Center/Mali%20GPU%20Driver%20Vulnerabilities) |
| SC02 | [CVE-2023-28205](https://www.cve.org/CVERecord?id=CVE-2023-28205) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-28205) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213723) |
| SC02 | [CVE-2023-29336](https://www.cve.org/CVERecord?id=CVE-2023-29336) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-29336) | Microsoft Win32k | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-29336) |
| SC02 | [CVE-2023-32373](https://www.cve.org/CVERecord?id=CVE-2023-32373) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-32373) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213758) |
| SC02 | [CVE-2023-32439](https://www.cve.org/CVERecord?id=CVE-2023-32439) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-32439) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213811) |
| SC02 | [CVE-2023-36802](https://www.cve.org/CVERecord?id=CVE-2023-36802) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-36802) | Microsoft Streaming Service Proxy | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-36802) |
| SC02 | [CVE-2023-41974](https://www.cve.org/CVERecord?id=CVE-2023-41974) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-41974) | Apple iOS and iPadOS | [advisory](https://support.apple.com/en-us/120949) |
| SC02 | [CVE-2023-43000](https://www.cve.org/CVERecord?id=CVE-2023-43000) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-43000) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/120331) |
| SC02 | [CVE-2024-1086](https://www.cve.org/CVERecord?id=CVE-2024-1086) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-1086) | Linux Kernel | [advisory](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=f342de4e2f33e0e39165d8639387aa6c19dff660) |
| SC02 | [CVE-2024-4610](https://www.cve.org/CVERecord?id=CVE-2024-4610) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-4610) | Arm Mali GPU Kernel Driver | [advisory](https://developer.arm.com/Arm%20Security%20Center/Mali%20GPU%20Driver%20Vulnerabilities) |
| SC02 | [CVE-2024-23222](https://www.cve.org/CVERecord?id=CVE-2024-23222) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-23222) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/118479) |
| SC02 | [CVE-2024-29745](https://www.cve.org/CVERecord?id=CVE-2024-29745) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-29745) | Android Pixel | [advisory](https://source.android.com/security/bulletin/pixel/2024-04-01) |
| SC02 | [CVE-2024-36971](https://www.cve.org/CVERecord?id=CVE-2024-36971) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-36971) | Android Kernel | [advisory](https://git.kernel.org/stable/c/051c0bde9f0450a2ec3d62a86d2a0d2fad117f13) |
| SC02 | [CVE-2024-38107](https://www.cve.org/CVERecord?id=CVE-2024-38107) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-38107) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38107) |
| SC02 | [CVE-2024-38178](https://www.cve.org/CVERecord?id=CVE-2024-38178) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-38178) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38178) |
| SC02 | [CVE-2024-38193](https://www.cve.org/CVERecord?id=CVE-2024-38193) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-38193) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38193) |
| SC02 | [CVE-2024-50302](https://www.cve.org/CVERecord?id=CVE-2024-50302) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-50302) | Linux Kernel | [advisory](https://git.kernel.org/stable/c/e7ea60184e1e88a3c9e437b3265cbb6439aa7e26) |
| SC02 | [CVE-2025-21334](https://www.cve.org/CVERecord?id=CVE-2025-21334) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-21334) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-21334) |
| SC02 | [CVE-2025-21335](https://www.cve.org/CVERecord?id=CVE-2025-21335) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-21335) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-21335) |
| SC02 | [CVE-2025-24085](https://www.cve.org/CVERecord?id=CVE-2025-24085) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-24085) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/122066) |
| SC02 | [CVE-2025-24983](https://www.cve.org/CVERecord?id=CVE-2025-24983) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-24983) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-24983) |
| SC02 | [CVE-2025-29824](https://www.cve.org/CVERecord?id=CVE-2025-29824) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-29824) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-29824) |
| SC02 | [CVE-2025-30397](https://www.cve.org/CVERecord?id=CVE-2025-30397) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-30397) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-30397) |
| SC02 | [CVE-2025-30400](https://www.cve.org/CVERecord?id=CVE-2025-30400) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-30400) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-30400) |
| SC02 | [CVE-2025-32701](https://www.cve.org/CVERecord?id=CVE-2025-32701) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-32701) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-32701) |
| SC02 | [CVE-2025-32709](https://www.cve.org/CVERecord?id=CVE-2025-32709) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-32709) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-32709) |
| SC02 | [CVE-2025-43529](https://www.cve.org/CVERecord?id=CVE-2025-43529) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-43529) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/125884) |
| SC02 | [CVE-2025-48543](https://www.cve.org/CVERecord?id=CVE-2025-48543) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-48543) | Android Runtime | [advisory](https://android.googlesource.com/platform/art/+/444fc40dfb04d2ec5f74c443ed3a4dd45d3131f2) |
| SC02 | [CVE-2025-62221](https://www.cve.org/CVERecord?id=CVE-2025-62221) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-62221) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-62221) |
| SC02 | [CVE-2026-21519](https://www.cve.org/CVERecord?id=CVE-2026-21519) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-21519) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-21519) |
| SC02 | [CVE-2026-21525](https://www.cve.org/CVERecord?id=CVE-2026-21525) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-21525) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-21525) |
| SC02 | [CVE-2026-33824](https://www.cve.org/CVERecord?id=CVE-2026-33824) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-33824) | Microsoft Internet Key Exchange (IKE) Service Extensions | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-33824) |
| SC02 | [CVE-2026-68820](https://www.cve.org/CVERecord?id=CVE-2026-68820) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-68820) | Microsoft Windows Ancillary Function Driver for WinSock | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-68820) |
| SC03 | [CVE-2011-1823](https://www.cve.org/CVERecord?id=CVE-2011-1823) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2011-1823) | Android Android OS | [advisory](http://android.git.kernel.org/?p=platform/system/netd.git%3Ba=commit%3Bh=79b579c92afc08ab12c0a5788d61f2dd2934836f) |
| SC03 | [CVE-2013-2596](https://www.cve.org/CVERecord?id=CVE-2013-2596) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2013-2596) | Linux Kernel | [advisory](http://rhn.redhat.com/errata/RHSA-2015-0695.html) |
| SC03 | [CVE-2014-0497](https://www.cve.org/CVERecord?id=CVE-2014-0497) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-0497) | Adobe Flash Player | [advisory](http://www.exploit-db.com/exploits/33212) |
| SC03 | [CVE-2015-8651](https://www.cve.org/CVERecord?id=CVE-2015-8651) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-8651) | Adobe Flash Player | [advisory](http://lists.opensuse.org/opensuse-security-announce/2015-12/msg00048.html) |
| SC03 | [CVE-2016-1010](https://www.cve.org/CVERecord?id=CVE-2016-1010) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-1010) | Adobe Flash Player and AIR | [advisory](http://lists.opensuse.org/opensuse-security-announce/2016-03/msg00032.html) |
| SC03 | [CVE-2018-14634](https://www.cve.org/CVERecord?id=CVE-2018-14634) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-14634) | Linux Kernel | [advisory](https://access.redhat.com/errata/RHSA-2018:3540) |
| SC03 | [CVE-2021-3156](https://www.cve.org/CVERecord?id=CVE-2021-3156) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-3156) | Sudo Sudo | [advisory](https://lists.debian.org/debian-lts-announce/2021/01/msg00022.html) |
| SC03 | [CVE-2021-30663](https://www.cve.org/CVERecord?id=CVE-2021-30663) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-30663) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT212532) |
| SC03 | [CVE-2021-30860](https://www.cve.org/CVERecord?id=CVE-2021-30860) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-30860) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT212804) |
| SC03 | [CVE-2021-30952](https://www.cve.org/CVERecord?id=CVE-2021-30952) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-30952) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT212975) |
| SC03 | [CVE-2021-31956](https://www.cve.org/CVERecord?id=CVE-2021-31956) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-31956) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-31956) |
| SC03 | [CVE-2022-0185](https://www.cve.org/CVERecord?id=CVE-2022-0185) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-0185) | Linux Kernel | [advisory](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=722d94847de2) |
| SC03 | [CVE-2023-21823](https://www.cve.org/CVERecord?id=CVE-2023-21823) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-21823) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-21823) |
| SC03 | [CVE-2023-32434](https://www.cve.org/CVERecord?id=CVE-2023-32434) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-32434) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213810) |
| SC03 | [CVE-2024-38080](https://www.cve.org/CVERecord?id=CVE-2024-38080) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-38080) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38080) |
| SC03 | [CVE-2025-24985](https://www.cve.org/CVERecord?id=CVE-2025-24985) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-24985) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-24985) |
| SC03 | [CVE-2025-48595](https://www.cve.org/CVERecord?id=CVE-2025-48595) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-48595) | Android Framework | [advisory](https://source.android.com/docs/security/bulletin/2026/2026-06-01) |
| SC04 | [CVE-2008-3431](https://www.cve.org/CVERecord?id=CVE-2008-3431) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2008-3431) | Oracle VirtualBox | [advisory](http://www.securityfocus.com/bid/30481) |
| SC04 | [CVE-2009-1123](https://www.cve.org/CVERecord?id=CVE-2009-1123) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2009-1123) | Microsoft Windows | [advisory](http://secunia.com/advisories/35372) |
| SC04 | [CVE-2010-3904](https://www.cve.org/CVERecord?id=CVE-2010-3904) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2010-3904) | Linux Kernel | [advisory](http://www.kb.cert.org/vuls/id/362983) |
| SC04 | [CVE-2011-2005](https://www.cve.org/CVERecord?id=CVE-2011-2005) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2011-2005) | Microsoft Ancillary Function Driver (afd.sys) | [advisory](https://oval.cisecurity.org/repository/search/definition/oval%3Aorg.mitre.oval%3Adef%3A13114) |
| SC04 | [CVE-2013-0643](https://www.cve.org/CVERecord?id=CVE-2013-0643) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2013-0643) | Adobe Flash Player | [advisory](http://rhn.redhat.com/errata/RHSA-2013-0574.html) |
| SC04 | [CVE-2013-2094](https://www.cve.org/CVERecord?id=CVE-2013-2094) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2013-2094) | Linux Kernel | [advisory](http://lists.opensuse.org/opensuse-security-announce/2013-05/msg00018.html) |
| SC04 | [CVE-2013-5065](https://www.cve.org/CVERecord?id=CVE-2013-5065) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2013-5065) | Microsoft Windows | [advisory](http://www.fireeye.com/blog/technical/cyber-exploits/2013/11/ms-windows-local-privilege-escalation-zero-day-in-the-wild.html) |
| SC04 | [CVE-2014-3153](https://www.cve.org/CVERecord?id=CVE-2014-3153) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-3153) | Linux Kernel | [advisory](http://www.securityfocus.com/bid/67906) |
| SC04 | [CVE-2014-4077](https://www.cve.org/CVERecord?id=CVE-2014-4077) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-4077) | Microsoft Input Method Editor (IME) Japanese | [advisory](http://www.securitytracker.com/id/1031197) |
| SC04 | [CVE-2014-4113](https://www.cve.org/CVERecord?id=CVE-2014-4113) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-4113) | Microsoft Win32k | [advisory](http://blogs.technet.com/b/srd/archive/2014/10/14/accessing-risk-for-the-october-2014-security-updates.aspx) |
| SC04 | [CVE-2014-6324](https://www.cve.org/CVERecord?id=CVE-2014-6324) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-6324) | Microsoft Kerberos Key Distribution Center (KDC) | [advisory](http://www.securitytracker.com/id/1031237) |
| SC04 | [CVE-2015-1701](https://www.cve.org/CVERecord?id=CVE-2015-1701) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-1701) | Microsoft Win32k | [advisory](http://twitter.com/symantec/statuses/590208710527549440) |
| SC04 | [CVE-2015-1769](https://www.cve.org/CVERecord?id=CVE-2015-1769) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-1769) | Microsoft Windows | [advisory](http://blogs.technet.com/b/srd/archive/2015/08/11/defending-against-cve-2015-1769-a-logical-issue-exploited-via-a-malicious-usb-stick.aspx) |
| SC04 | [CVE-2015-6175](https://www.cve.org/CVERecord?id=CVE-2015-6175) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-6175) | Microsoft Windows | [advisory](https://docs.microsoft.com/en-us/security-updates/securitybulletins/2015/ms15-135) |
| SC04 | [CVE-2016-0040](https://www.cve.org/CVERecord?id=CVE-2016-0040) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-0040) | Microsoft Windows | [advisory](http://www.securitytracker.com/id/1034985) |
| SC04 | [CVE-2016-0151](https://www.cve.org/CVERecord?id=CVE-2016-0151) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-0151) | Microsoft Client-Server Run-time Subsystem (CSRSS) | [advisory](https://docs.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-048) |
| SC04 | [CVE-2016-0165](https://www.cve.org/CVERecord?id=CVE-2016-0165) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-0165) | Microsoft Win32k | [advisory](http://www.securitytracker.com/id/1035529) |
| SC04 | [CVE-2016-0167](https://www.cve.org/CVERecord?id=CVE-2016-0167) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-0167) | Microsoft Win32k | [advisory](http://www.securitytracker.com/id/1035529) |
| SC04 | [CVE-2016-3309](https://www.cve.org/CVERecord?id=CVE-2016-3309) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-3309) | Microsoft Windows | [advisory](https://docs.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-098) |
| SC04 | [CVE-2016-3643](https://www.cve.org/CVERecord?id=CVE-2016-3643) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-3643) | SolarWinds Virtualization Manager | [advisory](https://www.exploit-db.com/exploits/39967/) |
| SC04 | [CVE-2016-7255](https://www.cve.org/CVERecord?id=CVE-2016-7255) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-7255) | Microsoft Win32k | [advisory](http://packetstormsecurity.com/files/140468/Microsoft-Windows-Kernel-win32k.sys-NtSetWindowLongPtr-Privilege-Escalation.html) |
| SC04 | [CVE-2017-0001](https://www.cve.org/CVERecord?id=CVE-2017-0001) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-0001) | Microsoft Graphics Device Interface (GDI) | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2017-0001) |
| SC04 | [CVE-2017-0005](https://www.cve.org/CVERecord?id=CVE-2017-0005) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-0005) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2017-0005) |
| SC04 | [CVE-2017-0213](https://www.cve.org/CVERecord?id=CVE-2017-0213) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-0213) | Microsoft Windows | [advisory](http://www.securityfocus.com/bid/98102) |
| SC04 | [CVE-2017-8543](https://www.cve.org/CVERecord?id=CVE-2017-8543) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-8543) | Microsoft Windows | [advisory](http://www.securityfocus.com/bid/98824) |
| SC04 | [CVE-2018-8440](https://www.cve.org/CVERecord?id=CVE-2018-8440) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-8440) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2018-8440) |
| SC04 | [CVE-2018-8589](https://www.cve.org/CVERecord?id=CVE-2018-8589) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-8589) | Microsoft Win32k | [advisory](http://www.securityfocus.com/bid/105796) |
| SC04 | [CVE-2019-0863](https://www.cve.org/CVERecord?id=CVE-2019-0863) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-0863) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0863) |
| SC04 | [CVE-2019-0880](https://www.cve.org/CVERecord?id=CVE-2019-0880) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-0880) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0880) |
| SC04 | [CVE-2019-1215](https://www.cve.org/CVERecord?id=CVE-2019-1215) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1215) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1215) |
| SC04 | [CVE-2019-1322](https://www.cve.org/CVERecord?id=CVE-2019-1322) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1322) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1322) |
| SC04 | [CVE-2019-1388](https://www.cve.org/CVERecord?id=CVE-2019-1388) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1388) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1388) |
| SC04 | [CVE-2019-1405](https://www.cve.org/CVERecord?id=CVE-2019-1405) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1405) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1405) |
| SC04 | [CVE-2019-3010](https://www.cve.org/CVERecord?id=CVE-2019-3010) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-3010) | Oracle Solaris | [advisory](http://www.oracle.com/technetwork/security-advisory/cpuoct2019-5072832.html) |
| SC04 | [CVE-2019-13272](https://www.cve.org/CVERecord?id=CVE-2019-13272) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-13272) | Linux Kernel | [advisory](http://packetstormsecurity.com/files/153663/Linux-PTRACE_TRACEME-Broken-Permission-Object-Lifetime-Handling.html) |
| SC04 | [CVE-2019-15752](https://www.cve.org/CVERecord?id=CVE-2019-15752) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-15752) | Docker Desktop Community Edition | [advisory](https://medium.com/%40morgan.henry.roman/elevation-of-privilege-in-docker-for-windows-2fd8450b478e) |
| SC04 | [CVE-2020-1472](https://www.cve.org/CVERecord?id=CVE-2020-1472) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-1472) | Microsoft Netlogon | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-1472) |
| SC04 | [CVE-2020-3950](https://www.cve.org/CVERecord?id=CVE-2020-3950) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-3950) | VMware Multiple Products | [advisory](https://www.vmware.com/security/advisories/VMSA-2020-0005.html) |
| SC04 | [CVE-2020-24557](https://www.cve.org/CVERecord?id=CVE-2020-24557) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-24557) | Trend Micro Apex One, OfficeScan, and Worry-Free Business Security | [advisory](https://success.trendmicro.com/solution/000263632) |
| SC04 | [CVE-2021-3493](https://www.cve.org/CVERecord?id=CVE-2021-3493) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-3493) | Linux Kernel | [advisory](https://ubuntu.com/security/notices/USN-4917-1) |
| SC04 | [CVE-2021-3560](https://www.cve.org/CVERecord?id=CVE-2021-3560) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-3560) | Red Hat Polkit | [advisory](https://bugzilla.redhat.com/show_bug.cgi?id=1961710) |
| SC04 | [CVE-2021-21551](https://www.cve.org/CVERecord?id=CVE-2021-21551) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-21551) | Dell dbutil Driver | [advisory](https://www.dell.com/support/kbdoc/en-us/000186019/dsa-2021-088-dell-client-platform-security-update-for-dell-driver-insufficient-access-control-vulnerability) |
| SC04 | [CVE-2021-30657](https://www.cve.org/CVERecord?id=CVE-2021-30657) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-30657) | Apple macOS | [advisory](https://support.apple.com/en-us/HT212325) |
| SC04 | [CVE-2021-30713](https://www.cve.org/CVERecord?id=CVE-2021-30713) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-30713) | Apple macOS | [advisory](https://support.apple.com/en-us/HT212529) |
| SC04 | [CVE-2021-31199](https://www.cve.org/CVERecord?id=CVE-2021-31199) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-31199) | Microsoft Enhanced Cryptographic Provider | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-31199) |
| SC04 | [CVE-2021-31201](https://www.cve.org/CVERecord?id=CVE-2021-31201) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-31201) | Microsoft Enhanced Cryptographic Provider | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-31201) |
| SC04 | [CVE-2021-33739](https://www.cve.org/CVERecord?id=CVE-2021-33739) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-33739) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-33739) |
| SC04 | [CVE-2021-33771](https://www.cve.org/CVERecord?id=CVE-2021-33771) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-33771) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-33771) |
| SC04 | [CVE-2021-34484](https://www.cve.org/CVERecord?id=CVE-2021-34484) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-34484) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34484) |
| SC04 | [CVE-2021-36934](https://www.cve.org/CVERecord?id=CVE-2021-36934) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-36934) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-36934) |
| SC04 | [CVE-2021-36948](https://www.cve.org/CVERecord?id=CVE-2021-36948) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-36948) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-36948) |
| SC04 | [CVE-2021-36955](https://www.cve.org/CVERecord?id=CVE-2021-36955) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-36955) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-36955) |
| SC04 | [CVE-2021-40450](https://www.cve.org/CVERecord?id=CVE-2021-40450) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-40450) | Microsoft Win32k | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-40450) |
| SC04 | [CVE-2021-41357](https://www.cve.org/CVERecord?id=CVE-2021-41357) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-41357) | Microsoft Win32k | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-41357) |
| SC04 | [CVE-2021-42278](https://www.cve.org/CVERecord?id=CVE-2021-42278) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-42278) | Microsoft Active Directory | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-42278) |
| SC04 | [CVE-2021-42287](https://www.cve.org/CVERecord?id=CVE-2021-42287) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-42287) | Microsoft Active Directory | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-42287) |
| SC04 | [CVE-2021-43226](https://www.cve.org/CVERecord?id=CVE-2021-43226) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-43226) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-43226) |
| SC04 | [CVE-2022-22718](https://www.cve.org/CVERecord?id=CVE-2022-22718) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-22718) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-22718) |
| SC04 | [CVE-2022-30190](https://www.cve.org/CVERecord?id=CVE-2022-30190) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-30190) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-30190) |
| SC04 | [CVE-2022-38028](https://www.cve.org/CVERecord?id=CVE-2022-38028) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-38028) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-38028) |
| SC04 | [CVE-2022-41091](https://www.cve.org/CVERecord?id=CVE-2022-41091) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-41091) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-41091) |
| SC04 | [CVE-2023-0386](https://www.cve.org/CVERecord?id=CVE-2023-0386) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-0386) | Linux Kernel | [advisory](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=4f11ada10d0a) |
| SC04 | [CVE-2023-24880](https://www.cve.org/CVERecord?id=CVE-2023-24880) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-24880) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-24880) |
| SC04 | [CVE-2023-28229](https://www.cve.org/CVERecord?id=CVE-2023-28229) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-28229) | Microsoft Windows CNG Key Isolation Service | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-28229) |
| SC04 | [CVE-2023-28434](https://www.cve.org/CVERecord?id=CVE-2023-28434) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-28434) | MinIO MinIO | [advisory](https://github.com/minio/minio/security/advisories/GHSA-2pxw-r47w-4p8c) |
| SC04 | [CVE-2023-29360](https://www.cve.org/CVERecord?id=CVE-2023-29360) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-29360) | Microsoft Streaming Service | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-29360) |
| SC04 | [CVE-2023-32046](https://www.cve.org/CVERecord?id=CVE-2023-32046) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-32046) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-32046) |
| SC04 | [CVE-2023-35674](https://www.cve.org/CVERecord?id=CVE-2023-35674) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-35674) | Android Framework | [advisory](https://android.googlesource.com/platform/frameworks/base/+/7428962d3b064ce1122809d87af65099d1129c9e) |
| SC04 | [CVE-2023-36033](https://www.cve.org/CVERecord?id=CVE-2023-36033) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-36033) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-36033) |
| SC04 | [CVE-2023-42824](https://www.cve.org/CVERecord?id=CVE-2023-42824) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-42824) | Apple iOS and iPadOS | [advisory](https://support.apple.com/en-us/HT213972) |
| SC04 | [CVE-2024-21338](https://www.cve.org/CVERecord?id=CVE-2024-21338) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-21338) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-21338) |
| SC04 | [CVE-2024-26169](https://www.cve.org/CVERecord?id=CVE-2024-26169) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-26169) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-26169) |
| SC04 | [CVE-2024-29748](https://www.cve.org/CVERecord?id=CVE-2024-29748) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-29748) | Android Pixel | [advisory](https://source.android.com/security/bulletin/pixel/2024-04-01) |
| SC04 | [CVE-2024-32896](https://www.cve.org/CVERecord?id=CVE-2024-32896) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-32896) | Android Pixel | [advisory](https://source.android.com/security/bulletin/pixel/2024-06-01) |
| SC04 | [CVE-2024-35250](https://www.cve.org/CVERecord?id=CVE-2024-35250) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-35250) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-35250) |
| SC04 | [CVE-2024-38014](https://www.cve.org/CVERecord?id=CVE-2024-38014) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-38014) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38014) |
| SC04 | [CVE-2024-38106](https://www.cve.org/CVERecord?id=CVE-2024-38106) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-38106) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38106) |
| SC04 | [CVE-2024-43093](https://www.cve.org/CVERecord?id=CVE-2024-43093) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-43093) | Android Framework | [advisory](https://android.googlesource.com/platform/frameworks/base/+/7f83c671626f9bf993581f4598c22482d87cba10) |
| SC04 | [CVE-2025-22225](https://www.cve.org/CVERecord?id=CVE-2025-22225) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-22225) | VMware ESXi | [advisory](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/25390) |
| SC04 | [CVE-2025-24200](https://www.cve.org/CVERecord?id=CVE-2025-24200) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-24200) | Apple iOS and iPadOS | [advisory](https://support.apple.com/en-us/122173) |
| SC04 | [CVE-2025-24990](https://www.cve.org/CVERecord?id=CVE-2025-24990) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-24990) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-24990) |
| SC04 | [CVE-2025-33073](https://www.cve.org/CVERecord?id=CVE-2025-33073) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-33073) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-33073) |
| SC04 | [CVE-2025-40602](https://www.cve.org/CVERecord?id=CVE-2025-40602) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-40602) | SonicWall SMA1000 appliance | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2025-0019) |
| SC04 | [CVE-2025-41244](https://www.cve.org/CVERecord?id=CVE-2025-41244) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-41244) | Broadcom VMware Aria Operations and VMware Tools | [advisory](http://support.broadcom.com/group/ecx/support-content-view/-/support-content/Security%20Advisories/VMSA-2025-0015--VMware-Aria-Operations-and-VMware-Tools-updates-address-multiple-vulnerabilities--CVE-2025-41244-CVE-2025-41245--CVE-2025-41246-/36149) |
| SC04 | [CVE-2025-48633](https://www.cve.org/CVERecord?id=CVE-2025-48633) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-48633) | Android Framework | [advisory](https://android.googlesource.com/platform/frameworks/base/+/d00bcda9f42dcf272d329e9bf9298f32af732f93) |
| SC04 | [CVE-2025-59230](https://www.cve.org/CVERecord?id=CVE-2025-59230) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-59230) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-59230) |
| SC04 | [CVE-2026-21533](https://www.cve.org/CVERecord?id=CVE-2026-21533) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-21533) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-21533) |
| SC04 | [CVE-2026-48172](https://www.cve.org/CVERecord?id=CVE-2026-48172) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-48172) | LiteSpeed cPanel Plugin | [advisory](https://www.litespeedtech.com/products/litespeed-web-server/control-panel-support/cpanel) |
| SC04 | [CVE-2026-56155](https://www.cve.org/CVERecord?id=CVE-2026-56155) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-56155) | Microsoft Active Directory Federation Services | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-56155) |
| SC04 | [CVE-2026-58704](https://www.cve.org/CVERecord?id=CVE-2026-58704) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-58704) | Google Pixel | [advisory](https://source.android.com/docs/security/bulletin/pixel/2026/2026-09-01) |
| SC04 | [CVE-2026-87886](https://www.cve.org/CVERecord?id=CVE-2026-87886) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-87886) | Acronis Backup | [advisory](https://security-advisory.acronis.com/advisories/SEC-10986) |
| SC04 | [CVE-2026-102490](https://www.cve.org/CVERecord?id=CVE-2026-102490) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-102490) | Zammad GmbH Zammad | [advisory](https://csirt.divd.nl/DIVD-2026-00015) |
| SC04 | [CVE-2026-123039](https://www.cve.org/CVERecord?id=CVE-2026-123039) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-123039) | Check Point Multiple Products | [advisory](https://support.checkpoint.com/results/sk/sk1000362) |
| SC04 | [CVE-2026-152070](https://www.cve.org/CVERecord?id=CVE-2026-152070) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-152070) | Acronis Acronis Backup | [advisory](https://security-advisory.acronis.com/advisories/SEC-12765) |
| SC05 | [CVE-2014-1812](https://www.cve.org/CVERecord?id=CVE-2014-1812) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-1812) | Microsoft Windows | [advisory](https://docs.microsoft.com/en-us/security-updates/securitybulletins/2014/ms14-025) |
| SC05 | [CVE-2019-0543](https://www.cve.org/CVERecord?id=CVE-2019-0543) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-0543) | Microsoft Windows | [advisory](http://www.securityfocus.com/bid/106408) |
| SC05 | [CVE-2020-0601](https://www.cve.org/CVERecord?id=CVE-2020-0601) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-0601) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-0601) |
| SC05 | [CVE-2022-0492](https://www.cve.org/CVERecord?id=CVE-2022-0492) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-0492) | Linux Kernel | [advisory](https://bugzilla.redhat.com/show_bug.cgi?id=2051505) |
| SC05 | [CVE-2022-26923](https://www.cve.org/CVERecord?id=CVE-2022-26923) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-26923) | Microsoft Active Directory | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-26923) |
| SC05 | [CVE-2022-26925](https://www.cve.org/CVERecord?id=CVE-2022-26925) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-26925) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-26925) |
| SC05 | [CVE-2023-20867](https://www.cve.org/CVERecord?id=CVE-2023-20867) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-20867) | VMware Tools | [advisory](https://www.vmware.com/security/advisories/VMSA-2023-0013.html) |
| SC05 | [CVE-2023-20963](https://www.cve.org/CVERecord?id=CVE-2023-20963) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-20963) | Android Framework | [advisory](https://source.android.com/security/bulletin/2023-03-01) |
| SC05 | [CVE-2023-41991](https://www.cve.org/CVERecord?id=CVE-2023-41991) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-41991) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213927) |
| SC05 | [CVE-2024-27834](https://www.cve.org/CVERecord?id=CVE-2024-27834) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-27834) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/120896) |
| SC05 | [CVE-2024-37085](https://www.cve.org/CVERecord?id=CVE-2024-37085) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-37085) | VMware ESXi | [advisory](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/24505) |
| SC05 | [CVE-2024-49039](https://www.cve.org/CVERecord?id=CVE-2024-49039) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-49039) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-49039) |
| SC05 | [CVE-2025-31201](https://www.cve.org/CVERecord?id=CVE-2025-31201) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-31201) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/122282) |
| SC05 | [CVE-2025-48572](https://www.cve.org/CVERecord?id=CVE-2025-48572) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-48572) | Android Framework | [advisory](https://android.googlesource.com/platform/frameworks/base/+/e707f6600330691f9c67dc023c09f4cd2fc59192) |
| SC05 | [CVE-2026-65400](https://www.cve.org/CVERecord?id=CVE-2026-65400) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-65400) | Apple macOS | [advisory](https://support.apple.com/en-us/148170) |
| SC05 | [CVE-2026-123158](https://www.cve.org/CVERecord?id=CVE-2026-123158) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-123158) | OpenBSD OpenSSH | [advisory](https://www.openssh.org/releasenotes.html#10.6p2) |
| SC05 | [CVE-2026-133469](https://www.cve.org/CVERecord?id=CVE-2026-133469) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-133469) | Vates Xen Orchestra | [advisory](https://github.com/vatesfr/xen-orchestra/security/advisories/GHSA-2r3w-c2vx-fv5g) |
| SC06 | [CVE-2015-0016](https://www.cve.org/CVERecord?id=CVE-2015-0016) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-0016) | Microsoft Windows | [advisory](http://www.securityfocus.com/bid/71965) |
| SC06 | [CVE-2015-1130](https://www.cve.org/CVERecord?id=CVE-2015-1130) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-1130) | Apple OS X | [advisory](https://support.apple.com/HT204659) |
| SC06 | [CVE-2019-0841](https://www.cve.org/CVERecord?id=CVE-2019-0841) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-0841) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0841) |
| SC06 | [CVE-2019-1064](https://www.cve.org/CVERecord?id=CVE-2019-1064) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1064) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2019-1064) |
| SC06 | [CVE-2019-1069](https://www.cve.org/CVERecord?id=CVE-2019-1069) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1069) | Microsoft Task Scheduler | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2019-1069) |
| SC06 | [CVE-2019-1129](https://www.cve.org/CVERecord?id=CVE-2019-1129) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1129) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1129) |
| SC06 | [CVE-2019-1130](https://www.cve.org/CVERecord?id=CVE-2019-1130) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1130) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1130) |
| SC06 | [CVE-2019-1253](https://www.cve.org/CVERecord?id=CVE-2019-1253) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1253) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1253) |
| SC06 | [CVE-2019-1315](https://www.cve.org/CVERecord?id=CVE-2019-1315) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1315) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1315) |
| SC06 | [CVE-2019-1385](https://www.cve.org/CVERecord?id=CVE-2019-1385) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1385) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1385) |
| SC06 | [CVE-2020-0638](https://www.cve.org/CVERecord?id=CVE-2020-0638) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-0638) | Microsoft Update Notification Manager | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-0638) |
| SC06 | [CVE-2020-0683](https://www.cve.org/CVERecord?id=CVE-2020-0683) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-0683) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-0683) |
| SC06 | [CVE-2020-0787](https://www.cve.org/CVERecord?id=CVE-2020-0787) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-0787) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-0787) |
| SC06 | [CVE-2021-40444](https://www.cve.org/CVERecord?id=CVE-2021-40444) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-40444) | Microsoft MSHTML | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-40444) |
| SC06 | [CVE-2021-41379](https://www.cve.org/CVERecord?id=CVE-2021-41379) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-41379) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-41379) |
| SC06 | [CVE-2022-21919](https://www.cve.org/CVERecord?id=CVE-2022-21919) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-21919) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-21919) |
| SC06 | [CVE-2022-21999](https://www.cve.org/CVERecord?id=CVE-2022-21999) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-21999) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-21999) |
| SC06 | [CVE-2022-22047](https://www.cve.org/CVERecord?id=CVE-2022-22047) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-22047) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-22047) |
| SC06 | [CVE-2022-30333](https://www.cve.org/CVERecord?id=CVE-2022-30333) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-30333) | RARLAB UnRAR | [advisory](https://www.rarlab.com/rar_add.htm) |
| SC06 | [CVE-2023-36874](https://www.cve.org/CVERecord?id=CVE-2023-36874) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-36874) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-36874) |
| SC06 | [CVE-2024-43451](https://www.cve.org/CVERecord?id=CVE-2024-43451) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-43451) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-43451) |
| SC06 | [CVE-2025-21391](https://www.cve.org/CVERecord?id=CVE-2025-21391) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-21391) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-21391) |
| SC06 | [CVE-2025-24054](https://www.cve.org/CVERecord?id=CVE-2025-24054) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-24054) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-24054) |
| SC06 | [CVE-2025-33053](https://www.cve.org/CVERecord?id=CVE-2025-33053) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-33053) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-33053) |
| SC06 | [CVE-2025-60710](https://www.cve.org/CVERecord?id=CVE-2025-60710) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-60710) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-60710) |
| SC06 | [CVE-2026-81963](https://www.cve.org/CVERecord?id=CVE-2026-81963) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-81963) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-81963) |
| SC07 | [CVE-2012-0151](https://www.cve.org/CVERecord?id=CVE-2012-0151) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2012-0151) | Microsoft Windows | [advisory](http://www.securitytracker.com/id?1026906) |
| SC07 | [CVE-2012-0767](https://www.cve.org/CVERecord?id=CVE-2012-0767) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2012-0767) | Adobe Flash Player | [advisory](http://lists.opensuse.org/opensuse-security-announce/2012-02/msg00014.html) |
| SC07 | [CVE-2012-1535](https://www.cve.org/CVERecord?id=CVE-2012-1535) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2012-1535) | Adobe Flash Player | [advisory](http://www.adobe.com/support/security/bulletins/apsb12-18.html) |
| SC07 | [CVE-2013-3906](https://www.cve.org/CVERecord?id=CVE-2013-3906) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2013-3906) | Microsoft Graphics Component | [advisory](https://docs.microsoft.com/en-us/security-updates/securitybulletins/2013/ms13-096) |
| SC07 | [CVE-2013-6282](https://www.cve.org/CVERecord?id=CVE-2013-6282) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2013-6282) | Linux Kernel | [advisory](http://www.kernel.org/pub/linux/kernel/v3.x/ChangeLog-3.5.5) |
| SC07 | [CVE-2014-4148](https://www.cve.org/CVERecord?id=CVE-2014-4148) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-4148) | Microsoft Windows | [advisory](http://blogs.technet.com/b/srd/archive/2014/10/14/accessing-risk-for-the-october-2014-security-updates.aspx) |
| SC07 | [CVE-2014-6271](https://www.cve.org/CVERecord?id=CVE-2014-6271) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-6271) | GNU Bourne-Again Shell (Bash) | [advisory](https://www.exploit-db.com/exploits/37816/) |
| SC07 | [CVE-2014-6278](https://www.cve.org/CVERecord?id=CVE-2014-6278) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-6278) | GNU GNU Bash | [advisory](http://www-01.ibm.com/support/docview.wss?uid=ssg1S1004897) |
| SC07 | [CVE-2014-7169](https://www.cve.org/CVERecord?id=CVE-2014-7169) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-7169) | GNU Bourne-Again Shell (Bash) | [advisory](http://packetstormsecurity.com/files/128517/VMware-Security-Advisory-2014-0010.html) |
| SC07 | [CVE-2015-1635](https://www.cve.org/CVERecord?id=CVE-2015-1635) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-1635) | Microsoft HTTP.sys | [advisory](https://docs.microsoft.com/en-us/security-updates/securitybulletins/2015/ms15-034) |
| SC07 | [CVE-2017-0148](https://www.cve.org/CVERecord?id=CVE-2017-0148) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-0148) | Microsoft SMBv1 server | [advisory](https://www.exploit-db.com/exploits/41891/) |
| SC07 | [CVE-2018-8414](https://www.cve.org/CVERecord?id=CVE-2018-8414) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-8414) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2018-8414) |
| SC07 | [CVE-2019-15949](https://www.cve.org/CVERecord?id=CVE-2019-15949) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-15949) | Nagios Nagios XI | [advisory](https://github.com/jakgibb/nagiosxi-root-rce-exploit) |
| SC07 | [CVE-2020-0041](https://www.cve.org/CVERecord?id=CVE-2020-0041) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-0041) | Android Android Kernel | [advisory](https://source.android.com/security/bulletin/2020-03-01) |
| SC07 | [CVE-2020-0646](https://www.cve.org/CVERecord?id=CVE-2020-0646) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-0646) | Microsoft .NET Framework | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-0646) |
| SC07 | [CVE-2020-1040](https://www.cve.org/CVERecord?id=CVE-2020-1040) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-1040) | Microsoft Hyper-V RemoteFX | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-1040) |
| SC07 | [CVE-2020-1350](https://www.cve.org/CVERecord?id=CVE-2020-1350) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-1350) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-1350) |
| SC07 | [CVE-2021-1879](https://www.cve.org/CVERecord?id=CVE-2021-1879) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-1879) | Apple iOS, iPadOS, and watchOS | [advisory](https://support.apple.com/en-us/HT212256) |
| SC07 | [CVE-2021-38000](https://www.cve.org/CVERecord?id=CVE-2021-38000) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-38000) | Google Chromium Intents | [advisory](https://chromereleases.googleblog.com/2021/10/stable-channel-update-for-desktop_28.html) |
| SC07 | [CVE-2022-2856](https://www.cve.org/CVERecord?id=CVE-2022-2856) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-2856) | Google Chromium Intents | [advisory](https://chromereleases.googleblog.com/2022/08/stable-channel-update-for-desktop_16.html) |
| SC07 | [CVE-2022-47966](https://www.cve.org/CVERecord?id=CVE-2022-47966) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-47966) | Zoho ManageEngine | [advisory](https://github.com/apache/santuario-xml-security-java/tags?after=1.4.6) |
| SC07 | [CVE-2023-36563](https://www.cve.org/CVERecord?id=CVE-2023-36563) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-36563) | Microsoft WordPad | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-36563) |
| SC07 | [CVE-2023-41061](https://www.cve.org/CVERecord?id=CVE-2023-41061) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-41061) | Apple iOS, iPadOS, and watchOS | [advisory](https://support.apple.com/en-us/HT213905) |
| SC07 | [CVE-2024-20399](https://www.cve.org/CVERecord?id=CVE-2024-20399) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-20399) | Cisco NX-OS | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-nxos-cmd-injection-xD9OhyOP) |
| SC07 | [CVE-2024-21351](https://www.cve.org/CVERecord?id=CVE-2024-21351) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-21351) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-21351) |
| SC07 | [CVE-2024-30040](https://www.cve.org/CVERecord?id=CVE-2024-30040) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-30040) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-30040) |
| SC07 | [CVE-2024-43573](https://www.cve.org/CVERecord?id=CVE-2024-43573) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-43573) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-43573) |
| SC07 | [CVE-2024-44309](https://www.cve.org/CVERecord?id=CVE-2024-44309) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-44309) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/121752) |
| SC07 | [CVE-2024-55956](https://www.cve.org/CVERecord?id=CVE-2024-55956) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-55956) | Cleo Multiple Products | [advisory](https://support.cleo.com/hc/en-us/articles/28408134019735-Cleo-Product-Security-Advisory-CVE-Pending) |
| SC07 | [CVE-2025-32706](https://www.cve.org/CVERecord?id=CVE-2025-32706) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-32706) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-32706) |
| SC07 | [CVE-2026-25108](https://www.cve.org/CVERecord?id=CVE-2026-25108) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-25108) | Soliton Systems K.K FileZen | [advisory](https://www.soliton.co.jp/support/2026/006657.html) |
| SC07 | [CVE-2026-96951](https://www.cve.org/CVERecord?id=CVE-2026-96951) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-96951) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-96951) |
| SC07 | [CVE-2026-106931](https://www.cve.org/CVERecord?id=CVE-2026-106931) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-106931) | EG Secure Solutions SiteGuard Server Edition | [advisory](https://www.eg-secure.co.jp/siteguard/news/alert-202610-1) |
| SC07 | [CVE-2026-145459](https://www.cve.org/CVERecord?id=CVE-2026-145459) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-145459) | Apple iOS and iPadOS | [advisory](https://support.apple.com/en-us/150281) |
| SC07 | [CVE-2026-152079](https://www.cve.org/CVERecord?id=CVE-2026-152079) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-152079) | Acronis Acronis Backup | [advisory](https://security-advisory.acronis.com/advisories/SEC-12778) |
| SC08 | [CVE-2014-0196](https://www.cve.org/CVERecord?id=CVE-2014-0196) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-0196) | Linux Kernel | [advisory](http://www.ubuntu.com/usn/USN-2203-1) |
| SC08 | [CVE-2016-5195](https://www.cve.org/CVERecord?id=CVE-2016-5195) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-5195) | Linux Kernel | [advisory](http://rhn.redhat.com/errata/RHSA-2016-2107.html) |
| SC08 | [CVE-2021-1782](https://www.cve.org/CVERecord?id=CVE-2021-1782) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-1782) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT212147) |
| SC08 | [CVE-2022-26904](https://www.cve.org/CVERecord?id=CVE-2022-26904) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-26904) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-26904) |
| SC08 | [CVE-2022-48618](https://www.cve.org/CVERecord?id=CVE-2022-48618) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-48618) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213535) |
| SC08 | [CVE-2023-36884](https://www.cve.org/CVERecord?id=CVE-2023-36884) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-36884) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-36884) |
| SC08 | [CVE-2024-30088](https://www.cve.org/CVERecord?id=CVE-2024-30088) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-30088) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-30088) |
| SC08 | [CVE-2025-22224](https://www.cve.org/CVERecord?id=CVE-2025-22224) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-22224) | VMware ESXi and Workstation | [advisory](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/25390) |
| SC08 | [CVE-2025-39964](https://www.cve.org/CVERecord?id=CVE-2025-39964) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-39964) | Linux Kernel | [advisory](https://git.kernel.org/stable/c/0f28c4adbc4a97437874c9b669fd7958a8c6d6ce) |
| SC08 | [CVE-2025-43510](https://www.cve.org/CVERecord?id=CVE-2025-43510) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-43510) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/125632) |
| SC08 | [CVE-2025-62215](https://www.cve.org/CVERecord?id=CVE-2025-62215) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-62215) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-62215) |
| SC09 | [CVE-2011-0609](https://www.cve.org/CVERecord?id=CVE-2011-0609) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2011-0609) | Adobe Flash Player | [advisory](http://www.securityfocus.com/bid/46860) |
| SC09 | [CVE-2020-7247](https://www.cve.org/CVERecord?id=CVE-2020-7247) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-7247) | OpenBSD OpenSMTPD | [advisory](https://www.openbsd.org/security.html) |
| SC09 | [CVE-2023-41992](https://www.cve.org/CVERecord?id=CVE-2023-41992) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-41992) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213932) |
| SC09 | [CVE-2023-41993](https://www.cve.org/CVERecord?id=CVE-2023-41993) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-41993) | Apple Multiple Products | [advisory](https://support.apple.com/en-us/HT213940) |
| SC09 | [CVE-2025-39682](https://www.cve.org/CVERecord?id=CVE-2025-39682) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-39682) | Linux Kernel | [advisory](https://git.kernel.org/stable/c/2902c3ebcca52ca845c03182000e8d71d3a5196f) |
| SC10 | [CVE-2013-7331](https://www.cve.org/CVERecord?id=CVE-2013-7331) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2013-7331) | Microsoft Internet Explorer | [advisory](https://soroush.secproject.com/blog/2013/04/microsoft-xmldom-in-ie-can-divulge-information-of-local-drivenetwork-in-error-messages/) |
| SC10 | [CVE-2015-0310](https://www.cve.org/CVERecord?id=CVE-2015-0310) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-0310) | Adobe Flash Player | [advisory](http://security.gentoo.org/glsa/glsa-201502-02.xml) |
| SC10 | [CVE-2016-3298](https://www.cve.org/CVERecord?id=CVE-2016-3298) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-3298) | Microsoft Internet Explorer | [advisory](https://docs.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-118) |
| SC10 | [CVE-2017-0147](https://www.cve.org/CVERecord?id=CVE-2017-0147) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-0147) | Microsoft SMBv1 server | [advisory](https://www.exploit-db.com/exploits/41891/) |
| SC10 | [CVE-2019-0703](https://www.cve.org/CVERecord?id=CVE-2019-0703) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-0703) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0703) |
| SC10 | [CVE-2021-31955](https://www.cve.org/CVERecord?id=CVE-2021-31955) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-31955) | Microsoft Windows | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2021-31955) |
| SC10 | [CVE-2023-21237](https://www.cve.org/CVERecord?id=CVE-2023-21237) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-21237) | Android Pixel | [advisory](https://source.android.com/security/bulletin/pixel/2023-06-01) |
| SC10 | [CVE-2024-39891](https://www.cve.org/CVERecord?id=CVE-2024-39891) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-39891) | Twilio Authy | [advisory](https://cwe.mitre.org/data/definitions/203.html) |
| SC10 | [CVE-2025-24984](https://www.cve.org/CVERecord?id=CVE-2025-24984) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-24984) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-24984) |
| SC10 | [CVE-2026-20805](https://www.cve.org/CVERecord?id=CVE-2026-20805) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-20805) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20805) |
| SC11 | [CVE-2013-3900](https://www.cve.org/CVERecord?id=CVE-2013-3900) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2013-3900) | Microsoft WinVerifyTrust function | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2013-3900) |
| SC11 | [CVE-2020-1464](https://www.cve.org/CVERecord?id=CVE-2020-1464) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-1464) | Microsoft Windows | [advisory](https://medium.com/%40TalBeerySec/glueball-the-story-of-cve-2020-1464-50091a1f98bd) |
| SC11 | [CVE-2025-32463](https://www.cve.org/CVERecord?id=CVE-2025-32463) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-32463) | Sudo Sudo | [advisory](https://www.sudo.ws/security/advisories/) |
| SC12 | [CVE-2018-0824](https://www.cve.org/CVERecord?id=CVE-2018-0824) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0824) | Microsoft Windows | [advisory](http://www.securitytracker.com/id/1040848) |
| SC12 | [CVE-2021-31010](https://www.cve.org/CVERecord?id=CVE-2021-31010) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-31010) | Apple iOS, macOS, watchOS | [advisory](https://support.apple.com/en-us/HT212804) |
| SC12 | [CVE-2025-59287](https://www.cve.org/CVERecord?id=CVE-2025-59287) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-59287) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-59287) |
| SC12 | [CVE-2026-23871](https://www.cve.org/CVERecord?id=CVE-2026-23871) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-23871) | Meta Platforms WhatsApp | [advisory](https://www.facebook.com/security/advisories/cve-2026-23871) |
