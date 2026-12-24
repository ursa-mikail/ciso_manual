# CISO Manual, Volume 1: SYSTEM

**Scope:** operating systems, compute platforms and the machines that run the bank
**Owner:** Group CISO. **Co-owner:** Head of Infrastructure
**Version:** 1.0, 23 December 2026. Review quarterly, and after any Severity 1 incident.
**Keywords:** MUST is mandatory. SHOULD needs a written reason to skip.

---

## 0. Act on these first

| Deadline or state | Item | Action |
|---|---|---|
| **12 January 2027** | [Windows Server 2016 extended support ends](https://www.bleepingcomputer.com/news/microsoft/microsoft-windows-server-2016-reaches-end-of-support-in-january/amp/) | Upgrade, retire, or enroll in [Extended Security Updates](https://techcommunity.microsoft.com/t5/windows-it-pro-blog/plan-for-windows-server-2016-and-windows-10-2016-ltsb-end-of/ba-p/4496136). Isolate what remains. |
| **Already expired (June and October 2026)** | [Microsoft 2011 Secure Boot certificates](https://support.microsoft.com/help/5036210) | Verify the 2023 certificates on every Windows and relevant Linux host. Old machines still boot, so this fails silently. |
| Already out of standard support | Windows 10, Exchange Server 2016/2019, vSphere 7, RHEL 7 | Confirm paid extended coverage or a dated exit. |
| Active campaigns | AI agent intrusions (ARTEX and similar) | Hunt from 1 August 2026. See section 7. |

---

## 1. Doctrine

A system is trustworthy only if we can answer five questions **with evidence**:

1. Do we know it exists and who owns it?
2. Was it built from a known-good source?
3. Who and what can control it?
4. Would we see it being abused?
5. Can we destroy and rebuild it?

A "no" to any one makes it a liability.

### System invariants

| ID | Invariant |
|---|---|
| SY-1 | No unmanaged system reaches production or corporate resources. |
| SY-2 | No system runs past vendor support without an expiring, executive-signed exception and isolation. |
| SY-3 | No human holds standing administrator rights. |
| SY-4 | No unapproved code executes on Tier 0 or payment systems. |
| SY-5 | No system is the only copy of anything, including its own build recipe. |
| SY-6 | No administrator of a system can also erase its logs and its backups. |
| SY-7 | No credential for a higher tier is ever exposed on a lower-tier system. |

---

## 2. Scope and boundaries

| In this volume | Handled elsewhere |
|---|---|
| Server, endpoint, mobile OS; mainframe and midrange | Network devices and traffic: [network.md](network.md) |
| Host hardening of the platforms below | DNS, time, certificates, secrets, storage, backup, cloud foundation, sites: [infra.md](infra.md) |
| Hypervisors, containers, orchestration, cloud compute | Application code and libraries: [software.md](software.md) |
| Directory and identity **hosts**, database hosts | Firmware, chips, HSMs, physical: [hardware.md](hardware.md) |
| ATM, POS, branch and appliance operating systems | SaaS, vendors, service operations: [service.md](service.md) |
| AI model and agent hosts | Cryptography and protocol design: [protocol.md](protocol.md) |

Where two volumes touch, **both** name an owner. Gaps live at boundaries.

---

## 3. How coverage is proven

"Exhaustive" is a claim nobody should accept without a test. This is the test:

> **Every asset class x every lifecycle stage = a control, or a signed exception. No blank cells.**

**Asset classes (A1 to A12)**

A1 Windows server. A2 Linux server. A3 Unix, IBM i, mainframe. A4 Directory and identity hosts. A5 Database hosts. A6 Hypervisors and storage controllers. A7 Containers and Kubernetes. A8 Cloud compute and serverless. A9 Workstations and admin workstations. A10 Mobile. A11 ATM, POS, branch, appliances, building systems. A12 AI, build and automation hosts.

**Lifecycle stages:** Inventory, Build, Harden, Access, Change, Patch, Detect, Respond, Recover, Retire.

That is 120 cells. Sections 5 and 6 fill them by default and by platform. The GRC system MUST hold the grid, with an owner and latest evidence per cell. A cell without evidence from the last 90 days counts as blank.

---

## 4. Tiering

| Tier | Examples | Minimum bar |
|---|---|---|
| **0: Control** | AD domain controllers, IdP, PKI, hypervisor and cloud management, backup, EDR and deployment consoles, CI/CD | Dedicated admin workstations, allowlisting, two-person change, isolated recovery |
| **1: Money and records** | Core banking, payments, SWIFT, cards, customer databases | Allowlisting, dual control, egress deny, tested restore |
| **2: Business** | Internal apps, branch, middleware | Full baseline |
| **3: Low impact** | Kiosks without data, sandboxes with synthetic data | Full baseline, rebuild instead of repair |

**Rule:** a system inherits the highest tier of anything it can control. A monitoring agent with root on a domain controller is Tier 0.

---

## 5. Universal controls

Every system, every class. **Verify** is the evidence an auditor runs, not a document review.

### 5.1 Inventory

| ID | Requirement | Verify |
|---|---|---|
| SYS-INV-1 | Authoritative inventory: owner, tier, OS, version, support end date, location, data class | Reconcile daily against EDR, directory, cloud APIs, DHCP and hypervisor. Unmatched under 1% |
| SYS-INV-2 | Unknown systems are quarantined automatically | Plug in a rogue test VM and time the quarantine |
| SYS-INV-3 | Support end dates tracked 18 months ahead | Report with a funded plan for each item |

### 5.2 Build

| ID | Requirement | Verify |
|---|---|---|
| SYS-BLD-1 | Built only from signed golden images or code | Image hash traces to a pipeline run |
| SYS-BLD-2 | Images rebuilt at least monthly | Image age report |
| SYS-BLD-3 | Secure Boot or measured boot on, with attestation for Tier 0 and 1 | Attestation failure blocks access |
| SYS-BLD-4 | No secrets baked into images | Secret scan of every image |

### 5.3 Harden

| ID | Requirement | Verify |
|---|---|---|
| SYS-HRD-1 | CIS Benchmark or DISA STIG applied as code, deviations recorded | Daily scan, 95% pass, 100% on Tier 0 |
| SYS-HRD-2 | Unused services, ports, packages and accounts removed | Compare running state to declared role |
| SYS-HRD-3 | Drift is reverted or alerted within 1 hour | Change a setting by hand and watch |
| SYS-HRD-4 | Full-disk or volume encryption, keys held separately | Encryption status report |
| SYS-HRD-5 | Application allowlisting on Tier 0 and 1 | Run an unsigned binary. It must fail |
| SYS-HRD-6 | Time synchronized from authenticated internal sources | Drift alert above 1 second |

### 5.4 Access

| ID | Requirement | Verify |
|---|---|---|
| SYS-ACC-1 | Phishing-resistant MFA for all interactive admin access | Attempt password-only login |
| SYS-ACC-2 | Just-in-time elevation with ticket and expiry | No permanent members of admin groups |
| SYS-ACC-3 | Admin only from hardened admin workstations for Tier 0 and 1 | Attempt from a normal laptop |
| SYS-ACC-4 | Unique, rotated local admin password per host | Credential reuse scan returns zero |
| SYS-ACC-5 | Service accounts: no interactive logon, least privilege, managed secrets | Quarterly graph analysis of attack paths |
| SYS-ACC-6 | Two sealed break-glass accounts, alerted on use | Test twice a year |

### 5.5 Change

| ID | Requirement | Verify |
|---|---|---|
| SYS-CHG-1 | Production changes only through pipeline or recorded session | Unticketed change raises an alert |
| SYS-CHG-2 | Two-person approval for Tier 0 and 1 | Pipeline policy test |
| SYS-CHG-3 | All fleet-wide pushes staged, including security agent content | No path reaches 100% in one step |

### 5.6 Patch and vulnerability

Timelines follow the risk logic of [CISA BOD 26-04](https://it.tenable.com/blog/start-with-exposure-a-bod-26-04-compliance-playbook-for-federal-agencies) (exposure, known exploitation, automatability, impact). It binds US federal civilian agencies, not banks. Treat it as a floor. The internal targets below are this manual's proposals.

| Priority | Condition | Shield | Remediate |
|---|---|---|---|
| P0 | Exposed, exploited, full control | 4 hours | 72 hours **plus forensic triage** |
| P1 | Exposed or exploited, serious impact | 24 hours | 3 days |
| P2 | Automatable or Tier 0/1 | 72 hours | 14 days |
| P3 | All else | Not required | Next cycle, 45 days at most |

- **SYS-VUL-1:** authenticated scanning or agent coverage of at least 98%, refreshed daily.
- **SYS-VUL-2:** "Shield" means isolate, disable or filter. Patching does not evict an intruder already inside.
- **SYS-VUL-3:** closure requires a rescan, never a ticket status.

### 5.7 Detect

| ID | Requirement | Verify |
|---|---|---|
| SYS-DET-1 | EDR with tamper protection wherever supported. Compensating sensors elsewhere | Coverage 100% of supported hosts |
| SYS-DET-2 | Logs for logon, privilege, process, script, service, task, driver and policy events shipped off-host in under 1 minute | Silent host alerts within 15 minutes |
| SYS-DET-3 | At least 12 months retention, 90 days hot, write-once | Retrieve a sample from month 11 |
| SYS-DET-4 | Canary accounts, keys and files on every tier | Touch one and time the response |

### 5.8 Respond and recover

| ID | Requirement | Verify |
|---|---|---|
| SYS-RSP-1 | Any host can be network-isolated in under 5 minutes | Monthly random drill |
| SYS-RSP-2 | Memory and disk capture ready per platform | Capture during exercise |
| SYS-REC-1 | Compromised Tier 0 and 1 hosts are rebuilt, not cleaned | Incident records |
| SYS-REC-2 | Immutable backups under separate identity | Attempt deletion with production admin |
| SYS-REC-3 | Restore meets stated recovery time and point | Monthly Tier 0/1 restore |

### 5.9 Retire

| ID | Requirement | Verify |
|---|---|---|
| SYS-RET-1 | Remove accounts, secrets, certificates, DNS, firewall rules and monitoring | No orphans after 7 days |
| SYS-RET-2 | Sanitize media per NIST SP 800-88 | Certificate per asset |

---

## 6. Platform baselines

These add to section 5. Test each in a canary ring first, because several can break legacy applications.

### A1. Windows Server
- Credential Guard (member servers), LSA protection, App Control for Business, attack surface reduction rules.
- Disable SMBv1, NTLMv1, WDigest, LLMNR and NetBIOS name resolution. Require SMB signing. Plan NTLM retirement.
- PowerShell script-block and module logging. Remove PowerShell 2.0.
- RDP only through a brokered gateway with MFA.

### A2. Linux
- SSH: short-lived certificates, no root login, no password or keyboard-interactive authentication.
- SELinux or AppArmor enforcing. `auditd` or eBPF sensor.
- Restrict kernel module loading, unprivileged BPF, `ptrace`, `kexec` and unprivileged user namespaces.
- `/tmp` and `/dev/shm` mounted `nodev,nosuid,noexec`.
- Use live patching where supported, then reboot within 30 days.

### A3. Mainframe, IBM i, Unix
- MFA for all privileged users. No shared IDs.
- z/OS: review APF-authorized libraries, `SURROGAT` and started-task rights. Send SMF records to the SIEM.
- IBM i: security level 40 or higher, restrict `*ALLOBJ`, enable the audit journal.
- Include them in red-team scope. "Nobody attacks the mainframe" is not a control.

### A4. Directory and identity hosts (highest priority)
- Domain controllers do nothing else. No browsing, no extra agents without Tier 0 review, Print Spooler off.
- Protected Users for admins. No unconstrained delegation. Machine account quota zero.
- Audit certificate services templates and enrollment endpoints.
- Alert on DCSync, new federation trusts, token-signing changes and new application credentials.
- Rehearse forest recovery and a double `krbtgt` rotation.

### A5. Database hosts
- No internet egress. No OS command features unless excepted.
- Separate DBA from OS admin and from key custodian.
- Alert on bulk export, new privileged users and audit changes.

### A6. Hypervisors and storage
- Management on an isolated network, **not** authenticated by the production directory.
- Lockdown mode, allow only installed signed code (ESXi `execInstalledOnly`), shell and SSH off.
- Alert on mass power-off, snapshot deletion and datastore encryption patterns.

### A7. Containers and Kubernetes
- Pod Security Standards `restricted`. No privileged pods, host paths or host networking.
- Admission control rejects unsigned images.
- No standing `cluster-admin`. Encrypt secrets in etcd. API server never public.
- Block pod access to cloud metadata. Runtime detection on every node.
- Short-lived nodes, replaced rather than patched.

### A8. Cloud compute and serverless
- Organization guardrails deny public exposure, log disablement and unapproved regions.
- Token-required metadata service (IMDSv2 or equivalent). No long-lived access keys.
- Serverless: one role per function, no secrets in environment variables.
- Separate accounts per workload and environment.

### A9. Workstations
- No local admin. Allowlisting or reputation control. Block macros from the internet.
- Browser extensions by allowlist.
- Admin workstations: no email, no web, no personal use.
- Developers get isolated, rebuildable environments. Their machines hold keys to production.

### A10. Mobile
- Managed or app-protected only. Block rooted and outdated devices.
- Wipe tested. No bank data in personal backups.

### A11. ATM, POS, branch, appliances, building systems
- Allowlisting, encrypted disk, locked boot order, USB control, signed updates.
- Agentless systems sit in isolated segments with passive monitoring.
- Change every default credential. Vendor access is brokered, recorded and time-boxed.

### A12. AI, build and automation hosts
- Sandboxed execution, no ambient cloud credentials, egress allowlist.
- Agents get their own identities, narrow tools, spend limits and a kill switch.
- Build runners are destroyed after each job. Deployment tools are Tier 0.
- Never expose model gateways or notebooks to the internet.

---

## 7. Threat coverage

Organized by [MITRE ATT&CK](https://attack.mitre.org/) tactics. Test each row at least quarterly.

| Tactic | System abuse | Prevent | Detect |
|---|---|---|---|
| Reconnaissance | Scanning exposed hosts | Minimize exposure | Outside-in monitoring |
| Resource development | Stolen keys, rented infrastructure | Short-lived credentials | Leaked-secret monitoring |
| Initial access | Exploit, stolen login | Shield and patch, MFA | New source or client |
| Execution | Scripts, living off the land | Allowlisting | Process lineage |
| Persistence | Services, tasks, keys, web shells | Read-only and rebuilt hosts | New autostart alerts |
| Privilege escalation | Kernel, sudo, delegation flaws | Patch, tiering | Privilege change events |
| Defense evasion | Kill EDR, clear logs, bad drivers | Tamper protection, driver blocklist | Sensor silence |
| Credential access | Memory dumps, DCSync | Credential Guard, tiering | Access to credential stores |
| Discovery | Rapid enumeration | Least privilege | Burst detection |
| Lateral movement | RDP, SSH, WinRM, admin tools | Tiering, brokered access | New host-to-host paths |
| Collection | Secret and data sweeps | Vaulting | Many secret files read quickly |
| Command and control | Tunnels, remote tools | Egress deny | Unapproved destinations |
| Exfiltration | Bulk copy | Egress and volume limits | Volume anomalies |
| Impact | Encrypt, wipe, destroy VMs | Separate backup identity | Mass change detection |

---

## 8. Compromised system playbook

1. **Declare.** Assign a commander. Start a timeline.
2. **Isolate** at network or EDR level. Do not power off, since memory is evidence.
3. **Capture** memory, disk and logs.
4. **Scope** by identity: every account, key and session that touched the host.
5. **Revoke** them all together.
6. **Rebuild** from a known-good image. Restore data only, not executables.
7. **Close the entry path** before reconnecting.
8. **Watch** for 30 days. Report on the regulatory clock.

If a **Tier 0** system is compromised, assume the whole domain or tenant is compromised until proven otherwise.

---

## 9. Verification quick checks

Run with approval. These are spot checks, not a substitute for benchmark scans.

**Windows (elevated PowerShell)**

```powershell
Confirm-SecureBootUEFI
Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing |
  Select-Object UEFICA2023Status          # expect: Updated
Get-SmbServerConfiguration |
  Select-Object EnableSMB1Protocol, RequireSecuritySignature   # expect: False, True
Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa |
  Select-Object RunAsPPL                  # expect: 1 or 2
Get-LocalGroupMember -Group Administrators
```

**Linux (root)**

```bash
sshd -T | grep -Ei 'permitrootlogin|passwordauthentication|kbdinteractiveauthentication'
getenforce 2>/dev/null || aa-status
sysctl kernel.unprivileged_bpf_disabled kernel.yama.ptrace_scope \
       kernel.kexec_load_disabled kernel.kptr_restrict
for m in /tmp /dev/shm; do findmnt -no TARGET,OPTIONS "$m"; done
mokutil --sb-state
awk -F: '$3==0{print $1}' /etc/passwd     # expect: root only
```

---

## 10. Exceptions

An exception MUST state the control ID, system, risk in business terms, compensating control, owner and expiry.

| Tier | Approver | Maximum life |
|---|---|---|
| 0 | CISO and CIO | 30 days |
| 1 | CISO | 90 days |
| 2 and 3 | Delegated security lead | 180 days |

Expired exceptions escalate to the risk committee. Renewal needs new evidence.

---

## 11. Scorecard

| Measure | Target |
|---|---|
| Inventory reconciliation gap | Under 1% |
| EDR or compensating sensor coverage | 100% |
| Unsupported systems without isolation | 0 |
| Standing admin accounts | 0, excluding break-glass |
| Tier 0 baseline compliance | 100% |
| P0 remediated on time | 100% |
| Restore success, Tier 0/1 | 100% |
| Coverage grid cells without fresh evidence | 0 |

---

## 12. Framework crosswalk

| This volume | NIST CSF 2.0 | NIST SP 800-53 Rev. 5 | CIS Controls v8 |
|---|---|---|---|
| Inventory | Identify | CM-8 | 1, 2 |
| Build, harden | Protect | CM-2, CM-6, CM-7, SI-7 | 4 |
| Access | Protect | AC-2, AC-6, IA-2 | 5, 6 |
| Patch | Identify, Protect | RA-5, SI-2 | 7 |
| Detect | Detect | AU-2, AU-9, SI-4 | 8, 10, 13 |
| Respond, recover | Respond, Recover | IR-4, CP-9, CP-10 | 11, 17 |
| Retire | Protect | MP-6 | 3 |

This crosswalk is indicative. Compliance teams should confirm it against current texts and regulator expectations.

---

## 13. Definition of done

- [ ] All 120 coverage cells have a control or signed exception
- [ ] All invariants SY-1 to SY-7 tested and passing
- [ ] Section 0 items closed or excepted
- [ ] An independent red team has tried to break Tier 0
- [ ] A Tier 0 rebuild has been performed, not just documented

**Residual risk.** This volume cannot prevent an unknown flaw, a malicious insider with legitimate access or a compromised vendor update. It is designed so each is contained, seen and recoverable.

**Next:** [network.md](network.md), then [infra.md](infra.md)
