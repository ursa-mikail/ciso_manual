# CISO Manual, Volume 2B: INFRASTRUCTURE FOUNDATIONS

**Scope:** the shared services everything else stands on
**Owner:** Group CISO. **Co-owner:** Head of Infrastructure
**Version:** 1.0, 23 December 2026. Review quarterly, and after any Severity 1 incident.
**Keywords:** MUST is mandatory. SHOULD needs a written reason to skip.

---

## 0. Act on these first

| Date | Item | Action |
|---|---|---|
| **Now** | [DNS root KSK changed on 11 October 2026](https://www.iana.org/dnssec/files) | Confirm every validating resolver, including appliances and images, trusts KSK-2024 (tag 38696). |
| January 2027 | [Old root KSK is revoked](https://www.iana.org/news/2026/root-zone-ksk-rollover-completed-as-planned) | Remove stale static trust anchors. |
| **1 to 15 March 2027** | [Public TLS certificate maximum falls to 100 days](https://www.digicert.com/faq/tls-ssl-certificate-validity) (15 March; some CAs apply 99 days from 1 March) | Discover all certificates and automate renewal now. |
| 15 March 2029 | Maximum falls to 47 days | Design for this, not for 100. |

---

## 1. Doctrine

**Foundations fail silently and take everything with them.** If an attacker, an expired certificate or a bad change takes out DNS, time, keys or backup, application security is irrelevant.

### Foundation invariants

| ID | Invariant |
|---|---|
| IF-1 | Every foundation service can be rebuilt without depending on itself. |
| IF-2 | No certificate, key or domain expires by surprise. |
| IF-3 | At least one backup copy cannot be altered by anyone who runs production. |
| IF-4 | Logs survive the compromise of what produced them. |
| IF-5 | Every critical service has a tested second site, region or manual mode. |
| IF-6 | Infrastructure changes come from reviewed code, and drift is detected. |

---

## 2. Scope and boundaries

| In this volume | Handled elsewhere |
|---|---|
| DNS, DHCP, IP address management | Packet paths and filtering: [network.md](network.md) |
| Time, certificate and secrets services | Algorithm and protocol choices: [protocol.md](protocol.md) |
| Storage, backup, recovery platform | Database host hardening: [system.md](system.md) |
| Cloud organization and landing zone | Cloud compute and container hosts: [system.md](system.md) |
| Logging and telemetry pipeline | SOC process and vendors: [service.md](service.md) |
| Sites, power, cooling, capacity | Hardware, HSM devices, physical tamper: [hardware.md](hardware.md) |

---

## 3. Coverage test

**Asset classes**

I1 DNS, DHCP, IPAM, domains. I2 Time. I3 Certificates and PKI operations. I4 Secrets and key management. I5 Storage. I6 Backup and recovery. I7 Cloud foundation and infrastructure as code. I8 Observability and logging. I9 Sites and facilities.

**Lifecycle stages:** Inventory, Build, Harden, Access, Change, Patch, Detect, Respond, Recover, Retire.

9 x 10 = **90 cells**, each with fresh evidence or a signed, expiring exception.

---

## 4. Recovery order (the most important page)

A rebuild fails when two services each need the other. Restore in this order, and test it.

| Step | Service | Must not depend on |
|---|---|---|
| 1 | Power, cooling, physical access | Networked badge or building systems with no manual override |
| 2 | Core network and management path | Production directory |
| 3 | Time | DNS names |
| 4 | DNS and DHCP | Directory that needs DNS |
| 5 | Identity | SaaS sign-in that needs the broken identity |
| 6 | PKI and secrets | Secrets stored only inside the secrets service |
| 7 | Backup and storage | Production credentials |
| 8 | Compute and orchestration | Images held only in the dead environment |
| 9 | Core banking and payments | Anything not listed above |
| 10 | Channels and everything else | |

Keep offline: network configs, DNS zones, root CA material, vault unseal shares, backup keys, build code, contact lists and this runbook.

---

## 5. Universal controls

| ID | Stage | Requirement | Verify |
|---|---|---|---|
| INF-INV-1 | Inventory | Every zone, domain, CA, certificate, key store, volume, backup job, account and site has an owner and tier | Automated discovery, gap under 1% |
| INF-BLD-1 | Build | Provisioned from signed, versioned code | Rebuild in an empty account or lab |
| INF-HRD-1 | Harden | Vendor or CIS baseline, default deny, encryption at rest and in transit | Continuous posture scan |
| INF-ACC-1 | Access | Just-in-time, phishing-resistant MFA. Foundation consoles are Tier 0 | No standing admins |
| INF-CHG-1 | Change | Two-person review, staged rollout, tested rollback | No single actor can push globally |
| INF-PAT-1 | Patch | P0 to P3 timelines in [system.md](system.md), including storage and backup software | Rescan evidence |
| INF-DET-1 | Detect | Admin, configuration and deletion events in the SIEM | Trigger a test deletion |
| INF-RSP-1 | Respond | A runbook per service for compromise **and** for outage | Exercised twice a year |
| INF-REC-1 | Recover | Offline or immutable copy of state and configuration | Timed restore |
| INF-RET-1 | Retire | Remove records, credentials, certificates and data | No dangling DNS or orphaned buckets |

---

## 6. Service baselines

### I1. DNS, DHCP, IPAM and domains
- Separate authoritative and recursive services. At least two independent authoritative providers for critical domains.
- Registrar lock, registry lock for crown-jewel domains, phishing-resistant MFA.
- DNSSEC signing where operationally supported, with monitored rollover.
- Protective resolution: block malicious and newly registered domains, log every query.
- No external recursion. No zone transfer to unknown hosts.
- Weekly scan for dangling records that allow subdomain takeover.
- SPF, DKIM and DMARC at `p=reject`, including parked domains.

### I2. Time
- At least four sources, two independent paths, authenticated (NTS) where supported.
- Alert on offset above 100 ms for core and payment systems. Check regulatory timestamp rules.

### I3. Certificates and PKI
- Offline root CA. Issuing CA keys in HSMs.
- Automated issuance (ACME or equivalent) for public and private certificates.
- Renew at two thirds of lifetime. Alert if a renewal fails.
- Publish CAA records. Monitor Certificate Transparency for look-alike and unauthorized issuance.
- Rehearse mass reissue: a CA may revoke at short notice.
- Find certificate pinning before it breaks at rotation.

### I4. Secrets and keys
- Central vault. No secrets in code, images, tickets or chat.
- Prefer short-lived, issued credentials over stored ones.
- Separate duties: key custodians, system admins and data owners are different people.
- Quorum for root operations. Every secret read is logged.

### I5. Storage
- Storage admin network isolated. Array and hypervisor admins separated.
- No public object storage by default. Block at organization level.
- Snapshots locked against early deletion.
- Alert on mass encryption patterns, snapshot removal and large reads.

### I6. Backup and recovery
- **3-2-1-1-0:** three copies, two media, one off-site, one immutable or offline, zero unverified restores.
- Separate identity domain, accounts and network from production.
- Deletion or retention changes need two people and a delay.
- Scan restores for attacker persistence in a clean room before reconnecting.

### I7. Cloud foundation and infrastructure as code
- One account or subscription per workload and environment.
- Organization guardrails: no log disablement, no public data, approved regions only.
- State files are secrets. Encrypt, restrict and version them.
- Pipelines that can change infrastructure are Tier 0.
- Exit and region-loss plans for critical services.

### I8. Observability and logging
- Collect identity, network, host, cloud, DNS, application and payment events.
- Write-once storage, separate administrators, 12 months minimum.
- Monitor for silence: a missing source is an alert.
- Remove secrets and personal data at ingestion.
- Treat log content as hostile input to any AI analyst.

### I9. Sites and facilities
- Two sites or regions that do not share power grid, carrier path or flood plain.
- Building, power and cooling controls isolated from corporate networks.
- Capacity headroom for attack load and recovery load.
- Annual full failover **with real traffic**, then fail back.

---

## 7. Threat coverage

| Threat | Prevent | Detect |
|---|---|---|
| Domain or DNS hijack | Registry lock, MFA | External record monitoring |
| Cache poisoning, rogue resolver or DHCP | DNSSEC validation, DHCP snooping | Answer anomalies |
| Time manipulation | Multiple authenticated sources | Offset disagreement |
| Rogue certificate | CAA, restricted issuance | CT monitoring |
| Expiry outage | Automation | 30, 14 and 7 day alerts |
| Vault or key theft | HSMs, quorum | Unusual read volume |
| Ransomware on storage | Immutability, separation | Mass change detection |
| Backup destruction | Separate identity, delay | Retention change alerts |
| State or pipeline tampering | Signed commits, review | Drift detection |
| Log tampering | Write-once store | Sequence gaps, silence |
| Provider or region outage | Second path, exit plan | Synthetic transactions |
| Site loss | Geographic separation | Facilities monitoring |

---

## 8. Foundation compromise playbook

1. Declare Severity 1. Assume dependent systems are affected.
2. Freeze automation that could spread the damage, including replication and pipelines.
3. Protect the last known-good copy first. Disconnect it if in doubt.
4. Switch to out-of-band communications.
5. Contain the identity used, then all credentials the service held.
6. Rebuild from offline material in the order in section 4.
7. Verify integrity before trusting restored data.
8. Report on the regulatory clock.

---

## 9. Quick checks

```bash
# DNSSEC validation through your resolver: look for the "ad" flag
dig @RESOLVER . SOA +dnssec

# Unbound trust anchor contains the new key tag
grep 38696 /var/lib/unbound/root.key      # path varies
# BIND
rndc managed-keys status

# Zone transfer should be refused
dig @YOUR_NS example-bank.com AXFR

# Email and certificate authority policy
dig +short TXT _dmarc.example-bank.com
dig +short CAA example-bank.com

# Time health
chronyc tracking
chronyc sources -v
```

---

## 10. Scorecard

| Measure | Target |
|---|---|
| Certificates renewed automatically | 95% by March 2027, 100% by 2028 |
| Expiry-caused outages | 0 |
| Tier 0/1 data with an immutable copy | 100% |
| Successful monthly restores, Tier 0/1 | 100% |
| Secrets found outside the vault, open over 7 days | 0 |
| Silent log sources over 15 minutes | 0 |
| Recovery-order exercise | Passed within 12 months |
| Coverage cells without fresh evidence | 0 |

**Crosswalk (indicative):** NIST SP 800-53 AU-9, CP-6, CP-7, CP-9, CP-10, PE, SC-12, SC-17, SC-20, SC-45. CIS Controls v8: 3, 8, 11.

**Residual risk:** provider-wide failure and coordinated insider action. Second paths, quorum and offline material limit both.

**Next:** [software.md](software.md)
