# CISO Manual, Volume 2A: NETWORK

**Scope:** every path data can take, and every device that decides where it goes
**Owner:** Group CISO. **Co-owner:** Head of Network Engineering
**Version:** 1.0, 23 December 2026. Review quarterly, and after any Severity 1 incident.
**Keywords:** MUST is mandatory. SHOULD needs a written reason to skip.

---

## 0. Act on these first

Edge and management appliances are under [active attack, increasingly AI-assisted](https://www.bleepingcomputer.com/news/security/infratrust-warns-of-exploited-network-device-flaws-ai-powered-attacks/) (reported 23 December 2026). Check each of these today:

| Product | CVE |
|---|---|
| Cisco ASA and FTD (remote-access VPN) | CVE-2026-131524 |
| Cisco Secure Email Gateway | CVE-2026-131530 |
| Fortinet FortiManager and FortiAnalyzer | CVE-2026-147577 |
| Fortinet FortiWeb | CVE-2026-142383 |
| Citrix NetScaler management VM | CVE-2026-141110 |
| Palo Alto PAN-OS (SAML) | CVE-2026-0342 |
| F5 BIG-IP APM | CVE-2026-145717 |

For each hit: restrict exposure, patch, **hunt for prior compromise**, then rotate every credential and certificate the device held. An upgrade does not remove an intruder.

---

## 1. Doctrine

**The network is hostile, including ours.** Location grants nothing. Every flow is declared, authenticated, limited and recorded. See [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) for the zero trust model.

### Network invariants

| ID | Invariant |
|---|---|
| NW-1 | No flow exists unless a named owner declared it. |
| NW-2 | No management interface is reachable from the internet or from user networks. |
| NW-3 | No server has open outbound internet access. |
| NW-4 | No single compromised zone can reach both payments and backups. |
| NW-5 | No third party has an always-on, unmonitored path inward. |
| NW-6 | No single device, link, carrier or provider can take down a critical service. |

---

## 2. Scope and boundaries

| In this volume | Handled elsewhere |
|---|---|
| Firewalls, routers, switches, wireless, VPN, ZTNA, load balancers, WAF | Host firewalls and OS baseline: [system.md](system.md) |
| Segmentation, egress, routing, DDoS, third-party links | DNS, time, certificates, storage, backup: [infra.md](infra.md) |
| Cloud virtual networks and connectivity | Cloud accounts and landing zone: [infra.md](infra.md) |
| Network detection | TLS, IPsec and routing protocol design: [protocol.md](protocol.md) |
| Appliance patching and configuration | Appliance firmware and physical tamper: [hardware.md](hardware.md) |

---

## 3. Coverage test

**Asset classes**

N1 Internet edge (firewalls, gateways, load balancers, WAF, email gateway). N2 Network management plane. N3 Data center fabric. N4 WAN, SD-WAN, branch. N5 Wired and wireless access. N6 Remote access. N7 Cloud networking. N8 Third-party, payment and market links. N9 Routing, addressing and DDoS. N10 ATM, building and operational networks.

**Lifecycle stages:** Inventory, Build, Harden, Access, Change, Patch, Detect, Respond, Recover, Retire.

10 x 10 = **100 cells**. Each holds a control with evidence under 90 days old, or a signed, expiring exception.

---

## 4. Zones and permitted flows

| Zone | Examples | May initiate to |
|---|---|---|
| Internet | Customers, partners | DMZ only |
| DMZ | WAF, API gateway, mail relay | Named application services |
| User | Staff devices | Published apps through identity proxy |
| Application | Business services | Named data services |
| Data | Databases, storage | Nothing, except declared replication and logging |
| Payment | SWIFT, rails, cards, HSM clients | Named counterparties only |
| Management | Jump hosts, controllers | Managed targets. Reached only from admin workstations |
| Recovery | Backup vault, clean room | Pulls data. Accepts no inbound from production |
| OT and ATM | Building systems, ATMs | Named head-end only |
| Non-production | Dev, test, staging | Never production or payment |
| Guest | Visitors, personal devices | Internet only |

**Everything not in this table is denied.** Each permitted flow records source, destination, port, protocol, owner, reason and expiry.

---

## 5. Universal controls

### Inventory
| ID | Requirement | Verify |
|---|---|---|
| NET-INV-1 | Every device, link, circuit, address range and ASN has an owner | Discovery reconciled weekly, gap under 1% |
| NET-INV-2 | External attack surface scanned daily from outside | Publish a test port and time the alert: under 24 hours |
| NET-INV-3 | A current flow map built from telemetry, not drawings | Compare observed flows to declared |

### Build and harden
| ID | Requirement | Verify |
|---|---|---|
| NET-BLD-1 | Devices configured from version-controlled templates | Rebuild one from the repository |
| NET-HRD-1 | Vendor or CIS baseline. Unused services, ports and default accounts removed | Daily compliance scan |
| NET-HRD-2 | No Telnet, HTTP admin, SNMPv1/v2c or other cleartext management | Scan returns nothing |
| NET-HRD-3 | Unused edge features off (SSL VPN, web UI, SAML) | Feature audit per device |

### Access
| ID | Requirement | Verify |
|---|---|---|
| NET-ACC-1 | Management only out-of-band or through the management zone | Attempt from a user network |
| NET-ACC-2 | Named accounts, phishing-resistant MFA, command logging | No shared logins |
| NET-ACC-3 | Break-glass credential per site, sealed and alerted | Test twice a year |

### Change
| ID | Requirement | Verify |
|---|---|---|
| NET-CHG-1 | Changes by pipeline, peer reviewed, pre-validated against policy | Submit an any-any rule. It must be rejected |
| NET-CHG-2 | Automatic rollback if reachability or health checks fail | Fault injection |
| NET-CHG-3 | Rules expire. Unused rules removed after 90 days | Hit-count review |

### Patch
| ID | Requirement | Verify |
|---|---|---|
| NET-PAT-1 | Edge devices follow the P0 to P3 timelines in [system.md](system.md) | Rescan evidence |
| NET-PAT-2 | No unsupported edge device | End-of-support report, zero at the edge |
| NET-PAT-3 | A second path or vendor allows a device to be pulled without an outage | Failover drill |

### Detect
| ID | Requirement | Verify |
|---|---|---|
| NET-DET-1 | Flow logs from every zone boundary | Silent source alerts in 15 minutes |
| NET-DET-2 | Network detection on east-west and egress traffic | Simulated scan and tunnel are caught |
| NET-DET-3 | Appliance logs and config hashes stored off the device | Alter a test config and watch |
| NET-DET-4 | Decoy hosts and ports in every sensitive zone | Touch one |

### Respond, recover, retire
| ID | Requirement | Verify |
|---|---|---|
| NET-RSP-1 | Pre-built quarantine for any host, zone or partner link, under 5 minutes | Monthly drill |
| NET-REC-1 | Offline copies of configs, licenses and images | Restore to spare hardware |
| NET-REC-2 | Compromised appliances rebuilt from factory image | Exercise record |
| NET-RET-1 | Remove rules, routes, addresses, certificates and accounts | No orphans after 7 days |

---

## 6. Class-specific baselines

**N1 Internet edge**
- WAF in blocking mode. Authenticate before the application where users are known.
- No direct-to-origin path around the edge.
- Admin interfaces never on the outside interface.
- Rate limits keyed on identity and token, not only address.

**N2 Management plane**
- Separate physical or cryptographic path.
- Controllers and orchestrators are Tier 0. Whoever owns them owns the network.

**N3 Data center fabric**
- Microsegmentation by application for Tier 0 and 1.
- Encrypt links that leave a controlled space (MACsec or equivalent).

**N4 WAN and branch**
- Encrypted overlay, two carriers for critical sites.
- A branch compromise must not reach the core beyond its declared services.

**N5 Wired and wireless access**
- 802.1X with device certificates. WPA3-Enterprise where supported.
- Unused ports off. Rogue access point detection.

**N6 Remote access**
- Per-application access through an identity-aware proxy. Retire network-wide VPN.
- Device health checked at each session.

**N7 Cloud networking**
- Private endpoints for managed services. No public databases or storage.
- Guardrails block open ingress such as `0.0.0.0/0` on admin ports.
- Block workload access to metadata services except where required and protected.

**N8 Third-party and payment links**
- Dedicated zone per counterparty, least flows, mutual authentication.
- Vendor access is time-boxed, approved and recorded.
- A tested disconnect switch per partner, with the business impact written down.

**N9 Routing, addressing and DDoS**
- Publish RPKI route origin authorizations and drop invalid routes.
- Authenticate routing adjacencies. Filter prefixes. Apply anti-spoofing at edges.
- Contracted upstream DDoS scrubbing, tested twice a year. Alert on route hijacks.

**N10 ATM, building and operational networks**
- Isolated, passive monitoring, no internet. Cameras and badge systems are computers.

---

## 7. Threat coverage

| Threat | Prevent | Detect |
|---|---|---|
| Edge zero-day | Minimal exposure, shield track | Config and behavior change on appliance |
| VPN credential theft | Phishing-resistant MFA, per-app access | Impossible use, new client |
| Lateral movement | Segmentation | New host-to-host paths |
| Rapid AI-driven enumeration | Identity gate, rate limits | Request and error bursts, decoys |
| DNS or protocol tunneling | Egress deny | Entropy and volume anomalies |
| Command and control | Destination allowlist | Beaconing |
| BGP hijack | RPKI, filtering | External route monitoring |
| DDoS | Scrubbing, anycast | Baseline deviation |
| On-path interception | TLS, IPsec, MACsec | Certificate and ARP anomalies |
| Rogue device | 802.1X | Discovery reconciliation |
| Partner compromise | Isolated zones | Out-of-profile partner traffic |
| Misconfiguration outage | Pre-validation, rollback | Synthetic transaction failure |

---

## 8. Compromised network device playbook

1. Declare. Assume the device can see and alter its traffic.
2. Capture state the vendor's way **before** rebooting or upgrading.
3. Fail over or isolate. Block its management access.
4. Rebuild from a factory image and known-good config. Review the config line by line.
5. Rotate admin passwords, VPN secrets, certificates, SNMP, RADIUS and directory bind accounts.
6. Hunt everything that passed through or trusted it.
7. Report on the regulatory clock.

---

## 9. Quick checks

Run only against assets you own, with approval.

```bash
# Management and remote-access ports visible from outside
nmap -Pn -p 22,23,80,443,3389,8080,8443,10443 -iL our_public_ranges.txt --open

# Egress test from a server: all of these should fail
curl -sS -m 5 https://example.com
nc -zv -w 3 1.1.1.1 443

# Certificate on an edge service
openssl s_client -connect HOST:443 -servername HOST </dev/null 2>/dev/null |
  openssl x509 -noout -issuer -enddate
```

---

## 10. Scorecard

| Measure | Target |
|---|---|
| Internet-facing management interfaces | 0 |
| Flows without owner or expiry | 0 |
| Servers with open egress | 0 |
| Unsupported edge devices | 0 |
| Critical services surviving single-link loss | 100% |
| Time to quarantine | Under 5 minutes |
| Coverage cells without fresh evidence | 0 |

**Crosswalk (indicative):** NIST SP 800-53 AC-4, CM-6, SC-5, SC-7, SC-8, SI-4. CIS Controls v8: 12, 13.

**Residual risk:** an unknown flaw in a trusted appliance. Segmentation, egress control and independent telemetry limit what it yields.

**Next:** [infra.md](infra.md)
