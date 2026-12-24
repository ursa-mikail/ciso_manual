# network.md — CISO Manual, Volume 2: Network and Infrastructure

[← Master list](README.md) · all CVE links: [cve/network.csv.gz](cve/network.csv.gz)

**Scope:** routers, switches, firewalls, VPN and remote-access gateways, load balancers/ADCs, proxies, wireless, SD-WAN, SOHO/branch gear, management planes, DNS/DHCP/NTP, and cloud network constructs.
**Data as of:** 24 Dec 2026 · cvelistV5 · CISA KEV 2026.12.23

**Why one file:** one inventory, one patch clock, one incident process. Sections 5 (device roles) and 6 (flaw classes) keep it navigable.

---

## Taxonomy

```mermaid
flowchart LR
  R["Network CVEs"]
  R --> G0["Memory"]
  G0 --> L0_0["SC01 Spatial memory: 5,150"]
  G0 --> L0_1["SC02 Temporal memory: 721"]
  G0 --> L0_2["SC03 Integer: 133"]
  R --> G1["Access"]
  G1 --> L1_0["SC04 Privilege / access: 3,348"]
  G1 --> L1_1["SC05 Authentication: 3,026"]
  G1 --> L1_2["SC06 Path / link: 819"]
  R --> G2["Input"]
  G2 --> L2_0["SC07 Injection: 6,251"]
  G2 --> L2_1["SC12 Parsing / SSRF: 431"]
  R --> G3["Behaviour"]
  G3 --> L3_0["SC08 Races: 194"]
  G3 --> L3_1["SC09 Availability: 2,284"]
  G3 --> L3_2["SC10 Info leak: 1,048"]
  G3 --> L3_3["SC11 Crypto / trust: 610"]
  R --> G4["Other"]
  G4 --> L4_0["SC00 Unclassified: 2,698"]
```

## 0. Promise and doctrine

No orphans: every published network CVE gets a weakness class (SC01–SC12, shared with system.md) or SC00, and SC00 is covered by the baseline. This is coverage of *treatment*, not a guarantee against breach or unknown flaws.

1. **The edge is hostile ground.** Treat every internet-facing appliance as something that will be exploited.
2. **Management is never public.** No exceptions.
3. **A patched box may still be owned.** Patching does not evict an attacker.
4. **Trust no zone.** Flat networks turn one flaw into total loss.
5. **If you cannot rebuild it from version control, you do not control it.**

## 1. What the record says

26,713 published CVEs route to network/infra; 283 are in KEV. 9,471 have no CVSS score in the record. Mapping: 15,016 by CWE, 8,999 by wording, 2,698 (10.1%) SC00. Routing and classes are rule-based and their precision is unmeasured; some non-network items (for example products described as "gateways") are included.

| Era (CVE ID year) | CVEs |
|---|---:|
| 1999–2004 | 491 |
| 2005–2009 | 807 |
| 2010–2014 | 1,820 |
| 2015–2019 | 5,069 |
| 2020–2024 | 10,504 |
| 2025–2026 (two years) | 8,022 |

**Volume is not risk.** By first vendor name matched: Cisco 6,032 CVEs, Huawei 2,177, Tenda 2,061, D-Link 1,634, TOTOLINK 1,467. Known exploitation: Cisco 87, Fortinet 34, D-Link 23, Citrix 21, Palo Alto 17, SonicWall 17, F5 11. Counts reflect market share and research attention as much as quality; use them to aim effort, not to rank vendors.

## 2. Ownership

| Role | Accountable for |
|---|---|
| CISO | Risk acceptance, edge-exposure policy |
| Network engineering | Baselines, firmware, configuration as code |
| Cloud platform | VPC/VNet, security groups, private endpoints |
| SOC / IR | Device logs, flow analytics, forensic triage |
| Procurement | Supplier security terms, end-of-support dates |

<a id="baseline"></a>
## 3. Universal baseline

| # | Control | Done means |
|---|---|---|
| N1 | Inventory: model, firmware, enabled services, exposure, owner, end-of-support | Internal discovery plus external attack-surface scan daily |
| N2 | Management plane isolated | Out-of-band or dedicated VRF; reachable only from hardened admin hosts |
| N3 | Admin identity | Central AAA (TACACS+/RADIUS), phishing-resistant MFA, one sealed break-glass account |
| N4 | Secure protocols only | SSHv2, HTTPS, SNMPv3; no Telnet, SNMPv1/2c, Smart Install |
| N5 | Services off by default | Web UI, UPnP, WAN admin and unused VPN portals disabled |
| N6 | Configuration as code | Signed changes, drift alert within 1 hour, secrets in a vault |
| N7 | Firmware | Vendor-signed, hash-verified, staged; no release past end of support |
| N8 | Logging off-box | Syslog, AAA, config changes and flow records; NTP authenticated |
| N9 | Segmentation | Default deny between zones, egress filtering, including from the appliances themselves |
| N10 | Resilience | HA pairs, offline config backup, tested rebuild, spare hardware |

### Hardening starter (Cisco IOS XE syntax; adapt and lab-test)
```
no ip http server
no ip http secure-server      ! if the web UI is not required
no vstack                     ! disables Smart Install
aaa new-model
line vty 0 15
 transport input ssh
 access-class MGMT-ONLY in    ! define this ACL first
 exec-timeout 10 0
```

## 4. Patch and mitigation clock

| Tier | Condition | Contain | Fix |
|---|---|---|---|
| P0 | Exploited and reachable | 4 h (ACL, disable feature) | 72 h plus compromise assessment |
| P1 | Critical and reachable, or exploited internally | 24 h | 7 days |
| P2 | High, management or internal | 7 days | 30 days |
| P3 | Rest | — | ≤ 90 days |

These are deliberately tighter at the edge than system.md. They are proposed targets.

**Edge compromise routine:** (1) preserve evidence per vendor guidance *before* reboot or upgrade, since memory-only implants vanish; (2) isolate; (3) verify image integrity; (4) rebuild from known-good image and reviewed configuration; (5) rotate **every** secret the device held: admin, AAA, pre-shared keys, certificates, LDAP bind, API tokens; (6) terminate all sessions; (7) hunt inward.

## 5. Playbooks by device role

| Role | Harden | Detect | Test |
|---|---|---|---|
| VPN / remote access | Move toward per-app zero-trust access; MFA; hide admin pages; geo and posture limits | Session reuse from new IP, portal errors, new local users | External scan; stolen-cookie replay fails |
| Firewalls | No WAN management; remove any-any and stale rules; least-privilege rule review quarterly | Rule or admin changes outside tickets; outbound from the firewall | Rule recertification; failover drill |
| Core routers | Control-plane policing; routing authentication; infrastructure ACLs | Route changes, new tunnels or GRE, traffic mirroring | Spoofed management traffic is dropped |
| BGP edge | RPKI origin validation, prefix and AS-path filters, max-prefix, GTSM, uRPF where symmetric | Hijack and leak monitoring | Bogus prefix is rejected |
| Switches / campus | 802.1X, DHCP snooping, dynamic ARP inspection, BPDU guard, unused ports shut | MAC flaps, rogue DHCP | Unknown device gets no access |
| Wireless | WPA3-Enterprise, management frame protection, guest isolation | Rogue and evil-twin APs | Walk test |
| Load balancers / ADC / proxies | Management and REST APIs private; patch TLS stack; consistent HTTP parsing | Request smuggling, unexpected files, session anomalies | Smuggling and auth-bypass tests |
| SD-WAN / controllers | Treat controller as Tier 0 | Mass configuration pushes | Controller loss leaves traffic flowing |
| Branch / SOHO / remote worker | Managed models only, auto-update, unique passwords, UPnP off; replace unsupported units | DNS setting changes, botnet callbacks | Annual replacement audit |
| DNS / DHCP / NTP | Separate authoritative and recursive; DNSSEC; restrict transfers and recursion | Tunneling, query spikes | Open-resolver and transfer checks |
| Cloud network | Deny public ingress by guardrail policy; private endpoints; flow logs; block metadata abuse | New public IPs, 0.0.0.0/0 rules, peering changes | Policy tests in CI |
| OT / ICS networks | Zones and conduits (IEC 62443), brokered access, passive monitoring | New talkers, write commands | No direct path from internet or office |
| DDoS posture | Upstream scrubbing, anycast, rate limits | Baseline deviation | Twice-yearly exercise |

## 6. Playbooks by flaw class

| ID | Class | CVEs | KEV | Crit. | High | Do this on network gear |
|---|---|---:|---:|---:|---:|---|
| SC07 | Injection | 6,251 | 104 | 808 | 1,596 | Web UI off the WAN; watch for device shells and new files; require supplier input-handling fixes |
| SC01 | Spatial memory | 5,150 | 44 | 726 | 2,467 | Prefer suppliers with ASLR, stack protection and a memory-safety roadmap; disable unused parsers |
| SC04 | Privilege / access | 3,348 | 18 | 288 | 777 | Role-based AAA, command authorisation, audit new accounts |
| SC05 | Authentication | 3,026 | 46 | 394 | 652 | MFA, remove default and hidden accounts, private management |
| SC00 | Unclassified | 2,698 | 6 | 64 | 257 | Full baseline; hand-review the KEV entries |
| SC09 | Availability | 2,284 | 17 | 15 | 476 | Control-plane policing, HA, rate limits |
| SC10 | Information leak | 1,048 | 6 | 26 | 119 | After fixing, kill sessions and rotate secrets |
| SC06 | Path traversal | 819 | 22 | 56 | 235 | Restrict file and portal access; integrity checks |
| SC02 | Temporal memory | 721 | 1 | 11 | 229 | Patch; reduce reachable services |
| SC11 | Crypto / update trust | 610 | 8 | 42 | 150 | Signed firmware, strong suites, certificate validation, PQC inventory |
| SC12 | Parsing / SSRF / upload | 431 | 10 | 64 | 115 | Deny appliance egress; monitor uploads |
| SC08 | Races | 194 | 0 | 3 | 41 | Patch |
| SC03 | Integer | 133 | 1 | 7 | 41 | Patch; filter malformed traffic |

## 7. Supplier requirements

Signed images and verifiable integrity; published support end dates; CVE and machine-readable advisories; no hard-coded credentials; forensic export method; security fixes without feature upgrades; contractual notice of actively exploited flaws.

## 8. Metrics

| Metric | Target |
|---|---|
| Internet-exposed management interfaces | 0 |
| Unsupported devices at the edge | 0 |
| Edge P0 contained within 4 h | 100% |
| Devices on central AAA with MFA | 100% |
| Devices with configuration under version control | ≥ 98% |
| Devices sending logs off-box | ≥ 98% |
| Rebuild drill success | 100% |

## 9. First 90 days

- **Days 0–30:** external scan; close public management; clear reachable KEV items; list unsupported gear.
- **Days 31–60:** AAA and MFA everywhere; off-box logging; configuration backup to version control.
- **Days 61–90:** segmentation of Tier 0 and OT; edge-compromise tabletop; replacement budget to the board.

## 10. Keeping coverage true

Rerun daily with `python3 tools/run.py cvelistV5/cves kev.json cve_domain_map.csv.gz` (delete `parts/` first). Filter `domain=network`. Any new KEV row starts the P0/P1 clock if the product is in N1.

---

## Appendix · Known-exploited CVEs with references (283)

| Class | CVE | NVD | Product | Reference |
|---|---|---|---|---|
| SC00 | [CVE-2017-6316](https://www.cve.org/CVERecord?id=CVE-2017-6316) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-6316) | Citrix NetScaler SD-WAN Enterprise, CloudBridge Virtual WAN, and XenMobile Server | [advisory](http://www.securitytracker.com/id/1039019) |
| SC00 | [CVE-2022-0028](https://www.cve.org/CVERecord?id=CVE-2022-0028) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-0028) | Palo Alto Networks PAN-OS | [advisory](https://security.paloaltonetworks.com/CVE-2022-0028) |
| SC00 | [CVE-2022-27518](https://www.cve.org/CVERecord?id=CVE-2022-27518) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-27518) | Citrix Application Delivery Controller (ADC) and Gateway | [advisory](https://support.citrix.com/article/CTX474995) |
| SC00 | [CVE-2023-36844](https://www.cve.org/CVERecord?id=CVE-2023-36844) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-36844) | Juniper Junos OS | [advisory](https://supportportal.juniper.net/JSA72300) |
| SC00 | [CVE-2023-36845](https://www.cve.org/CVERecord?id=CVE-2023-36845) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-36845) | Juniper Junos OS | [advisory](https://supportportal.juniper.net/JSA72300) |
| SC00 | [CVE-2026-7473](https://www.cve.org/CVERecord?id=CVE-2026-7473) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-7473) | Arista Extensible Operating System | [advisory](https://www.arista.com/en/support/advisories-notices/security-advisory/24005-security-advisory-0137) |
| SC01 | [CVE-2011-1889](https://www.cve.org/CVERecord?id=CVE-2011-1889) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2011-1889) | Microsoft Forefront Threat Management Gateway (TMG) | [advisory](http://www.securitytracker.com/id?1025637) |
| SC01 | [CVE-2014-3931](https://www.cve.org/CVERecord?id=CVE-2014-3931) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-3931) | Looking Glass Multi-Router Looking Glass (MRLG) | [advisory](http://mrlg.op-sec.us/) |
| SC01 | [CVE-2016-6366](https://www.cve.org/CVERecord?id=CVE-2016-6366) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-6366) | Cisco Adaptive Security Appliance (ASA) | [advisory](http://www.securityfocus.com/bid/92521) |
| SC01 | [CVE-2016-10174](https://www.cve.org/CVERecord?id=CVE-2016-10174) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-10174) | NETGEAR WNR2000v5 Router | [advisory](http://seclists.org/fulldisclosure/2016/Dec/72) |
| SC01 | [CVE-2017-6736](https://www.cve.org/CVERecord?id=CVE-2017-6736) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-6736) | Cisco IOS and IOS XE Software | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20170629-snmp) |
| SC01 | [CVE-2017-6737](https://www.cve.org/CVERecord?id=CVE-2017-6737) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-6737) | Cisco IOS and IOS XE Software | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20170629-snmp) |
| SC01 | [CVE-2017-6738](https://www.cve.org/CVERecord?id=CVE-2017-6738) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-6738) | Cisco IOS and IOS XE Software | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20170629-snmp) |
| SC01 | [CVE-2017-6740](https://www.cve.org/CVERecord?id=CVE-2017-6740) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-6740) | Cisco IOS and IOS XE Software | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20170629-snmp) |
| SC01 | [CVE-2017-6742](https://www.cve.org/CVERecord?id=CVE-2017-6742) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-6742) | Cisco IOS and IOS XE Software | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20170629-snmp) |
| SC01 | [CVE-2017-6743](https://www.cve.org/CVERecord?id=CVE-2017-6743) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-6743) | Cisco IOS and IOS XE Software | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20170629-snmp) |
| SC01 | [CVE-2017-6744](https://www.cve.org/CVERecord?id=CVE-2017-6744) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-6744) | Cisco IOS Software | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20170629-snmp) |
| SC01 | [CVE-2017-6862](https://www.cve.org/CVERecord?id=CVE-2017-6862) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-6862) | NETGEAR Multiple Devices | [advisory](https://kb.netgear.com/000038542/Security-Advisory-for-Unauthenticated-Remote-Code-Execution-on-Some-Routers-PSV-2016-0261) |
| SC01 | [CVE-2018-0151](https://www.cve.org/CVERecord?id=CVE-2018-0151) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0151) | Cisco IOS and IOS XE Software | [advisory](https://ics-cert.us-cert.gov/advisories/ICSA-18-107-03) |
| SC01 | [CVE-2018-0167](https://www.cve.org/CVERecord?id=CVE-2018-0167) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0167) | Cisco IOS, XR, and XE Software | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20180328-lldp) |
| SC01 | [CVE-2018-0175](https://www.cve.org/CVERecord?id=CVE-2018-0175) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0175) | Cisco IOS, XR, and XE Software | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20180328-lldp) |
| SC01 | [CVE-2018-7445](https://www.cve.org/CVERecord?id=CVE-2018-7445) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-7445) | MikroTik RouterOS | [advisory](http://www.securityfocus.com/bid/103427) |
| SC01 | [CVE-2018-13383](https://www.cve.org/CVERecord?id=CVE-2018-13383) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-13383) | Fortinet FortiOS and FortiProxy | [advisory](https://fortiguard.com/advisory/FG-IR-18-388) |
| SC01 | [CVE-2020-5135](https://www.cve.org/CVERecord?id=CVE-2020-5135) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-5135) | SonicWall SonicOS | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2020-0010) |
| SC01 | [CVE-2020-15069](https://www.cve.org/CVERecord?id=CVE-2020-15069) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-15069) | Sophos XG Firewall | [advisory](https://community.sophos.com/b/security-blog/posts/advisory-buffer-overflow-vulnerability-in-user-portal) |
| SC01 | [CVE-2020-29557](https://www.cve.org/CVERecord?id=CVE-2020-29557) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-29557) | D-Link DIR-825 R1 Devices | [advisory](https://www.dlink.ru/ru/download2/5/19/2354/441/) |
| SC01 | [CVE-2021-22991](https://www.cve.org/CVERecord?id=CVE-2021-22991) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-22991) | F5 BIG-IP Traffic Management Microkernel | [advisory](https://support.f5.com/csp/article/K56715231) |
| SC01 | [CVE-2021-25487](https://www.cve.org/CVERecord?id=CVE-2021-25487) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-25487) | Samsung Mobile Devices | [advisory](https://security.samsungmobile.com/securityUpdate.smsb?year=2021&month=10) |
| SC01 | [CVE-2021-27137](https://www.cve.org/CVERecord?id=CVE-2021-27137) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-27137) | DD-WRT DD-WRT | [advisory](https://svn.dd-wrt.com/changeset/45724) |
| SC01 | [CVE-2021-35395](https://www.cve.org/CVERecord?id=CVE-2021-35395) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-35395) | Realtek AP-Router SDK | [advisory](https://www.realtek.com/en/cu-1-en/cu-1-taiwan-en) |
| SC01 | [CVE-2022-37055](https://www.cve.org/CVERecord?id=CVE-2022-37055) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-37055) | D-Link Routers | [advisory](https://www.dlink.com/en/security-bulletin/) |
| SC01 | [CVE-2023-4966](https://www.cve.org/CVERecord?id=CVE-2023-4966) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-4966) | Citrix NetScaler ADC and NetScaler Gateway | [advisory](https://support.citrix.com/article/CTX579459) |
| SC01 | [CVE-2023-6549](https://www.cve.org/CVERecord?id=CVE-2023-6549) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-6549) | Citrix NetScaler ADC and NetScaler Gateway | [advisory](https://support.citrix.com/article/CTX584986/netscaler-adc-and-netscaler-gateway-security-bulletin-for-cve20236548-and-cve20236549) |
| SC01 | [CVE-2023-27997](https://www.cve.org/CVERecord?id=CVE-2023-27997) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-27997) | Fortinet FortiOS and FortiProxy SSL-VPN | [advisory](https://fortiguard.com/psirt/FG-IR-23-097) |
| SC01 | [CVE-2024-21762](https://www.cve.org/CVERecord?id=CVE-2024-21762) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-21762) | Fortinet FortiOS | [advisory](https://fortiguard.com/psirt/FG-IR-24-015) |
| SC01 | [CVE-2025-5777](https://www.cve.org/CVERecord?id=CVE-2025-5777) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-5777) | Citrix NetScaler ADC and Gateway | [advisory](https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX693420) |
| SC01 | [CVE-2025-6543](https://www.cve.org/CVERecord?id=CVE-2025-6543) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-6543) | Citrix NetScaler ADC and Gateway | [advisory](https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX694788) |
| SC01 | [CVE-2025-7775](https://www.cve.org/CVERecord?id=CVE-2025-7775) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-7775) | Citrix NetScaler | [advisory](https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX694938) |
| SC01 | [CVE-2025-20333](https://www.cve.org/CVERecord?id=CVE-2025-20333) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-20333) | Cisco Secure Firewall Adaptive Security Appliance and Secure Firewall Threat Defense | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-webvpn-z5xP8EUB) |
| SC01 | [CVE-2025-20352](https://www.cve.org/CVERecord?id=CVE-2025-20352) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-20352) | Cisco IOS and IOS XE | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-snmp-x4LPhte) |
| SC01 | [CVE-2025-25249](https://www.cve.org/CVERecord?id=CVE-2025-25249) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-25249) | Fortinet Multiple Products | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-25-084) |
| SC01 | [CVE-2025-32756](https://www.cve.org/CVERecord?id=CVE-2025-32756) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-32756) | Fortinet Multiple Products | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-25-254) |
| SC01 | [CVE-2025-53521](https://www.cve.org/CVERecord?id=CVE-2025-53521) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-53521) | F5 BIG-IP | [advisory](https://my.f5.com/manage/s/article/K000156741) |
| SC01 | [CVE-2026-0300](https://www.cve.org/CVERecord?id=CVE-2026-0300) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0300) | Palo Alto Networks PAN-OS | [advisory](https://security.paloaltonetworks.com/CVE-2026-0300) |
| SC01 | [CVE-2026-3055](https://www.cve.org/CVERecord?id=CVE-2026-3055) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-3055) | Citrix NetScaler | [advisory](https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX696300) |
| SC01 | [CVE-2026-8452](https://www.cve.org/CVERecord?id=CVE-2026-8452) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-8452) | Citrix NetScaler ADC and NetScaler Gateway | [advisory](https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX696604) |
| SC01 | [CVE-2026-88772](https://www.cve.org/CVERecord?id=CVE-2026-88772) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-88772) | Citrix NetScaler | [advisory](https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697096&articleTitle=Citrix_NetScaler_ADC_and_Citrix_NetScaler_Gateway_Security_Bulletin_for_CVE_2026_88771_CVE_2026_88772_CVE_2026_88773_CVE_2026_88774_CVE_2026_88775_CVE_2026_88776_CVE_2026_88777_and_CVE_2026_88778) |
| SC01 | [CVE-2026-88779](https://www.cve.org/CVERecord?id=CVE-2026-88779) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-88779) | Citrix NetScaler | [advisory](https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697174) |
| SC01 | [CVE-2026-94127](https://www.cve.org/CVERecord?id=CVE-2026-94127) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-94127) | F5 BIG-IP APM | [advisory](https://my.f5.com/manage/s/article/K000162605) |
| SC01 | [CVE-2026-131524](https://www.cve.org/CVERecord?id=CVE-2026-131524) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-131524) | Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-vpn-rce-r4rHZ4QV) |
| SC02 | [CVE-2024-20481](https://www.cve.org/CVERecord?id=CVE-2024-20481) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-20481) | Cisco Adaptive Security Appliance (ASA) and Firepower Threat Defense (FTD) | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-bf-dos-vDZhLqrW) |
| SC03 | [CVE-2022-42475](https://www.cve.org/CVERecord?id=CVE-2022-42475) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-42475) | Fortinet FortiOS | [advisory](https://fortiguard.com/psirt/FG-IR-22-398) |
| SC04 | [CVE-2008-4128](https://www.cve.org/CVERecord?id=CVE-2008-4128) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2008-4128) | Cisco IOS | [advisory](https://www.exploit-db.com/exploits/6476) |
| SC04 | [CVE-2018-13374](https://www.cve.org/CVERecord?id=CVE-2018-13374) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-13374) | Fortinet FortiOS and FortiADC | [advisory](https://fortiguard.com/advisory/FG-IR-18-157) |
| SC04 | [CVE-2018-13382](https://www.cve.org/CVERecord?id=CVE-2018-13382) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-13382) | Fortinet FortiOS and FortiProxy | [advisory](https://fortiguard.com/advisory/FG-IR-18-389) |
| SC04 | [CVE-2020-8193](https://www.cve.org/CVERecord?id=CVE-2020-8193) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-8193) | Citrix Application Delivery Controller (ADC), Gateway, and SD-WAN WANOP Appliance | [advisory](https://support.citrix.com/article/CTX276688) |
| SC04 | [CVE-2020-8196](https://www.cve.org/CVERecord?id=CVE-2020-8196) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-8196) | Citrix Application Delivery Controller (ADC), Gateway, and SD-WAN WANOP Appliance | [advisory](https://support.citrix.com/article/CTX276688) |
| SC04 | [CVE-2020-10181](https://www.cve.org/CVERecord?id=CVE-2020-10181) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-10181) | Sumavision Enhanced Multimedia Router (EMR) | [advisory](https://www.youtube.com/watch?v=Ufcj4D9eA5o) |
| SC04 | [CVE-2020-26919](https://www.cve.org/CVERecord?id=CVE-2020-26919) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-26919) | NETGEAR JGS516PE Devices | [advisory](https://kb.netgear.com/000062334/Security-Advisory-for-Missing-Function-Level-Access-Control-on-JGS516PE-PSV-2020-0377) |
| SC04 | [CVE-2021-20021](https://www.cve.org/CVERecord?id=CVE-2021-20021) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-20021) | SonicWall SonicWall Email Security | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2021-0007) |
| SC04 | [CVE-2022-20775](https://www.cve.org/CVERecord?id=CVE-2022-20775) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-20775) | Cisco SD-WAN | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sd-wan-priv-E6e8tEdF) |
| SC04 | [CVE-2023-20198](https://www.cve.org/CVERecord?id=CVE-2023-20198) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-20198) | Cisco IOS XE Web UI | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-privesc-j22SaA4z) |
| SC04 | [CVE-2024-40766](https://www.cve.org/CVERecord?id=CVE-2024-40766) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-40766) | SonicWall SonicOS | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2024-0015) |
| SC04 | [CVE-2025-20362](https://www.cve.org/CVERecord?id=CVE-2025-20362) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-20362) | Cisco Secure Firewall Adaptive Security Appliance and Secure Firewall Threat Defense | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-webvpn-YROOTUW) |
| SC04 | [CVE-2025-21590](https://www.cve.org/CVERecord?id=CVE-2025-21590) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-21590) | Juniper Junos OS | [advisory](https://supportportal.juniper.net/JSA93446) |
| SC04 | [CVE-2026-20122](https://www.cve.org/CVERecord?id=CVE-2026-20122) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-20122) | Cisco Catalyst SD-WAN Manager | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sdwan-authbp-qwCX8D4v) |
| SC04 | [CVE-2026-35616](https://www.cve.org/CVERecord?id=CVE-2026-35616) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-35616) | Fortinet FortiClient EMS | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-26-099) |
| SC04 | [CVE-2026-41225](https://www.cve.org/CVERecord?id=CVE-2026-41225) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-41225) | F5 BIG-IP | [advisory](https://my.f5.com/manage/s/article/K000160916) |
| SC04 | [CVE-2026-76460](https://www.cve.org/CVERecord?id=CVE-2026-76460) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-76460) | Cisco Identity Services Engine | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-ISE-ABP-VNSW7Tn5) |
| SC04 | [CVE-2026-76504](https://www.cve.org/CVERecord?id=CVE-2026-76504) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-76504) | Cisco Catalyst SD-WAN Manager | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sdwan-webauth-xr8beuuU) |
| SC05 | [CVE-2015-1187](https://www.cve.org/CVERecord?id=CVE-2015-1187) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-1187) | D-Link and TRENDnet Multiple Devices | [advisory](http://securityadvisories.dlink.com/security/publication.aspx?name=SAP10052) |
| SC05 | [CVE-2015-7755](https://www.cve.org/CVERecord?id=CVE-2015-7755) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-7755) | Juniper ScreenOS | [advisory](http://arstechnica.com/security/2015/12/unauthorized-code-in-juniper-firewalls-decrypts-encrypted-vpn-traffic/) |
| SC05 | [CVE-2017-5521](https://www.cve.org/CVERecord?id=CVE-2017-5521) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-5521) | NETGEAR Multiple Devices | [advisory](https://www.exploit-db.com/exploits/41205/) |
| SC05 | [CVE-2019-5591](https://www.cve.org/CVERecord?id=CVE-2019-5591) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-5591) | Fortinet FortiOS | [advisory](https://www.fortiguard.com/psirt/FG-IR-19-037) |
| SC05 | [CVE-2019-6693](https://www.cve.org/CVERecord?id=CVE-2019-6693) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-6693) | Fortinet FortiOS | [advisory](https://fortiguard.com/advisory/FG-IR-19-007) |
| SC05 | [CVE-2020-12812](https://www.cve.org/CVERecord?id=CVE-2020-12812) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-12812) | Fortinet FortiOS | [advisory](https://fortiguard.com/psirt/FG-IR-19-283) |
| SC05 | [CVE-2020-24363](https://www.cve.org/CVERecord?id=CVE-2020-24363) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-24363) | TP-Link TL-WA855RE | [advisory](https://www.tp-link.com/us/support/download/tl-wa855re/#Firmware) |
| SC05 | [CVE-2020-25078](https://www.cve.org/CVERecord?id=CVE-2020-25078) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-25078) | D-Link DCS-2530L and DCS-2670L Devices | [advisory](https://supportannouncement.us.dlink.com/announcement/publication.aspx?name=SAP10180) |
| SC05 | [CVE-2021-22893](https://www.cve.org/CVERecord?id=CVE-2021-22893) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-22893) | Ivanti Pulse Connect Secure | [advisory](https://kb.pulsesecure.net/articles/Pulse_Security_Advisories/SA44784/) |
| SC05 | [CVE-2021-32030](https://www.cve.org/CVERecord?id=CVE-2021-32030) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-32030) | ASUS Routers | [advisory](https://www.asus.com/Networking-IoT-Servers/WiFi-Routers/ASUS-Gaming-Routers/RT-AC2900/HelpDesk_BIOS/) |
| SC05 | [CVE-2022-1040](https://www.cve.org/CVERecord?id=CVE-2022-1040) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-1040) | Sophos Firewall | [advisory](https://www.sophos.com/en-us/security-advisories/sophos-sa-20220325-sfos-rce) |
| SC05 | [CVE-2022-1388](https://www.cve.org/CVERecord?id=CVE-2022-1388) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-1388) | F5 BIG-IP | [advisory](https://support.f5.com/csp/article/K23605346) |
| SC05 | [CVE-2022-40684](https://www.cve.org/CVERecord?id=CVE-2022-40684) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-40684) | Fortinet Multiple Products | [advisory](https://fortiguard.com/psirt/FG-IR-22-377) |
| SC05 | [CVE-2023-20269](https://www.cve.org/CVERecord?id=CVE-2023-20269) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-20269) | Cisco Adaptive Security Appliance and Firepower Threat Defense | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-ravpn-auth-8LyfCkeC) |
| SC05 | [CVE-2023-28461](https://www.cve.org/CVERecord?id=CVE-2023-28461) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-28461) | Array Networks AG/vxAG ArrayOS | [advisory](https://support.arraynetworks.net/prx/001/http/supportportal.arraynetworks.net/documentation/FieldNotice/Array_Networks_Security_Advisory_for_Remote_Code_Execution_Vulnerability_AG.pdf) |
| SC05 | [CVE-2023-36846](https://www.cve.org/CVERecord?id=CVE-2023-36846) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-36846) | Juniper Junos OS | [advisory](https://supportportal.juniper.net/JSA72300) |
| SC05 | [CVE-2023-36847](https://www.cve.org/CVERecord?id=CVE-2023-36847) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-36847) | Juniper Junos OS | [advisory](https://supportportal.juniper.net/JSA72300) |
| SC05 | [CVE-2023-36851](https://www.cve.org/CVERecord?id=CVE-2023-36851) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-36851) | Juniper Junos OS | [advisory](https://supportportal.juniper.net/JSA72300) |
| SC05 | [CVE-2023-46747](https://www.cve.org/CVERecord?id=CVE-2023-46747) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-46747) | F5 BIG-IP Configuration Utility | [advisory](https://my.f5.com/manage/s/article/K000137353) |
| SC05 | [CVE-2023-50224](https://www.cve.org/CVERecord?id=CVE-2023-50224) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-50224) | TP-Link TL-WR841N | [advisory](https://www.zerodayinitiative.com/advisories/ZDI-23-1808/) |
| SC05 | [CVE-2024-0012](https://www.cve.org/CVERecord?id=CVE-2024-0012) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-0012) | Palo Alto Networks PAN-OS | [advisory](https://security.paloaltonetworks.com/CVE-2024-0012) |
| SC05 | [CVE-2024-3272](https://www.cve.org/CVERecord?id=CVE-2024-3272) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-3272) | D-Link Multiple NAS Devices | [advisory](https://vuldb.com/?id.259283) |
| SC05 | [CVE-2024-5910](https://www.cve.org/CVERecord?id=CVE-2024-5910) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-5910) | Palo Alto Networks Expedition | [advisory](https://security.paloaltonetworks.com/CVE-2024-5910) |
| SC05 | [CVE-2024-20439](https://www.cve.org/CVERecord?id=CVE-2024-20439) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-20439) | Cisco Smart Licensing Utility | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-cslu-7gHMzWmw) |
| SC05 | [CVE-2024-47575](https://www.cve.org/CVERecord?id=CVE-2024-47575) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-47575) | Fortinet FortiManager | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-24-423) |
| SC05 | [CVE-2024-53704](https://www.cve.org/CVERecord?id=CVE-2024-53704) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-53704) | SonicWall SonicOS | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2025-0003) |
| SC05 | [CVE-2024-55591](https://www.cve.org/CVERecord?id=CVE-2024-55591) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-55591) | Fortinet FortiOS and FortiProxy | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-24-535) |
| SC05 | [CVE-2025-0108](https://www.cve.org/CVERecord?id=CVE-2025-0108) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-0108) | Palo Alto Networks PAN-OS | [advisory](https://security.paloaltonetworks.com/CVE-2025-0108) |
| SC05 | [CVE-2025-24472](https://www.cve.org/CVERecord?id=CVE-2025-24472) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-24472) | Fortinet FortiOS and FortiProxy | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-24-535) |
| SC05 | [CVE-2026-0257](https://www.cve.org/CVERecord?id=CVE-2026-0257) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0257) | Palo Alto Networks PAN-OS | [advisory](https://security.paloaltonetworks.com/CVE-2026-0257) |
| SC05 | [CVE-2026-19490](https://www.cve.org/CVERecord?id=CVE-2026-19490) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19490) | Citrix NetScaler | [advisory](https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX696939) |
| SC05 | [CVE-2026-19868](https://www.cve.org/CVERecord?id=CVE-2026-19868) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-19868) | SonicWall SonicOS SSLVPN | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0014) |
| SC05 | [CVE-2026-20079](https://www.cve.org/CVERecord?id=CVE-2026-20079) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-20079) | Cisco Secure Firewall Management Center (FMC) and Security Cloud Control (SCC) Firewall Management | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-onprem-fmc-authbypass-5JPp45V2) |
| SC05 | [CVE-2026-20127](https://www.cve.org/CVERecord?id=CVE-2026-20127) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-20127) | Cisco Catalyst SD-WAN Controller and Manager | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sdwan-rpa-EHchtZk) |
| SC05 | [CVE-2026-20128](https://www.cve.org/CVERecord?id=CVE-2026-20128) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-20128) | Cisco Catalyst SD-WAN Manager | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sdwan-authbp-qwCX8D4v) |
| SC05 | [CVE-2026-20182](https://www.cve.org/CVERecord?id=CVE-2026-20182) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-20182) | Cisco Catalyst SD-WAN | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sdwan-rpa2-v69WY2SW) |
| SC05 | [CVE-2026-20316](https://www.cve.org/CVERecord?id=CVE-2026-20316) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-20316) | Cisco Secure Firewall Management Center (FMC) | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-fmc-static-cred-BET3Cjh) |
| SC05 | [CVE-2026-24858](https://www.cve.org/CVERecord?id=CVE-2026-24858) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-24858) | Fortinet Multiple Products | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-26-060) |
| SC05 | [CVE-2026-45321](https://www.cve.org/CVERecord?id=CVE-2026-45321) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-45321) | TanStack TanStack | [advisory](https://github.com/TanStack/router/security/advisories/GHSA-g7cv-rxg3-hmpx) |
| SC05 | [CVE-2026-59822](https://www.cve.org/CVERecord?id=CVE-2026-59822) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-59822) | BerriAI LiteLLM | [advisory](https://github.com/BerriAI/litellm/security/advisories/GHSA-7488-6r32-c95q) |
| SC05 | [CVE-2026-67277](https://www.cve.org/CVERecord?id=CVE-2026-67277) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-67277) | MikroTik RouterOS | [advisory](https://cert.pl/en/posts/2026/09/mikrotik-routeros-cve) |
| SC05 | [CVE-2026-67279](https://www.cve.org/CVERecord?id=CVE-2026-67279) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-67279) | MikroTik RouterOS | [advisory](https://cert.pl/en/posts/2026/09/mikrotik-routeros-cve) |
| SC05 | [CVE-2026-76418](https://www.cve.org/CVERecord?id=CVE-2026-76418) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-76418) | Cisco Secure Firewall ASA Software and Cisco Secure FTD Software | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-tunnel-dos-s6mgkb75) |
| SC05 | [CVE-2026-85102](https://www.cve.org/CVERecord?id=CVE-2026-85102) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-85102) | Check Point Multiple Products | [advisory](https://support.checkpoint.com/results/sk/sk1000117) |
| SC05 | [CVE-2026-116606](https://www.cve.org/CVERecord?id=CVE-2026-116606) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-116606) | Barracuda Networks Barracuda Email Security Gateway (ESG) | [advisory](https://github.com/mandiant/Vulnerability-Disclosures/blob/master/2026/MNDT-2026-0042.md) |
| SC05 | [CVE-2026-147577](https://www.cve.org/CVERecord?id=CVE-2026-147577) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-147577) | Fortinet FortiAnalyzer and FortiManager | [advisory](https://fortiguard.fortinet.com/psirt/#9222) |
| SC06 | [CVE-2015-0666](https://www.cve.org/CVERecord?id=CVE-2015-0666) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-0666) | Cisco Prime Data Center Network Manager (DCNM) | [advisory](http://www.securitytracker.com/id/1032009) |
| SC06 | [CVE-2018-13379](https://www.cve.org/CVERecord?id=CVE-2018-13379) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-13379) | Fortinet FortiOS | [advisory](https://fortiguard.com/advisory/FG-IR-18-384) |
| SC06 | [CVE-2018-14847](https://www.cve.org/CVERecord?id=CVE-2018-14847) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-14847) | MikroTik RouterOS | [advisory](https://www.exploit-db.com/exploits/45578/) |
| SC06 | [CVE-2019-7483](https://www.cve.org/CVERecord?id=CVE-2019-7483) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-7483) | SonicWall SMA100 | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2019-0018) |
| SC06 | [CVE-2019-19781](https://www.cve.org/CVERecord?id=CVE-2019-19781) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-19781) | Citrix Application Delivery Controller (ADC), Gateway, and SD-WAN WANOP Appliance | [advisory](https://support.citrix.com/article/CTX267027) |
| SC06 | [CVE-2020-1631](https://www.cve.org/CVERecord?id=CVE-2020-1631) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-1631) | Juniper Junos OS | [advisory](https://kb.juniper.net/JSA11021) |
| SC06 | [CVE-2020-3153](https://www.cve.org/CVERecord?id=CVE-2020-3153) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-3153) | Cisco AnyConnect Secure | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-ac-win-path-traverse-qO4HWBsj) |
| SC06 | [CVE-2020-3433](https://www.cve.org/CVERecord?id=CVE-2020-3433) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-3433) | Cisco AnyConnect Secure | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-anyconnect-dll-F26WwJW) |
| SC06 | [CVE-2020-5902](https://www.cve.org/CVERecord?id=CVE-2020-5902) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-5902) | F5 BIG-IP | [advisory](https://support.f5.com/csp/article/K52145254) |
| SC06 | [CVE-2021-20023](https://www.cve.org/CVERecord?id=CVE-2021-20023) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-20023) | SonicWall SonicWall Email Security | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2021-0010) |
| SC06 | [CVE-2021-20123](https://www.cve.org/CVERecord?id=CVE-2021-20123) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-20123) | DrayTek VigorConnect | [advisory](https://www.tenable.com/security/research/tra-2021-42) |
| SC06 | [CVE-2021-20124](https://www.cve.org/CVERecord?id=CVE-2021-20124) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-20124) | DrayTek VigorConnect | [advisory](https://www.tenable.com/security/research/tra-2021-42) |
| SC06 | [CVE-2022-41328](https://www.cve.org/CVERecord?id=CVE-2022-41328) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-41328) | Fortinet FortiOS | [advisory](https://fortiguard.com/psirt/FG-IR-22-369) |
| SC06 | [CVE-2024-0769](https://www.cve.org/CVERecord?id=CVE-2024-0769) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-0769) | D-Link DIR-859 Router | [advisory](https://vuldb.com/?id.251666) |
| SC06 | [CVE-2024-48248](https://www.cve.org/CVERecord?id=CVE-2024-48248) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-48248) | NAKIVO Backup and Replication | [advisory](https://labs.watchtowr.com/the-best-security-is-when-we-all-agree-to-keep-everything-secret-except-the-secrets-nakivo-backup-replication-cve-2024-48248/) |
| SC06 | [CVE-2025-0111](https://www.cve.org/CVERecord?id=CVE-2025-0111) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-0111) | Palo Alto Networks PAN-OS | [advisory](https://security.paloaltonetworks.com/CVE-2025-0111) |
| SC06 | [CVE-2025-61624](https://www.cve.org/CVERecord?id=CVE-2025-61624) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-61624) | Fortinet Multiple Products | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-26-122) |
| SC06 | [CVE-2025-64446](https://www.cve.org/CVERecord?id=CVE-2025-64446) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-64446) | Fortinet FortiWeb | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-25-910) |
| SC06 | [CVE-2026-20262](https://www.cve.org/CVERecord?id=CVE-2026-20262) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-20262) | Cisco Catalyst SD-WAN Manager | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sdwan-arbfw-c2rZvQ) |
| SC06 | [CVE-2026-76519](https://www.cve.org/CVERecord?id=CVE-2026-76519) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-76519) | Cisco Secure Email Gateway | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-esa-afw-zqYJkjxp) |
| SC06 | [CVE-2026-104286](https://www.cve.org/CVERecord?id=CVE-2026-104286) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-104286) | Fortinet FortiMail | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-26-175) |
| SC06 | [CVE-2026-142383](https://www.cve.org/CVERecord?id=CVE-2026-142383) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-142383) | Fortinet FortiWeb | [advisory](https://fortiguard.fortinet.com/psirt/#7607) |
| SC07 | [CVE-2009-2055](https://www.cve.org/CVERecord?id=CVE-2009-2055) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2009-2055) | Cisco IOS XR | [advisory](http://mailman.nanog.org/pipermail/nanog/2009-August/012719.html) |
| SC07 | [CVE-2013-5223](https://www.cve.org/CVERecord?id=CVE-2013-5223) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2013-5223) | D-Link DSL-2760U | [advisory](http://osvdb.org/99611) |
| SC07 | [CVE-2014-2120](https://www.cve.org/CVERecord?id=CVE-2014-2120) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-2120) | Cisco Adaptive Security Appliance (ASA) | [advisory](http://www.securitytracker.com/id/1029935) |
| SC07 | [CVE-2016-1555](https://www.cve.org/CVERecord?id=CVE-2016-1555) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-1555) | NETGEAR Wireless Access Point (WAP) Devices | [advisory](https://kb.netgear.com/30480/CVE-2016-1555-Notification?cid=wmt_netgear_organic) |
| SC07 | [CVE-2016-6277](https://www.cve.org/CVERecord?id=CVE-2016-6277) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-6277) | NETGEAR Multiple Routers | [advisory](https://www.exploit-db.com/exploits/40889/) |
| SC07 | [CVE-2016-6367](https://www.cve.org/CVERecord?id=CVE-2016-6367) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-6367) | Cisco Adaptive Security Appliance (ASA) | [advisory](http://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20160817-asa-cli) |
| SC07 | [CVE-2016-11021](https://www.cve.org/CVERecord?id=CVE-2016-11021) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-11021) | D-Link DCS-930L Devices | [advisory](https://www.exploit-db.com/exploits/39437) |
| SC07 | [CVE-2016-20017](https://www.cve.org/CVERecord?id=CVE-2016-20017) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-20017) | D-Link DSL-2750B Devices | [advisory](https://supportannouncement.us.dlink.com/announcement/publication.aspx?name=SAP10088) |
| SC07 | [CVE-2017-3881](https://www.cve.org/CVERecord?id=CVE-2017-3881) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-3881) | Cisco IOS and IOS XE | [advisory](https://www.exploit-db.com/exploits/41872/) |
| SC07 | [CVE-2017-6327](https://www.cve.org/CVERecord?id=CVE-2017-6327) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-6327) | Symantec Symantec Messaging Gateway | [advisory](http://seclists.org/fulldisclosure/2017/Aug/28) |
| SC07 | [CVE-2017-12233](https://www.cve.org/CVERecord?id=CVE-2017-12233) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-12233) | Cisco IOS software | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20170927-cip) |
| SC07 | [CVE-2017-12234](https://www.cve.org/CVERecord?id=CVE-2017-12234) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-12234) | Cisco IOS software | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20170927-cip) |
| SC07 | [CVE-2017-12235](https://www.cve.org/CVERecord?id=CVE-2017-12235) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-12235) | Cisco IOS software | [advisory](http://www.securityfocus.com/bid/101043) |
| SC07 | [CVE-2017-12240](https://www.cve.org/CVERecord?id=CVE-2017-12240) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-12240) | Cisco IOS and IOS XE Software | [advisory](https://quickview.cloudapps.cisco.com/quickview/bug/CSCuw77959) |
| SC07 | [CVE-2017-12319](https://www.cve.org/CVERecord?id=CVE-2017-12319) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-12319) | Cisco IOS XE Software | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20171103-bgp) |
| SC07 | [CVE-2017-15944](https://www.cve.org/CVERecord?id=CVE-2017-15944) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-15944) | Palo Alto Networks PAN-OS | [advisory](https://www.exploit-db.com/exploits/44597/) |
| SC07 | [CVE-2017-18368](https://www.cve.org/CVERecord?id=CVE-2017-18368) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-18368) | Zyxel P660HN-T1A Routers | [advisory](https://seclists.org/fulldisclosure/2017/Jan/40) |
| SC07 | [CVE-2018-0147](https://www.cve.org/CVERecord?id=CVE-2018-0147) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0147) | Cisco Secure Access Control System (ACS) | [advisory](http://www.securitytracker.com/id/1040463) |
| SC07 | [CVE-2018-0171](https://www.cve.org/CVERecord?id=CVE-2018-0171) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0171) | Cisco IOS and IOS XE | [advisory](https://ics-cert.us-cert.gov/advisories/ICSA-18-107-04) |
| SC07 | [CVE-2018-0172](https://www.cve.org/CVERecord?id=CVE-2018-0172) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0172) | Cisco IOS and IOS XE Software | [advisory](https://ics-cert.us-cert.gov/advisories/ICSA-18-107-04) |
| SC07 | [CVE-2018-0173](https://www.cve.org/CVERecord?id=CVE-2018-0173) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0173) | Cisco IOS and IOS XE Software | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20180328-dhcpr2) |
| SC07 | [CVE-2018-0174](https://www.cve.org/CVERecord?id=CVE-2018-0174) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0174) | Cisco IOS XE Software | [advisory](http://www.securityfocus.com/bid/103554) |
| SC07 | [CVE-2018-0296](https://www.cve.org/CVERecord?id=CVE-2018-0296) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0296) | Cisco Adaptive Security Appliance (ASA) | [advisory](http://www.securityfocus.com/bid/104612) |
| SC07 | [CVE-2018-6530](https://www.cve.org/CVERecord?id=CVE-2018-6530) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-6530) | D-Link Multiple Routers | [advisory](https://github.com/TheBeeMan/Pwning-multiple-dlink-router-via-SOAP-proto) |
| SC07 | [CVE-2018-10562](https://www.cve.org/CVERecord?id=CVE-2018-10562) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-10562) | Dasan Gigabit Passive Optical Network (GPON) Routers | [advisory](http://www.securityfocus.com/bid/107053) |
| SC07 | [CVE-2019-1579](https://www.cve.org/CVERecord?id=CVE-2019-1579) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1579) | Palo Alto Networks PAN-OS | [advisory](http://www.securityfocus.com/bid/109310) |
| SC07 | [CVE-2019-7481](https://www.cve.org/CVERecord?id=CVE-2019-7481) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-7481) | SonicWall SMA100 | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2019-0016) |
| SC07 | [CVE-2019-12989](https://www.cve.org/CVERecord?id=CVE-2019-12989) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-12989) | Citrix SD-WAN and NetScaler | [advisory](https://www.tenable.com/security/research/tra-2019-32) |
| SC07 | [CVE-2019-12991](https://www.cve.org/CVERecord?id=CVE-2019-12991) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-12991) | Citrix SD-WAN and NetScaler | [advisory](https://www.tenable.com/security/research/tra-2019-32) |
| SC07 | [CVE-2019-16057](https://www.cve.org/CVERecord?id=CVE-2019-16057) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-16057) | D-Link DNS-320 Storage Device | [advisory](https://www.ftc.gov/system/files/documents/cases/dlink_proposed_order_and_judgment_7-2-19.pdf) |
| SC07 | [CVE-2019-16920](https://www.cve.org/CVERecord?id=CVE-2019-16920) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-16920) | D-Link Multiple Routers | [advisory](https://fortiguard.com/zeroday/FG-VD-19-117) |
| SC07 | [CVE-2019-17621](https://www.cve.org/CVERecord?id=CVE-2019-17621) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-17621) | D-Link DIR-859 Router | [advisory](https://www.ftc.gov/system/files/documents/cases/dlink_proposed_order_and_judgment_7-2-19.pdf) |
| SC07 | [CVE-2019-20500](https://www.cve.org/CVERecord?id=CVE-2019-20500) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-20500) | D-Link DWL-2600AP Access Point | [advisory](https://supportannouncement.us.dlink.com/announcement/publication.aspx?name=SAP10113) |
| SC07 | [CVE-2020-3118](https://www.cve.org/CVERecord?id=CVE-2020-3118) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-3118) | Cisco IOS XR | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20200205-iosxr-cdp-rce) |
| SC07 | [CVE-2020-3161](https://www.cve.org/CVERecord?id=CVE-2020-3161) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-3161) | Cisco Cisco IP Phones | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-voip-phones-rce-dos-rB6EeRXs) |
| SC07 | [CVE-2020-3452](https://www.cve.org/CVERecord?id=CVE-2020-3452) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-3452) | Cisco Adaptive Security Appliance (ASA) and Firepower Threat Defense (FTD) | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-ro-path-KJuQhB86) |
| SC07 | [CVE-2020-3580](https://www.cve.org/CVERecord?id=CVE-2020-3580) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-3580) | Cisco Adaptive Security Appliance (ASA) and Firepower Threat Defense (FTD) | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-xss-multiple-FCB3vPZe) |
| SC07 | [CVE-2020-8195](https://www.cve.org/CVERecord?id=CVE-2020-8195) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-8195) | Citrix Application Delivery Controller (ADC), Gateway, and SD-WAN WANOP Appliance | [advisory](https://support.citrix.com/article/CTX276688) |
| SC07 | [CVE-2020-8515](https://www.cve.org/CVERecord?id=CVE-2020-8515) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-8515) | DrayTek Multiple Vigor Routers | [advisory](https://sku11army.blogspot.com/2020/01/draytek-unauthenticated-rce-in-draytek.html) |
| SC07 | [CVE-2020-9377](https://www.cve.org/CVERecord?id=CVE-2020-9377) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-9377) | D-Link DIR-610 Devices | [advisory](https://www.dlink.com.br/produto/dir-610/) |
| SC07 | [CVE-2020-10987](https://www.cve.org/CVERecord?id=CVE-2020-10987) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-10987) | Tenda AC1900 Router AC15 Model | [advisory](https://www.ise.io/research/) |
| SC07 | [CVE-2020-12271](https://www.cve.org/CVERecord?id=CVE-2020-12271) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-12271) | Sophos SFOS | [advisory](https://cwe.mitre.org/data/definitions/89.html) |
| SC07 | [CVE-2020-15415](https://www.cve.org/CVERecord?id=CVE-2020-15415) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-15415) | DrayTek Multiple Vigor Routers | [advisory](https://www.draytek.com/about/security-advisory) |
| SC07 | [CVE-2020-25079](https://www.cve.org/CVERecord?id=CVE-2020-25079) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-25079) | D-Link DCS-2530L and DCS-2670L Devices | [advisory](https://supportannouncement.us.dlink.com/announcement/publication.aspx?name=SAP10180) |
| SC07 | [CVE-2020-25506](https://www.cve.org/CVERecord?id=CVE-2020-25506) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-25506) | D-Link DNS-320 Device | [advisory](https://www.dlink.com/en/security-bulletin/) |
| SC07 | [CVE-2021-1497](https://www.cve.org/CVERecord?id=CVE-2021-1497) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-1497) | Cisco HyperFlex HX | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-hyperflex-rce-TjjNrkpR) |
| SC07 | [CVE-2021-1498](https://www.cve.org/CVERecord?id=CVE-2021-1498) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-1498) | Cisco HyperFlex HX | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-hyperflex-rce-TjjNrkpR) |
| SC07 | [CVE-2021-20016](https://www.cve.org/CVERecord?id=CVE-2021-20016) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-20016) | SonicWall SSLVPN SMA100 | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2021-0001) |
| SC07 | [CVE-2021-20035](https://www.cve.org/CVERecord?id=CVE-2021-20035) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-20035) | SonicWall SMA100 Appliances | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2021-0022) |
| SC07 | [CVE-2021-25297](https://www.cve.org/CVERecord?id=CVE-2021-25297) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-25297) | Nagios Nagios XI | [advisory](https://assets.nagios.com/downloads/nagiosxi/versions.php) |
| SC07 | [CVE-2021-25489](https://www.cve.org/CVERecord?id=CVE-2021-25489) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-25489) | Samsung Mobile Devices | [advisory](https://security.samsungmobile.com/securityUpdate.smsb?year=2021&month=10) |
| SC07 | [CVE-2021-27561](https://www.cve.org/CVERecord?id=CVE-2021-27561) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-27561) | Yealink Device Management | [advisory](https://ssd-disclosure.com/?p=4688) |
| SC07 | [CVE-2021-45382](https://www.cve.org/CVERecord?id=CVE-2021-45382) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-45382) | D-Link Multiple Routers | [advisory](https://supportannouncement.us.dlink.com/announcement/publication.aspx?name=SAP10264) |
| SC07 | [CVE-2022-3236](https://www.cve.org/CVERecord?id=CVE-2022-3236) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-3236) | Sophos Firewall | [advisory](https://www.sophos.com/en-us/security-advisories/sophos-sa-20220923-sfos-rce) |
| SC07 | [CVE-2022-22947](https://www.cve.org/CVERecord?id=CVE-2022-22947) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-22947) | VMware Spring Cloud Gateway | [advisory](https://tanzu.vmware.com/security/cve-2022-22947) |
| SC07 | [CVE-2022-26258](https://www.cve.org/CVERecord?id=CVE-2022-26258) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-26258) | D-Link DIR-820L | [advisory](https://www.dlink.com/en/security-bulletin/) |
| SC07 | [CVE-2022-40765](https://www.cve.org/CVERecord?id=CVE-2022-40765) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-40765) | Mitel MiVoice Connect | [advisory](https://www.mitel.com/support/security-advisories) |
| SC07 | [CVE-2023-2868](https://www.cve.org/CVERecord?id=CVE-2023-2868) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-2868) | Barracuda Networks Email Security Gateway (ESG) Appliance | [advisory](https://www.barracuda.com/company/legal/esg-vulnerability) |
| SC07 | [CVE-2023-3519](https://www.cve.org/CVERecord?id=CVE-2023-3519) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-3519) | Citrix NetScaler ADC and NetScaler Gateway | [advisory](https://support.citrix.com/article/CTX561482/citrix-adc-and-citrix-gateway-security-bulletin-for-cve20233519-cve20233466-cve20233467) |
| SC07 | [CVE-2023-6548](https://www.cve.org/CVERecord?id=CVE-2023-6548) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-6548) | Citrix NetScaler ADC and NetScaler Gateway | [advisory](https://support.citrix.com/article/CTX584986/netscaler-adc-and-netscaler-gateway-security-bulletin-for-cve20236548-and-cve20236549) |
| SC07 | [CVE-2023-20273](https://www.cve.org/CVERecord?id=CVE-2023-20273) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-20273) | Cisco Cisco IOS XE Web UI | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-privesc-j22SaA4z) |
| SC07 | [CVE-2023-25280](https://www.cve.org/CVERecord?id=CVE-2023-25280) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-25280) | D-Link DIR-820 Router | [advisory](https://www.dlink.com/en/security-bulletin/) |
| SC07 | [CVE-2023-33538](https://www.cve.org/CVERecord?id=CVE-2023-33538) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-33538) | TP-Link Multiple Routers | [advisory](https://github.com/a101e-IoTvul/iotvul/blob/main/tp-link/3/TL-WR940N_TL-WR841N_userRpm_WlanNetworkRpm_Command_Injection.md) |
| SC07 | [CVE-2023-44221](https://www.cve.org/CVERecord?id=CVE-2023-44221) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-44221) | SonicWall SMA100 Appliances | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2023-0018) |
| SC07 | [CVE-2023-46748](https://www.cve.org/CVERecord?id=CVE-2023-46748) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-46748) | F5 BIG-IP Configuration Utility | [advisory](https://my.f5.com/manage/s/article/K000137365) |
| SC07 | [CVE-2023-48788](https://www.cve.org/CVERecord?id=CVE-2023-48788) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-48788) | Fortinet FortiClient EMS | [advisory](https://fortiguard.com/psirt/FG-IR-24-007) |
| SC07 | [CVE-2024-3273](https://www.cve.org/CVERecord?id=CVE-2024-3273) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-3273) | D-Link Multiple NAS Devices | [advisory](https://vuldb.com/?id.259284) |
| SC07 | [CVE-2024-3400](https://www.cve.org/CVERecord?id=CVE-2024-3400) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-3400) | Palo Alto Networks PAN-OS | [advisory](https://security.paloaltonetworks.com/CVE-2024-3400) |
| SC07 | [CVE-2024-9463](https://www.cve.org/CVERecord?id=CVE-2024-9463) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-9463) | Palo Alto Networks Expedition | [advisory](https://security.paloaltonetworks.com/PAN-SA-2024-0010) |
| SC07 | [CVE-2024-9465](https://www.cve.org/CVERecord?id=CVE-2024-9465) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-9465) | Palo Alto Networks Expedition | [advisory](https://security.paloaltonetworks.com/PAN-SA-2024-0010) |
| SC07 | [CVE-2024-9474](https://www.cve.org/CVERecord?id=CVE-2024-9474) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-9474) | Palo Alto Networks PAN-OS | [advisory](https://security.paloaltonetworks.com/CVE-2024-9474) |
| SC07 | [CVE-2024-12987](https://www.cve.org/CVERecord?id=CVE-2024-12987) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-12987) | DrayTek Vigor Routers | [advisory](https://vuldb.com/?id.289380) |
| SC07 | [CVE-2024-20359](https://www.cve.org/CVERecord?id=CVE-2024-20359) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-20359) | Cisco Adaptive Security Appliance (ASA) and Firepower Threat Defense (FTD) | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-persist-rce-FLsNXF4h) |
| SC07 | [CVE-2024-23113](https://www.cve.org/CVERecord?id=CVE-2024-23113) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-23113) | Fortinet Multiple Products | [advisory](https://fortiguard.com/psirt/FG-IR-24-029) |
| SC07 | [CVE-2025-9377](https://www.cve.org/CVERecord?id=CVE-2025-9377) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-9377) | TP-Link Multiple Routers | [advisory](https://www.tp-link.com/us/support/faq/4365/) |
| SC07 | [CVE-2025-20281](https://www.cve.org/CVERecord?id=CVE-2025-20281) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-20281) | Cisco Identity Services Engine | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-ise-unauth-rce-ZAd2GnJ6) |
| SC07 | [CVE-2025-20337](https://www.cve.org/CVERecord?id=CVE-2025-20337) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-20337) | Cisco Identity Services Engine | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-ise-unauth-rce-ZAd2GnJ6) |
| SC07 | [CVE-2025-20393](https://www.cve.org/CVERecord?id=CVE-2025-20393) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-20393) | Cisco Multiple Products | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sma-attack-N9bf4) |
| SC07 | [CVE-2025-25257](https://www.cve.org/CVERecord?id=CVE-2025-25257) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-25257) | Fortinet FortiWeb | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-25-151) |
| SC07 | [CVE-2025-29635](https://www.cve.org/CVERecord?id=CVE-2025-29635) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-29635) | D-Link DIR-823X | [advisory](https://github.com/mono7s/Dir-823x/blob/main/set_prohibiting/set_prohibiting.md) |
| SC07 | [CVE-2025-58034](https://www.cve.org/CVERecord?id=CVE-2025-58034) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-58034) | Fortinet FortiWeb | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-25-513) |
| SC07 | [CVE-2025-59689](https://www.cve.org/CVERecord?id=CVE-2025-59689) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-59689) | Libraesva Email Security Gateway | [advisory](https://www.libraesva.com/security-blog/) |
| SC07 | [CVE-2026-0322](https://www.cve.org/CVERecord?id=CVE-2026-0322) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0322) | Palo Alto Networks PAN-OS | [advisory](https://security.paloaltonetworks.com/CVE-2026-0322) |
| SC07 | [CVE-2026-15410](https://www.cve.org/CVERecord?id=CVE-2026-15410) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-15410) | SonicWall SMA1000 Appliances | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0008) |
| SC07 | [CVE-2026-16812](https://www.cve.org/CVERecord?id=CVE-2026-16812) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-16812) | Arista VeloCloud Orchestrator | [advisory](https://www.arista.com/en/support/advisories-notices/security-advisory/24364-security-advisory-0144) |
| SC07 | [CVE-2026-20045](https://www.cve.org/CVERecord?id=CVE-2026-20045) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-20045) | Cisco Unified Communications Manager | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-voice-rce-mORhqY4b) |
| SC07 | [CVE-2026-20245](https://www.cve.org/CVERecord?id=CVE-2026-20245) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-20245) | Cisco Catalyst SD-WAN Manager | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sdwan-privesc-4uxFrdzx) |
| SC07 | [CVE-2026-21643](https://www.cve.org/CVERecord?id=CVE-2026-21643) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-21643) | Fortinet FortiClient EMS | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-25-1142) |
| SC07 | [CVE-2026-25089](https://www.cve.org/CVERecord?id=CVE-2026-25089) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-25089) | Fortinet FortiSandbox | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-26-141) |
| SC07 | [CVE-2026-39808](https://www.cve.org/CVERecord?id=CVE-2026-39808) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-39808) | Fortinet FortiSandbox | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-26-100) |
| SC07 | [CVE-2026-42208](https://www.cve.org/CVERecord?id=CVE-2026-42208) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-42208) | BerriAI LiteLLM | [advisory](https://github.com/BerriAI/litellm/security/advisories/GHSA-r75f-5x8p-qvmc) |
| SC07 | [CVE-2026-42271](https://www.cve.org/CVERecord?id=CVE-2026-42271) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-42271) | BerriAI LiteLLM | [advisory](https://github.com/BerriAI/litellm/security/advisories/GHSA-v4p8-mg3p-g94g) |
| SC07 | [CVE-2026-76461](https://www.cve.org/CVERecord?id=CVE-2026-76461) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-76461) | Cisco Secure Email Gateway | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-esa-inj-2bLVGmhX) |
| SC07 | [CVE-2026-83549](https://www.cve.org/CVERecord?id=CVE-2026-83549) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-83549) | SonicWall SMA1000 Appliances | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0016) |
| SC07 | [CVE-2026-86060](https://www.cve.org/CVERecord?id=CVE-2026-86060) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-86060) | MikroTik RouterOS | [advisory](https://cert.pl/en/posts/2026/09/mikrotik-routeros-cve) |
| SC07 | [CVE-2026-88771](https://www.cve.org/CVERecord?id=CVE-2026-88771) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-88771) | Citrix NetScaler | [advisory](https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697096) |
| SC07 | [CVE-2026-93952](https://www.cve.org/CVERecord?id=CVE-2026-93952) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-93952) | Arista VeloCloud Orchestrator | [advisory](https://www.arista.com/en/support/advisories-notices/security-advisory/24765-security-advisory-0183) |
| SC07 | [CVE-2026-103406](https://www.cve.org/CVERecord?id=CVE-2026-103406) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-103406) | Hewlett Packard Enterprise (HPE) Juniper Session Smart Conductor and Session Smart Router | [advisory](https://supportportal.juniper.net/JSA112183) |
| SC07 | [CVE-2026-111560](https://www.cve.org/CVERecord?id=CVE-2026-111560) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-111560) | Barracuda Networks Multiple Products | [advisory](https://github.com/mandiant/Vulnerability-Disclosures/blob/master/2026/MNDT-2026-0041.md) |
| SC07 | [CVE-2026-114625](https://www.cve.org/CVERecord?id=CVE-2026-114625) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-114625) | Arista VeloCloud Orchestrator | [advisory](https://www.arista.com/en/support/advisories-notices/security-advisory/24838-security-advisory-0199) |
| SC07 | [CVE-2026-116779](https://www.cve.org/CVERecord?id=CVE-2026-116779) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-116779) | SignalWire FreeSwitch | [advisory](https://github.com/signalwire/freeswitch/security/advisories/GHSA-mg63-h38w-8p9p) |
| SC07 | [CVE-2026-131530](https://www.cve.org/CVERecord?id=CVE-2026-131530) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-131530) | Cisco Secure Email Gateway | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-esa-code-inj-8zUTerfW) |
| SC07 | [CVE-2026-145717](https://www.cve.org/CVERecord?id=CVE-2026-145717) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-145717) | F5 BIG-IP APM | [advisory](https://my.f5.com/manage/s/article/K000163963) |
| SC07 | [CVE-2026-151754](https://www.cve.org/CVERecord?id=CVE-2026-151754) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-151754) | Barracuda Networks Email Security Gateway (ESG) | [advisory](https://trust.barracuda.com/security/cve-2026-151754) |
| SC09 | [CVE-2004-1464](https://www.cve.org/CVERecord?id=CVE-2004-1464) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2004-1464) | Cisco IOS | [advisory](https://exchange.xforce.ibmcloud.com/vulnerabilities/17131) |
| SC09 | [CVE-2010-3035](https://www.cve.org/CVERecord?id=CVE-2010-3035) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2010-3035) | Cisco IOS XR | [advisory](https://exchange.xforce.ibmcloud.com/vulnerabilities/61443) |
| SC09 | [CVE-2017-6627](https://www.cve.org/CVERecord?id=CVE-2017-6627) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-6627) | Cisco IOS and IOS XE Software | [advisory](http://www.securityfocus.com/bid/100644) |
| SC09 | [CVE-2017-6663](https://www.cve.org/CVERecord?id=CVE-2017-6663) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-6663) | Cisco IOS and IOS XE Software | [advisory](http://www.securitytracker.com/id/1038999) |
| SC09 | [CVE-2017-12231](https://www.cve.org/CVERecord?id=CVE-2017-12231) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-12231) | Cisco IOS Software | [advisory](http://www.securitytracker.com/id/1039449) |
| SC09 | [CVE-2017-12232](https://www.cve.org/CVERecord?id=CVE-2017-12232) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-12232) | Cisco IOS software | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20170927-rbip-dos) |
| SC09 | [CVE-2017-12238](https://www.cve.org/CVERecord?id=CVE-2017-12238) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-12238) | Cisco Catalyst 6800 Series Switches | [advisory](http://www.securitytracker.com/id/1039453) |
| SC09 | [CVE-2018-0154](https://www.cve.org/CVERecord?id=CVE-2018-0154) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0154) | Cisco IOS Software | [advisory](http://www.securityfocus.com/bid/103559) |
| SC09 | [CVE-2018-0155](https://www.cve.org/CVERecord?id=CVE-2018-0155) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0155) | Cisco Catalyst 4500 Series Switches and Cisco Catalyst 4500-X Series Switches | [advisory](http://www.securitytracker.com/id/1040587) |
| SC09 | [CVE-2018-0156](https://www.cve.org/CVERecord?id=CVE-2018-0156) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0156) | Cisco IOS Software and Cisco IOS XE Software | [advisory](https://ics-cert.us-cert.gov/advisories/ICSA-18-107-04) |
| SC09 | [CVE-2018-0179](https://www.cve.org/CVERecord?id=CVE-2018-0179) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0179) | Cisco IOS Software | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20180328-slogin) |
| SC09 | [CVE-2018-0180](https://www.cve.org/CVERecord?id=CVE-2018-0180) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0180) | Cisco IOS Software | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20180328-slogin) |
| SC09 | [CVE-2020-3566](https://www.cve.org/CVERecord?id=CVE-2020-3566) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-3566) | Cisco IOS XR | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxr-dvmrp-memexh-dSmpdvfz) |
| SC09 | [CVE-2020-3569](https://www.cve.org/CVERecord?id=CVE-2020-3569) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-3569) | Cisco IOS XR | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxr-dvmrp-memexh-dSmpdvfz) |
| SC09 | [CVE-2024-3393](https://www.cve.org/CVERecord?id=CVE-2024-3393) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-3393) | Palo Alto Networks PAN-OS | [advisory](https://security.paloaltonetworks.com/CVE-2024-3393) |
| SC09 | [CVE-2024-20353](https://www.cve.org/CVERecord?id=CVE-2024-20353) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-20353) | Cisco Adaptive Security Appliance (ASA) and Firepower Threat Defense (FTD) | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-websrvs-dos-X8gNucD2) |
| SC09 | [CVE-2026-20349](https://www.cve.org/CVERecord?id=CVE-2026-20349) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-20349) | Cisco Secure Firewall Adaptive Security Appliance (ASA) and Secure Firewall Threat Defense (FTD) | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-vpn-dos-dzv4mQFF) |
| SC10 | [CVE-2020-3259](https://www.cve.org/CVERecord?id=CVE-2020-3259) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-3259) | Cisco Adaptive Security Appliance (ASA) and Firepower Threat Defense (FTD) | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-info-disclose-9eJtycMB) |
| SC10 | [CVE-2021-41277](https://www.cve.org/CVERecord?id=CVE-2021-41277) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-41277) | Metabase Metabase | [advisory](https://github.com/metabase/metabase/security/advisories/GHSA-w73v-6p7p-fpfr) |
| SC10 | [CVE-2022-20821](https://www.cve.org/CVERecord?id=CVE-2022-20821) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-20821) | Cisco IOS XR | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxr-redis-ABJyE5xK) |
| SC10 | [CVE-2024-24919](https://www.cve.org/CVERecord?id=CVE-2024-24919) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-24919) | Check Point Quantum Security Gateways | [advisory](https://support.checkpoint.com/results/sk/sk182336) |
| SC10 | [CVE-2025-68686](https://www.cve.org/CVERecord?id=CVE-2025-68686) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-68686) | Fortinet FortiOS | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-25-934) |
| SC10 | [CVE-2026-20133](https://www.cve.org/CVERecord?id=CVE-2026-20133) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-20133) | Cisco Catalyst SD-WAN Manager | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sdwan-authbp-qwCX8D4v) |
| SC11 | [CVE-2011-4723](https://www.cve.org/CVERecord?id=CVE-2011-4723) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2011-4723) | D-Link DIR-300 Router | [advisory](http://en.securitylab.ru/lab/PT-2011-30) |
| SC11 | [CVE-2020-2021](https://www.cve.org/CVERecord?id=CVE-2020-2021) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-2021) | Palo Alto Networks PAN-OS | [advisory](https://security.paloaltonetworks.com/CVE-2020-2021) |
| SC11 | [CVE-2021-44168](https://www.cve.org/CVERecord?id=CVE-2021-44168) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-44168) | Fortinet FortiOS | [advisory](https://fortiguard.com/psirt/FG-IR-21-201) |
| SC11 | [CVE-2022-24706](https://www.cve.org/CVERecord?id=CVE-2022-24706) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-24706) | Apache CouchDB | [advisory](https://lists.apache.org/thread/w24wo0h8nlctfps65txvk0oc5hdcnv00) |
| SC11 | [CVE-2022-40799](https://www.cve.org/CVERecord?id=CVE-2022-40799) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-40799) | D-Link DNR-322L | [advisory](https://gitlab.com/lu-ka/cve-2022-40799) |
| SC11 | [CVE-2025-59718](https://www.cve.org/CVERecord?id=CVE-2025-59718) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-59718) | Fortinet Multiple Products | [advisory](https://fortiguard.fortinet.com/psirt/FG-IR-25-647) |
| SC11 | [CVE-2026-0342](https://www.cve.org/CVERecord?id=CVE-2026-0342) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0342) | Palo Alto Networks PAN-OS | [advisory](https://security.paloaltonetworks.com/CVE-2026-0342) |
| SC11 | [CVE-2026-5430](https://www.cve.org/CVERecord?id=CVE-2026-5430) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-5430) | WSO2 Multiple Products | [advisory](https://security.docs.wso2.com/en/latest/security-announcements/security-advisories/2026/WSO2-2026-5328/) |
| SC12 | [CVE-2021-20022](https://www.cve.org/CVERecord?id=CVE-2021-20022) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-20022) | SonicWall SonicWall Email Security | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2021-0008) |
| SC12 | [CVE-2021-22986](https://www.cve.org/CVERecord?id=CVE-2021-22986) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-22986) | F5 BIG-IP and BIG-IQ Centralized Management | [advisory](https://support.f5.com/csp/article/K03009991) |
| SC12 | [CVE-2023-45727](https://www.cve.org/CVERecord?id=CVE-2023-45727) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-45727) | North Grid Proself | [advisory](https://www.proself.jp/information/153/) |
| SC12 | [CVE-2025-23006](https://www.cve.org/CVERecord?id=CVE-2025-23006) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-23006) | SonicWall SMA1000 Appliances | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2025-0002) |
| SC12 | [CVE-2026-15409](https://www.cve.org/CVERecord?id=CVE-2026-15409) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-15409) | SonicWall SMA1000 Appliances | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0008) |
| SC12 | [CVE-2026-20131](https://www.cve.org/CVERecord?id=CVE-2026-20131) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-20131) | Cisco Secure Firewall Management Center (FMC) | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-fmc-rce-NKhnULJh) |
| SC12 | [CVE-2026-20230](https://www.cve.org/CVERecord?id=CVE-2026-20230) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-20230) | Cisco Unified Communications Manager | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-cucm-ssrf-cXPnHcW) |
| SC12 | [CVE-2026-20320](https://www.cve.org/CVERecord?id=CVE-2026-20320) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-20320) | Cisco BroadWorks | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-bworks-xxe-uwUd7CEt) |
| SC12 | [CVE-2026-83548](https://www.cve.org/CVERecord?id=CVE-2026-83548) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-83548) | SonicWall SMA1000 Appliances | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0016) |
| SC12 | [CVE-2026-144435](https://www.cve.org/CVERecord?id=CVE-2026-144435) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-144435) | F5 AI Guardrails and Red Team | [advisory](https://my.f5.com/manage/s/article/K000163962) |
