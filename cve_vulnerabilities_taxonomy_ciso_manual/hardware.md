# hardware.md — CISO Manual, Volume 4: Hardware and Firmware

[← Master list](README.md) · all CVE links: [cve/hardware.csv.gz](cve/hardware.csv.gz)

**Scope:** CPUs and SoCs, microcode, UEFI/BIOS, BMCs, TPM and secure elements, storage, peripherals, mobile chipsets, IoT and industrial devices.

## Taxonomy

```mermaid
flowchart LR
  R["Hardware CVEs"]
  R --> G0["Memory"]
  G0 --> L0_0["SC01 Spatial memory: 5,259"]
  G0 --> L0_1["SC02 Temporal memory: 2,661"]
  G0 --> L0_2["SC03 Integer: 382"]
  R --> G1["Access"]
  G1 --> L1_0["SC04 Privilege / access: 2,771"]
  G1 --> L1_1["SC05 Authentication: 2,155"]
  G1 --> L1_2["SC06 Path / link: 426"]
  R --> G2["Input"]
  G2 --> L2_0["SC07 Injection: 2,229"]
  G2 --> L2_1["SC12 Parsing / SSRF: 162"]
  R --> G3["Behaviour"]
  G3 --> L3_0["SC08 Races: 753"]
  G3 --> L3_1["SC09 Availability: 3,323"]
  G3 --> L3_2["SC10 Info leak: 759"]
  G3 --> L3_3["SC11 Crypto / trust: 704"]
  R --> G4["Other"]
  G4 --> L4_0["SC00 Unclassified: 4,015"]
```


## 1. What the record says
25,599 published CVEs, 77 known exploited. Full list with links: [cve/hardware.csv.gz](cve/hardware.csv.gz). Classes are rule-assigned; precision unmeasured.

| Class | CVEs | KEV | Playbook focus |
|---|---:|---:|---|
| SC00 Unclassified | 4,015 | 4 | Baseline, hand-review KEV |
| SC01 Spatial memory | 5,259 | 15 | Mitigations, fuzzing, supplier memory-safety plan |
| SC02 Temporal memory | 2,661 | 6 | Patch, reduce reachable features |
| SC03 Integer | 382 | 2 | Checked arithmetic, input bounds |
| SC04 Privilege / access | 2,771 | 8 | Least privilege, deny by default |
| SC05 Authentication | 2,155 | 8 | MFA, no default secrets |
| SC06 Path / link | 426 | 3 | Containment checks, file permissions |
| SC07 Injection | 2,229 | 25 | No shell, parameterised input |
| SC08 Races | 753 | 2 | Patch, atomic operations |
| SC09 Availability | 3,323 | 2 | Limits, redundancy |
| SC10 Info leak | 759 | 0 | Minimise data, rotate after leak |
| SC11 Crypto / trust | 704 | 0 | Signed updates, strong algorithms |
| SC12 Parsing / SSRF | 162 | 2 | Sandbox parsers, restrict egress |


## 2. Doctrine
Hardware is slow or impossible to patch, so decide at **purchase**, verify at **boot**, isolate when unfixable, and replace on a schedule.

<a id="baseline"></a>
## 3. Baseline
| ID | Control | Done means |
|---|---|---|
| H1 | Inventory model, firmware, microcode, BMC, support end date | ≥ 98% of assets |
| H2 | Procurement terms: signed updates, support period, HBOM/SBOM, vulnerability notice | In every contract |
| H3 | Secure Boot, measured boot, attestation, anti-rollback | Tier 0 attested before it gets secrets |
| H4 | Firmware updates vendor-signed and ringed | Critical within 30 days, exploited within 7 |
| H5 | BMC and out-of-band on isolated network | No general-network reach |
| H6 | Keys in TPM, HSM or secure element | No exportable root keys |
| H7 | Physical: tamper evidence, locked ports, secure disposal | Audited yearly |

## 4. Playbooks
| Area | Harden | Detect / test |
|---|---|---|
| CPU side channels | Microcode plus OS mitigations; no untrusted co-tenancy for sensitive work | `grep . /sys/devices/system/cpu/vulnerabilities/*` |
| Rowhammer / memory | ECC, supplier mitigations, firmware updates | Corrected-error spikes |
| UEFI / boot | Revocation list (DBX) current, firmware passwords | Firmware hash against baseline |
| BMC | Unique credentials, disable unused IPMI | Logins, virtual media mounts |
| DMA / peripherals | IOMMU on, USB control, kernel DMA protection | New device alerts |
| Mobile / SoC | Minimum patch level gate | MDM compliance |
| IoT / OT | Segment, broker access, no default passwords | Passive traffic baseline |
| Unfixable flaw | Isolate, compensate, date the replacement | Exception register |

**Suspected implant:** preserve the device, do not reimage and reuse, rotate every key it held, engage the supplier.

## Appendix · Known-exploited CVEs with references (77)

| Class | CVE | NVD | Product | Reference |
|---|---|---|---|---|
| SC00 | [CVE-2010-2568](https://www.cve.org/CVERecord?id=CVE-2010-2568) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2010-2568) | Microsoft Windows | [advisory](http://www.us-cert.gov/cas/techalerts/TA10-222A.html) |
| SC00 | [CVE-2012-3152](https://www.cve.org/CVERecord?id=CVE-2012-3152) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2012-3152) | Oracle Fusion Middleware | [advisory](http://blog.netinfiltration.com/2014/01/19/upcoming-exploit-release-oracle-forms-and-reports-11g/) |
| SC00 | [CVE-2013-2465](https://www.cve.org/CVERecord?id=CVE-2013-2465) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2013-2465) | Oracle Java SE | [advisory](http://rhn.redhat.com/errata/RHSA-2013-1060.html) |
| SC00 | [CVE-2021-1906](https://www.cve.org/CVERecord?id=CVE-2021-1906) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-1906) | Qualcomm Multiple Chipsets | [advisory](https://www.qualcomm.com/company/product-security/bulletins/may-2021-bulletin) |
| SC01 | [CVE-2013-2597](https://www.cve.org/CVERecord?id=CVE-2013-2597) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2013-2597) | Code Aurora ACDB Audio Driver | [advisory](https://www.codeaurora.org/projects/security-advisories/stack-based-buffer-overflow-acdb-audio-driver-cve-2013-2597) |
| SC01 | [CVE-2020-0069](https://www.cve.org/CVERecord?id=CVE-2020-0069) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-0069) | MediaTek Multiple Chipsets | [advisory](https://source.android.com/security/bulletin/2020-03-01) |
| SC01 | [CVE-2020-5735](https://www.cve.org/CVERecord?id=CVE-2020-5735) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-5735) | Amcrest Cameras and Network Video Recorder (NVR) | [advisory](https://www.tenable.com/security/research/tra-2020-20) |
| SC01 | [CVE-2021-20038](https://www.cve.org/CVERecord?id=CVE-2021-20038) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-20038) | SonicWall SMA100 Appliances | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2021-0026) |
| SC01 | [CVE-2021-27562](https://www.cve.org/CVERecord?id=CVE-2021-27562) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-27562) | Arm Trusted Firmware | [advisory](https://developer.arm.com/support/arm-security-updates) |
| SC01 | [CVE-2021-31755](https://www.cve.org/CVERecord?id=CVE-2021-31755) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-31755) | Tenda AC11 Router | [advisory](https://github.com/Yu3H0/IoT_CVE/tree/main/Tenda/CVE_3) |
| SC01 | [CVE-2022-20699](https://www.cve.org/CVERecord?id=CVE-2022-20699) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-20699) | Cisco Small Business RV160, RV260, RV340, and RV345 Series Routers | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-smb-mult-vuln-KA9PK6D) |
| SC01 | [CVE-2022-20700](https://www.cve.org/CVERecord?id=CVE-2022-20700) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-20700) | Cisco Small Business RV160, RV260, RV340, and RV345 Series Routers | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-smb-mult-vuln-KA9PK6D) |
| SC01 | [CVE-2022-20701](https://www.cve.org/CVERecord?id=CVE-2022-20701) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-20701) | Cisco Small Business RV160, RV260, RV340, and RV345 Series Routers | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-smb-mult-vuln-KA9PK6D) |
| SC01 | [CVE-2022-20703](https://www.cve.org/CVERecord?id=CVE-2022-20703) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-20703) | Cisco Small Business RV160, RV260, RV340, and RV345 Series Routers | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-smb-mult-vuln-KA9PK6D) |
| SC01 | [CVE-2022-20708](https://www.cve.org/CVERecord?id=CVE-2022-20708) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-20708) | Cisco Small Business RV160, RV260, RV340, and RV345 Series Routers | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-smb-mult-vuln-KA9PK6D) |
| SC01 | [CVE-2023-33009](https://www.cve.org/CVERecord?id=CVE-2023-33009) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-33009) | Zyxel Multiple Firewalls | [advisory](https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-multiple-buffer-overflow-vulnerabilities-of-firewalls) |
| SC01 | [CVE-2023-33010](https://www.cve.org/CVERecord?id=CVE-2023-33010) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-33010) | Zyxel Multiple Firewalls | [advisory](https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-multiple-buffer-overflow-vulnerabilities-of-firewalls) |
| SC01 | [CVE-2023-33106](https://www.cve.org/CVERecord?id=CVE-2023-33106) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-33106) | Qualcomm Multiple Chipsets | [advisory](https://www.qualcomm.com/company/product-security/bulletins/december-2023-bulletin) |
| SC01 | [CVE-2026-7273](https://www.cve.org/CVERecord?id=CVE-2026-7273) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-7273) | Zyxel GS1900 Series Switches | [advisory](https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-stack-based-buffer-overflow-vulnerability-in-gs1900-series-switches-06-16-2026) |
| SC02 | [CVE-2012-0507](https://www.cve.org/CVERecord?id=CVE-2012-0507) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2012-0507) | Oracle Java SE | [advisory](http://marc.info/?l=bugtraq&m=133847939902305&w=2) |
| SC02 | [CVE-2021-1905](https://www.cve.org/CVERecord?id=CVE-2021-1905) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-1905) | Qualcomm Multiple Chipsets | [advisory](https://www.qualcomm.com/company/product-security/bulletins/may-2021-bulletin) |
| SC02 | [CVE-2022-22071](https://www.cve.org/CVERecord?id=CVE-2022-22071) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-22071) | Qualcomm Multiple Chipsets | [advisory](https://www.qualcomm.com/company/product-security/bulletins/may-2022-bulletin) |
| SC02 | [CVE-2023-33063](https://www.cve.org/CVERecord?id=CVE-2023-33063) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-33063) | Qualcomm Multiple Chipsets | [advisory](https://www.qualcomm.com/company/product-security/bulletins/december-2023-bulletin) |
| SC02 | [CVE-2024-43047](https://www.cve.org/CVERecord?id=CVE-2024-43047) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-43047) | Qualcomm Multiple Chipsets | [advisory](https://docs.qualcomm.com/product/publicresources/securitybulletin/october-2024-bulletin.html) |
| SC02 | [CVE-2025-27038](https://www.cve.org/CVERecord?id=CVE-2025-27038) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-27038) | Qualcomm Multiple Chipsets | [advisory](https://docs.qualcomm.com/product/publicresources/securitybulletin/june-2025-bulletin.html) |
| SC03 | [CVE-2023-33107](https://www.cve.org/CVERecord?id=CVE-2023-33107) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-33107) | Qualcomm Multiple Chipsets | [advisory](https://www.qualcomm.com/company/product-security/bulletins/december-2023-bulletin) |
| SC03 | [CVE-2026-21385](https://www.cve.org/CVERecord?id=CVE-2026-21385) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-21385) | Qualcomm Multiple Chipsets | [advisory](https://docs.qualcomm.com/product/publicresources/securitybulletin/march-2026-bulletin.html) |
| SC04 | [CVE-2010-0232](https://www.cve.org/CVERecord?id=CVE-2010-0232) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2010-0232) | Microsoft Windows | [advisory](http://lists.immunitysec.com/pipermail/dailydave/2010-January/006000.html) |
| SC04 | [CVE-2010-0840](https://www.cve.org/CVERecord?id=CVE-2010-0840) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2010-0840) | Oracle Java Runtime Environment (JRE) | [advisory](http://lists.apple.com/archives/security-announce/2010//May/msg00001.html) |
| SC04 | [CVE-2013-2423](https://www.cve.org/CVERecord?id=CVE-2013-2423) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2013-2423) | Oracle Java Runtime Environment (JRE) | [advisory](http://security.gentoo.org/glsa/glsa-201406-32.xml) |
| SC04 | [CVE-2019-1653](https://www.cve.org/CVERecord?id=CVE-2019-1653) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1653) | Cisco Small Business RV320 and RV325 Routers | [advisory](https://www.youtube.com/watch?v=bx0RQJDlGbY) |
| SC04 | [CVE-2021-34527](https://www.cve.org/CVERecord?id=CVE-2021-34527) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-34527) | Microsoft Windows | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527) |
| SC04 | [CVE-2021-40655](https://www.cve.org/CVERecord?id=CVE-2021-40655) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-40655) | D-Link DIR-605 Router | [advisory](https://www.dlink.com/en/security-bulletin/) |
| SC04 | [CVE-2025-21479](https://www.cve.org/CVERecord?id=CVE-2025-21479) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-21479) | Qualcomm Multiple Chipsets | [advisory](https://docs.qualcomm.com/product/publicresources/securitybulletin/june-2025-bulletin.html) |
| SC04 | [CVE-2025-21480](https://www.cve.org/CVERecord?id=CVE-2025-21480) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-21480) | Qualcomm Multiple Chipsets | [advisory](https://docs.qualcomm.com/product/publicresources/securitybulletin/june-2025-bulletin.html) |
| SC05 | [CVE-2014-100005](https://www.cve.org/CVERecord?id=CVE-2014-100005) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-100005) | D-Link DIR-600 Router | [advisory](http://secunia.com/advisories/57304) |
| SC05 | [CVE-2017-7921](https://www.cve.org/CVERecord?id=CVE-2017-7921) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-7921) | Hikvision Multiple Products | [advisory](https://ics-cert.us-cert.gov/advisories/ICSA-17-124-01) |
| SC05 | [CVE-2020-29583](https://www.cve.org/CVERecord?id=CVE-2020-29583) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-29583) | Zyxel Multiple Products | [advisory](https://www.zyxel.com/support/security_advisories.shtml) |
| SC05 | [CVE-2021-33044](https://www.cve.org/CVERecord?id=CVE-2021-33044) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-33044) | Dahua IP Camera Firmware | [advisory](https://www.dahuasecurity.com/support/cybersecurity/details/957) |
| SC05 | [CVE-2021-33045](https://www.cve.org/CVERecord?id=CVE-2021-33045) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-33045) | Dahua IP Camera Firmware | [advisory](https://www.dahuasecurity.com/support/cybersecurity/details/957) |
| SC05 | [CVE-2022-0342](https://www.cve.org/CVERecord?id=CVE-2022-0342) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-0342) | Zyxel Multiple Firewalls | [advisory](https://www.zyxel.com/support/Zyxel-security-advisory-for-authentication-bypass-vulnerability-of-firewalls.shtml) |
| SC05 | [CVE-2024-8956](https://www.cve.org/CVERecord?id=CVE-2024-8956) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-8956) | PTZOptics PT30X-SDI/NDI Cameras | [advisory](https://ptzoptics.com/firmware-changelog/) |
| SC05 | [CVE-2024-54085](https://www.cve.org/CVERecord?id=CVE-2024-54085) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-54085) | AMI MegaRAC SPx | [advisory](https://go.ami.com/hubfs/Security%20Advisories/2025/AMI-SA-2025003.pdf) |
| SC06 | [CVE-2015-3035](https://www.cve.org/CVERecord?id=CVE-2015-3035) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-3035) | TP-Link Multiple Archer Devices | [advisory](http://www.tp-link.com/en/download/Archer-C9_V1.html#Firmware) |
| SC06 | [CVE-2021-20090](https://www.cve.org/CVERecord?id=CVE-2021-20090) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-20090) | Arcadyan Buffalo Firmware | [advisory](https://www.tenable.com/security/research/tra-2021-13) |
| SC06 | [CVE-2024-11667](https://www.cve.org/CVERecord?id=CVE-2024-11667) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-11667) | Zyxel Multiple Firewalls | [advisory](https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-protecting-against-recent-firewall-threats-11-27-2024) |
| SC07 | [CVE-2010-5330](https://www.cve.org/CVERecord?id=CVE-2010-5330) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2010-5330) | Ubiquiti AirOS | [advisory](https://www.exploit-db.com/exploits/14146) |
| SC07 | [CVE-2015-2051](https://www.cve.org/CVERecord?id=CVE-2015-2051) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2015-2051) | D-Link DIR-645 Router | [advisory](http://securityadvisories.dlink.com/security/publication.aspx?name=SAP10051) |
| SC07 | [CVE-2017-6077](https://www.cve.org/CVERecord?id=CVE-2017-6077) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-6077) | NETGEAR Wireless Router DGN2200 | [advisory](http://www.securityfocus.com/bid/96408) |
| SC07 | [CVE-2017-6334](https://www.cve.org/CVERecord?id=CVE-2017-6334) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-6334) | NETGEAR DGN2200 Devices | [advisory](http://www.securityfocus.com/bid/96463) |
| SC07 | [CVE-2017-6884](https://www.cve.org/CVERecord?id=CVE-2017-6884) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-6884) | Zyxel EMG2926 Routers | [advisory](https://www.exploit-db.com/exploits/41782/) |
| SC07 | [CVE-2018-0125](https://www.cve.org/CVERecord?id=CVE-2018-0125) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0125) | Cisco VPN Routers | [advisory](http://www.securityfocus.com/bid/103140) |
| SC07 | [CVE-2018-14558](https://www.cve.org/CVERecord?id=CVE-2018-14558) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-14558) | Tenda AC7, AC9, and AC10 Routers | [advisory](https://github.com/zsjevilhex/iot/blob/master/route/tenda/tenda-01/Tenda.md) |
| SC07 | [CVE-2019-1652](https://www.cve.org/CVERecord?id=CVE-2019-1652) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1652) | Cisco Small Business RV320 and RV325 Dual Gigabit WAN VPN Routers | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20190123-rv-inject) |
| SC07 | [CVE-2019-3929](https://www.cve.org/CVERecord?id=CVE-2019-3929) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-3929) | Crestron Multiple Products | [advisory](https://www.tenable.com/security/research/tra-2019-20) |
| SC07 | [CVE-2019-19356](https://www.cve.org/CVERecord?id=CVE-2019-19356) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-19356) | Netis WF2419 Devices | [advisory](https://www.digital.security/en/blog/netis-routers-remote-code-execution-cve-2019-19356) |
| SC07 | [CVE-2020-9054](https://www.cve.org/CVERecord?id=CVE-2020-9054) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-9054) | Zyxel Multiple Network-Attached Storage (NAS) Devices | [advisory](https://cwe.mitre.org/data/definitions/78.html) |
| SC07 | [CVE-2020-11261](https://www.cve.org/CVERecord?id=CVE-2020-11261) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-11261) | Qualcomm Snapdragon Auto, Snapdragon Compute, Snapdragon Connectivity, Snapdragon Consumer IOT, Snapdragon Industrial IOT, Snapdragon Mobile, Snapdragon Voice & Music, Snapdragon Wearables | [advisory](https://www.qualcomm.com/company/product-security/bulletins/january-2021-bulletin) |
| SC07 | [CVE-2021-20028](https://www.cve.org/CVERecord?id=CVE-2021-20028) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-20028) | SonicWall Secure Remote Access (SRA) | [advisory](https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2021-0017) |
| SC07 | [CVE-2021-26829](https://www.cve.org/CVERecord?id=CVE-2021-26829) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-26829) | OpenPLC ScadaBR | [advisory](https://youtu.be/Xh6LPCiLMa8) |
| SC07 | [CVE-2022-30525](https://www.cve.org/CVERecord?id=CVE-2022-30525) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-30525) | Zyxel Multiple Firewalls | [advisory](https://www.zyxel.com/support/Zyxel-security-advisory-for-OS-command-injection-vulnerability-of-firewalls.shtml) |
| SC07 | [CVE-2023-1389](https://www.cve.org/CVERecord?id=CVE-2023-1389) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-1389) | TP-Link Archer AX21 | [advisory](https://www.tenable.com/security/research/tra-2023-11) |
| SC07 | [CVE-2023-20118](https://www.cve.org/CVERecord?id=CVE-2023-20118) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-20118) | Cisco Small Business RV Series Routers | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sbr042-multi-vuln-ej76Pke5) |
| SC07 | [CVE-2023-27992](https://www.cve.org/CVERecord?id=CVE-2023-27992) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-27992) | Zyxel Multiple Network-Attached Storage (NAS) Devices | [advisory](https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-pre-authentication-command-injection-vulnerability-in-nas-products) |
| SC07 | [CVE-2023-28771](https://www.cve.org/CVERecord?id=CVE-2023-28771) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-28771) | Zyxel Multiple Firewalls | [advisory](https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-remote-command-injection-vulnerability-of-firewalls) |
| SC07 | [CVE-2023-47565](https://www.cve.org/CVERecord?id=CVE-2023-47565) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-47565) | QNAP VioStor NVR | [advisory](https://www.qnap.com/en/security-advisory/qsa-23-48) |
| SC07 | [CVE-2023-49897](https://www.cve.org/CVERecord?id=CVE-2023-49897) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-49897) | FXC AE1021, AE1021PE | [advisory](https://www.fxc.jp/news/20231206) |
| SC07 | [CVE-2024-8957](https://www.cve.org/CVERecord?id=CVE-2024-8957) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-8957) | PTZOptics PT30X-SDI/NDI Cameras | [advisory](https://ptzoptics.com/firmware-changelog/) |
| SC07 | [CVE-2024-40890](https://www.cve.org/CVERecord?id=CVE-2024-40890) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-40890) | Zyxel DSL CPE Devices | [advisory](https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-command-injection-and-insecure-default-credentials-vulnerabilities-in-certain-legacy-dsl-cpe-02-04-2025) |
| SC07 | [CVE-2024-40891](https://www.cve.org/CVERecord?id=CVE-2024-40891) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-40891) | Zyxel DSL CPE Devices | [advisory](https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-command-injection-and-insecure-default-credentials-vulnerabilities-in-certain-legacy-dsl-cpe-02-04-2025) |
| SC07 | [CVE-2025-1316](https://www.cve.org/CVERecord?id=CVE-2025-1316) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-1316) | Edimax IC-7100 IP Camera | [advisory](https://www.cisa.gov/news-events/ics-advisories/icsa-25-063-08) |
| SC08 | [CVE-2025-38352](https://www.cve.org/CVERecord?id=CVE-2025-38352) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-38352) | Linux Kernel | [advisory](https://git.kernel.org/stable/c/78a4b8e3795b31dae58762bc091bb0f4f74a2200) |
| SC08 | [CVE-2026-52910](https://www.cve.org/CVERecord?id=CVE-2026-52910) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-52910) | Linux Kernel | [advisory](https://git.kernel.org/stable/c/08264d5bba0bdd3a79bc2984fee09286aba0c4eb) |
| SC09 | [CVE-2017-12237](https://www.cve.org/CVERecord?id=CVE-2017-12237) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-12237) | Cisco IOS and IOS XE Software | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20170927-ike) |
| SC09 | [CVE-2018-0161](https://www.cve.org/CVERecord?id=CVE-2018-0161) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0161) | Cisco IOS Software | [advisory](http://www.securityfocus.com/bid/103573) |
| SC12 | [CVE-2019-15271](https://www.cve.org/CVERecord?id=CVE-2019-15271) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-15271) | Cisco RV Series Routers | [advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20191106-sbrv-cmd-x) |
| SC12 | [CVE-2021-26828](https://www.cve.org/CVERecord?id=CVE-2021-26828) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-26828) | OpenPLC ScadaBR | [advisory](https://youtu.be/k1teIStQr1A) |
