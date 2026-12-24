# protocol.md — CISO Manual, Volume 6: Protocols and Algorithms

[← Master list](README.md) · all CVE links: [cve/protocol.csv.gz](cve/protocol.csv.gz)

**Scope:** TLS, IPsec, SSH, DNS, BGP, HTTP, wireless, authentication protocols, ciphers, hashes, signatures and randomness.

## Taxonomy

```mermaid
flowchart LR
  R["Protocol CVEs"]
  R --> G0["Memory"]
  G0 --> L0_0["SC01 Spatial memory: 341"]
  G0 --> L0_1["SC02 Temporal memory: 307"]
  G0 --> L0_2["SC03 Integer: 56"]
  R --> G1["Access"]
  G1 --> L1_0["SC04 Privilege / access: 256"]
  G1 --> L1_1["SC05 Authentication: 1,089"]
  G1 --> L1_2["SC06 Path / link: 29"]
  R --> G2["Input"]
  G2 --> L2_0["SC07 Injection: 222"]
  G2 --> L2_1["SC12 Parsing / SSRF: 49"]
  R --> G3["Behaviour"]
  G3 --> L3_0["SC08 Races: 34"]
  G3 --> L3_1["SC09 Availability: 600"]
  G3 --> L3_2["SC10 Info leak: 225"]
  G3 --> L3_3["SC11 Crypto / trust: 772"]
  R --> G4["Other"]
  G4 --> L4_0["SC00 Unclassified: 481"]
```


## 1. What the record says
4,461 published CVEs, 14 known exploited. Full list with links: [cve/protocol.csv.gz](cve/protocol.csv.gz). Classes are rule-assigned; precision unmeasured.

| Class | CVEs | KEV | Playbook focus |
|---|---:|---:|---|
| SC00 Unclassified | 481 | 0 | Baseline, hand-review KEV |
| SC01 Spatial memory | 341 | 4 | Mitigations, fuzzing, supplier memory-safety plan |
| SC02 Temporal memory | 307 | 0 | Patch, reduce reachable features |
| SC03 Integer | 56 | 0 | Checked arithmetic, input bounds |
| SC04 Privilege / access | 256 | 2 | Least privilege, deny by default |
| SC05 Authentication | 1,089 | 4 | MFA, no default secrets |
| SC06 Path / link | 29 | 0 | Containment checks, file permissions |
| SC07 Injection | 222 | 2 | No shell, parameterised input |
| SC08 Races | 34 | 0 | Patch, atomic operations |
| SC09 Availability | 600 | 1 | Limits, redundancy |
| SC10 Info leak | 225 | 1 | Minimise data, rotate after leak |
| SC11 Crypto / trust | 772 | 0 | Signed updates, strong algorithms |
| SC12 Parsing / SSRF | 49 | 0 | Sandbox parsers, restrict egress |


Routing is by keyword, so many rows are implementation bugs in protocol libraries (Heartbleed is a memory bug in a TLS library), not design flaws.

## 2. Doctrine
Never invent cryptography. Remove the old version, do not merely prefer the new one. Be able to change algorithms without redesign.

<a id="baseline"></a>
## 3. Baseline
| ID | Control | Done means |
|---|---|---|
| P1 | Cryptographic inventory (CBOM): algorithm, key size, certificate, owner | Tier 0/1 complete |
| P2 | TLS 1.2 minimum, 1.3 preferred; no SSLv3, TLS 1.0/1.1, RC4, 3DES, export suites | Scanned weekly |
| P3 | No MD5 or SHA-1 for signatures; AEAD ciphers | Zero findings |
| P4 | Automated certificate issue, renewal, revocation | No manual expiry risk |
| P5 | Keys in KMS/HSM, rotation, separation of duties | Audited |
| P6 | Post-quantum migration: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205); hybrid first | Long-lived data prioritised |

## 4. Playbooks
| Protocol | Required |
|---|---|
| DNS | DNSSEC, patched resolvers, restricted recursion |
| BGP | RPKI origin validation, prefix filters |
| SSH | Modern key exchange, keys or certificates, no legacy ciphers |
| VPN | IKEv2, strong groups, no IKEv1 aggressive mode |
| Wireless | WPA3, protected management frames |
| Identity | OAuth with PKCE, exact redirect URIs, validate audience, issuer and signature; retire NTLM |
| HTTP/2 and /3 | Stream and reset limits against floods |
| Email | SPF, DKIM, DMARC at reject |

**Algorithm broken:** find uses in P1, disable negotiation, re-key, re-encrypt or re-sign what must stay trusted.

## Appendix · Known-exploited CVEs with references (14)

| Class | CVE | NVD | Product | Reference |
|---|---|---|---|---|
| SC01 | [CVE-2014-0160](https://www.cve.org/CVERecord?id=CVE-2014-0160) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2014-0160) | OpenSSL OpenSSL | [advisory](https://support.f5.com/kb/en-us/solutions/public/15000/100/sol15159.html?sr=36517217) |
| SC01 | [CVE-2023-20109](https://www.cve.org/CVERecord?id=CVE-2023-20109) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-20109) | Cisco IOS and IOS XE | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-getvpn-rce-g8qR68sx) |
| SC01 | [CVE-2025-9242](https://www.cve.org/CVERecord?id=CVE-2025-9242) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-9242) | WatchGuard Firebox | [advisory](https://psirt.watchguard.com/CVE-2025-9242) |
| SC01 | [CVE-2025-14733](https://www.cve.org/CVERecord?id=CVE-2025-14733) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-14733) | WatchGuard Firebox | [advisory](https://psirt.watchguard.com/CVE-2025-14733) |
| SC04 | [CVE-2021-27876](https://www.cve.org/CVERecord?id=CVE-2021-27876) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-27876) | Veritas Backup Exec Agent | [advisory](https://www.veritas.com/content/support/en_US/security/VTS21-001#issue2) |
| SC04 | [CVE-2021-27878](https://www.cve.org/CVERecord?id=CVE-2021-27878) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-27878) | Veritas Backup Exec Agent | [advisory](https://www.veritas.com/content/support/en_US/security/VTS21-001#issue3) |
| SC05 | [CVE-2025-2746](https://www.cve.org/CVERecord?id=CVE-2025-2746) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-2746) | Kentico Xperience CMS | [advisory](https://labs.watchtowr.com/bypassing-authentication-like-its-the-90s-pre-auth-rce-chain-s-in-kentico-xperience-cms/) |
| SC05 | [CVE-2025-32433](https://www.cve.org/CVERecord?id=CVE-2025-32433) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-32433) | Erlang Erlang/OTP | [advisory](https://github.com/erlang/otp/security/advisories/GHSA-37cp-fgq5-7wc2) |
| SC05 | [CVE-2026-50751](https://www.cve.org/CVERecord?id=CVE-2026-50751) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-50751) | Check Point Security Gateway | [advisory](https://support.checkpoint.com/results/sk/sk185033) |
| SC05 | [CVE-2026-76466](https://www.cve.org/CVERecord?id=CVE-2026-76466) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-76466) | Cisco Expressway Series | [advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-vcs-static-cred-hr7EWZ8t) |
| SC07 | [CVE-2018-0158](https://www.cve.org/CVERecord?id=CVE-2018-0158) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0158) | Cisco IOS Software and Cisco IOS XE Software | [advisory](http://www.securityfocus.com/bid/103566) |
| SC07 | [CVE-2018-0159](https://www.cve.org/CVERecord?id=CVE-2018-0159) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-0159) | Cisco IOS Software and Cisco IOS XE Software | [advisory](http://www.securityfocus.com/bid/103562) |
| SC09 | [CVE-2023-44487](https://www.cve.org/CVERecord?id=CVE-2023-44487) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-44487) | IETF HTTP/2 | [advisory](https://github.com/dotnet/core/blob/e4613450ea0da7fd2fc6b61dfb2c1c1dec1ce9ec/release-notes/6.0/6.0.23/6.0.23.md?plain=1#L73) |
| SC10 | [CVE-2016-6415](https://www.cve.org/CVERecord?id=CVE-2016-6415) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-6415) | Cisco IOS, IOS XR, and IOS XE | [advisory](http://www.securitytracker.com/id/1036841) |
