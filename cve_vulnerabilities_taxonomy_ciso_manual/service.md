# service.md — CISO Manual, Volume 5: Services (SaaS, PaaS, IaaS, hosted and managed)

[← Master list](README.md) · all CVE links: [cve/service.csv.gz](cve/service.csv.gz)

## Taxonomy

```mermaid
flowchart LR
  R["Service CVEs"]
  R --> G0["Memory"]
  G0 --> L0_0["SC01 Spatial memory: 759"]
  G0 --> L0_1["SC02 Temporal memory: 400"]
  G0 --> L0_2["SC03 Integer: 62"]
  R --> G1["Access"]
  G1 --> L1_0["SC04 Privilege / access: 586"]
  G1 --> L1_1["SC05 Authentication: 234"]
  G1 --> L1_2["SC06 Path / link: 145"]
  R --> G2["Input"]
  G2 --> L2_0["SC07 Injection: 777"]
  G2 --> L2_1["SC12 Parsing / SSRF: 196"]
  R --> G3["Behaviour"]
  G3 --> L3_0["SC08 Races: 10"]
  G3 --> L3_1["SC09 Availability: 46"]
  G3 --> L3_2["SC10 Info leak: 191"]
  G3 --> L3_3["SC11 Crypto / trust: 88"]
  R --> G4["Other"]
  G4 --> L4_0["SC00 Unclassified: 317"]
```


## 1. What the record says
3,811 published CVEs, 26 known exploited. Full list with links: [cve/service.csv.gz](cve/service.csv.gz). Classes are rule-assigned; precision unmeasured.

| Class | CVEs | KEV | Playbook focus |
|---|---:|---:|---|
| SC00 Unclassified | 317 | 7 | Baseline, hand-review KEV |
| SC01 Spatial memory | 759 | 0 | Mitigations, fuzzing, supplier memory-safety plan |
| SC02 Temporal memory | 400 | 1 | Patch, reduce reachable features |
| SC03 Integer | 62 | 0 | Checked arithmetic, input bounds |
| SC04 Privilege / access | 586 | 5 | Least privilege, deny by default |
| SC05 Authentication | 234 | 2 | MFA, no default secrets |
| SC06 Path / link | 145 | 1 | Containment checks, file permissions |
| SC07 Injection | 777 | 8 | No shell, parameterised input |
| SC08 Races | 10 | 1 | Patch, atomic operations |
| SC09 Availability | 46 | 0 | Limits, redundancy |
| SC10 Info leak | 191 | 1 | Minimise data, rotate after leak |
| SC11 Crypto / trust | 88 | 0 | Signed updates, strong algorithms |
| SC12 Parsing / SSRF | 196 | 0 | Sandbox parsers, restrict egress |


Many provider-side flaws are fixed without a CVE, so this count badly understates service risk. Customer-side misconfiguration has no CVE at all.

## 2. Doctrine
The provider secures its platform; **you** still own identity, data, configuration and the decision to use it.

<a id="baseline"></a>
## 3. Baseline
| ID | Control | Done means |
|---|---|---|
| V1 | Inventory of services, owners, data classes, integrations | Includes shadow IT and OAuth grants |
| V2 | Single sign-on, phishing-resistant MFA, automated deprovisioning | No local accounts but break-glass |
| V3 | Posture management against a written baseline | Drift fixed within SLA |
| V4 | Audit logs exported to your SIEM | Retention ≥ 1 year |
| V5 | Public sharing and public storage denied by guardrail | Exceptions expire |
| V6 | Token and key lifecycle | Short-lived workload identity |
| V7 | Independent backup and exit plan | Restore tested |
| V8 | Contract: incident notice time, audit rights, data location, deletion | Signed |

## 4. Playbooks
| Scenario | Action |
|---|---|
| Provider discloses a flaw | Confirm exposure, pull logs, rotate tokens, record customer action |
| Provider breached | Revoke integrations and keys, assess data, start reporting clocks |
| Provider outage | Invoke degraded mode, communicate, test fallback yearly |
| Leaked key or OAuth grant | Revoke, hunt use, narrow scope |
| Managed service provider | Treat as privileged insider: named accounts, just-in-time access, session recording |

## Appendix · Known-exploited CVEs with references (26)

| Class | CVE | NVD | Product | Reference |
|---|---|---|---|---|
| SC00 | [CVE-2021-38646](https://www.cve.org/CVERecord?id=CVE-2021-38646) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-38646) | Microsoft Office | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-38646) |
| SC00 | [CVE-2021-38647](https://www.cve.org/CVERecord?id=CVE-2021-38647) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-38647) | Microsoft Open Management Infrastructure (OMI) | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-38647) |
| SC00 | [CVE-2021-42292](https://www.cve.org/CVERecord?id=CVE-2021-42292) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-42292) | Microsoft Office | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-42292) |
| SC00 | [CVE-2026-21509](https://www.cve.org/CVERecord?id=CVE-2026-21509) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-21509) | Microsoft Office | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-21509) |
| SC00 | [CVE-2026-21514](https://www.cve.org/CVERecord?id=CVE-2026-21514) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-21514) | Microsoft Office | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-21514) |
| SC00 | [CVE-2026-41709](https://www.cve.org/CVERecord?id=CVE-2026-41709) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-41709) | Broadcom VMware ESX | [advisory](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/38017) |
| SC00 | [CVE-2026-124194](https://www.cve.org/CVERecord?id=CVE-2026-124194) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-124194) | Microsoft Office | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-124194) |
| SC02 | [CVE-2019-1297](https://www.cve.org/CVERecord?id=CVE-2019-1297) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-1297) | Microsoft Excel | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-1297) |
| SC04 | [CVE-2021-38645](https://www.cve.org/CVERecord?id=CVE-2021-38645) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-38645) | Microsoft Open Management Infrastructure (OMI) | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-38645) |
| SC04 | [CVE-2021-38648](https://www.cve.org/CVERecord?id=CVE-2021-38648) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-38648) | Microsoft Open Management Infrastructure (OMI) | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-38648) |
| SC04 | [CVE-2021-38649](https://www.cve.org/CVERecord?id=CVE-2021-38649) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-38649) | Microsoft Open Management Infrastructure (OMI) | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-38649) |
| SC04 | [CVE-2023-21715](https://www.cve.org/CVERecord?id=CVE-2023-21715) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-21715) | Microsoft Office | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-21715) |
| SC04 | [CVE-2026-139934](https://www.cve.org/CVERecord?id=CVE-2026-139934) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-139934) | Microsoft Azure API Management (APIM) | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-139934) |
| SC05 | [CVE-2026-123890](https://www.cve.org/CVERecord?id=CVE-2026-123890) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-123890) | Broadcom VMware vCenter | [advisory](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39495) |
| SC05 | [CVE-2026-123903](https://www.cve.org/CVERecord?id=CVE-2026-123903) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-123903) | Broadcom VMware vCenter Server | [advisory](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39626) |
| SC06 | [CVE-2018-18809](https://www.cve.org/CVERecord?id=CVE-2018-18809) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-18809) | TIBCO JasperReports | [advisory](http://www.tibco.com/services/support/advisories) |
| SC07 | [CVE-2019-0541](https://www.cve.org/CVERecord?id=CVE-2019-0541) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2019-0541) | Microsoft MSHTML | [advisory](https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0541) |
| SC07 | [CVE-2023-23397](https://www.cve.org/CVERecord?id=CVE-2023-23397) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-23397) | Microsoft Office | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-23397) |
| SC07 | [CVE-2023-34362](https://www.cve.org/CVERecord?id=CVE-2023-34362) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-34362) | Progress MOVEit Transfer | [advisory](https://community.progress.com/s/article/MOVEit-Transfer-Critical-Vulnerability-31May2023) |
| SC07 | [CVE-2023-36761](https://www.cve.org/CVERecord?id=CVE-2023-36761) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-36761) | Microsoft Word | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-36761) |
| SC07 | [CVE-2023-41179](https://www.cve.org/CVERecord?id=CVE-2023-41179) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-41179) | Trend Micro Apex One and Worry-Free Business Security | [advisory](https://success.trendmicro.com/solution/000294994) |
| SC07 | [CVE-2024-21413](https://www.cve.org/CVERecord?id=CVE-2024-21413) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-21413) | Microsoft Office Outlook | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-21413) |
| SC07 | [CVE-2024-38189](https://www.cve.org/CVERecord?id=CVE-2024-38189) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-38189) | Microsoft Project | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38189) |
| SC07 | [CVE-2026-22719](https://www.cve.org/CVERecord?id=CVE-2026-22719) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-22719) | Broadcom VMware Aria Operations | [advisory](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/36947) |
| SC08 | [CVE-2023-35311](https://www.cve.org/CVERecord?id=CVE-2023-35311) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-35311) | Microsoft Outlook | [advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-35311) |
| SC10 | [CVE-2018-5430](https://www.cve.org/CVERecord?id=CVE-2018-5430) | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-5430) | TIBCO JasperReports | [advisory](https://www.exploit-db.com/exploits/44623/) |
