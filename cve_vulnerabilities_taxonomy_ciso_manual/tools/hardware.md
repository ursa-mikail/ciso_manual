# hardware.md — CISO Manual, Volume 4: Hardware and Firmware

**Scope:** CPUs and SoCs, microcode, UEFI/BIOS, BMCs, TPM and secure elements, storage, peripherals, mobile chipsets, IoT and industrial devices.

@@TAX@@

## 1. What the record says
@@STATS@@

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
