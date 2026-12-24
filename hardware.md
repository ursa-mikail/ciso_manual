# CISO Manual, Volume 4: HARDWARE

**Scope:** physical devices, firmware, chips, HSMs and media
**Owner:** Group CISO. **Co-owner:** Head of Infrastructure and Physical Security
**Version:** 1.0, 24 December 2026.

## 0. Act on these first

| Item | Action |
|---|---|
| FIPS 140-2 certificates moved to historical status on 21 September 2026 | List every HSM and crypto module. Plan FIPS 140-3 validated replacements or firmware for new and regulated use. |
| Microsoft 2011 Secure Boot certificates expired | Run the check in [system.md](system.md) section 9. |

## 1. Doctrine

Software trust rests on hardware. Buy from known sources, verify what runs below the operating system, and assume a lost or seized device is in hostile hands.

| ID | Invariant |
|---|---|
| HD-1 | No device enters service without known provenance. |
| HD-2 | Payment and root keys never exist in clear outside validated hardware. |
| HD-3 | Firmware is signed, inventoried and supported. |
| HD-4 | A stolen device yields no usable data. |
| HD-5 | No single person can access and alter a critical device unobserved. |

**Boundaries:** operating systems in [system.md](system.md), device configuration in [network.md](network.md), key operations in [infra.md](infra.md), algorithms in [protocol.md](protocol.md).

## 2. Coverage test

**Classes:** H1 Servers and management controllers (BMC). H2 Laptops and mobiles. H3 Network and security appliances. H4 HSMs, TPMs, smart cards, security keys. H5 ATM, POS, card production. H6 Storage and removable media. H7 Facility, camera, badge and IoT devices. H8 Accelerators and AI hardware.

**Stages:** Inventory, Acquire, Harden, Access, Patch, Detect, Respond, Retire. 8 x 8 = **64 cells**.

## 3. Controls

| ID | Requirement | Verify |
|---|---|---|
| HW-INV-1 | Serial, model, firmware version, location, owner and support date for every device | Physical sample count, gap under 1% |
| HW-ACQ-1 | Buy from authorized channels with tamper-evident delivery | Chain-of-custody record |
| HW-ACQ-2 | Contract for firmware support life and vulnerability notice | Contract review |
| HW-HRD-1 | Secure or measured boot on, firmware setup locked, unused ports off | Attestation report |
| HW-HRD-2 | BMC on an isolated network, default credentials removed | Scan for BMC interfaces |
| HW-ACC-1 | Controlled rooms and cabinets, logged and reviewed access | Attempted tailgate test |
| HW-ACC-2 | Dual control for HSM administration and key ceremonies | Ceremony records |
| HW-PAT-1 | Firmware patched on [system.md](system.md) timelines, staged | Version report |
| HW-DET-1 | Tamper, chassis, firmware change and unknown USB alerts | Trigger one in a lab |
| HW-DET-2 | ATM and terminal inspection for skimmers and implants | Inspection log |
| HW-RSP-1 | Lost or tampered device: wipe or isolate, revoke its keys and certificates within 1 hour | Drill |
| HW-RSP-2 | Spares and a second supplier for critical hardware | Replacement exercise |
| HW-RET-1 | Sanitize or destroy per NIST SP 800-88, zeroize HSMs under dual control | Certificate per serial |

## 4. Class notes

- **H1:** treat BMCs as Tier 0. **H2:** full-disk encryption, remote wipe, travel loaners for high-risk trips.
- **H3:** verify image hashes. Rebuild suspect appliances or replace them.
- **H4:** FIPS 140-3 and, for payment HSMs, PCI PTS HSM approval. Plan for post-quantum support before buying.
- **H5:** PCI PTS devices, encrypted card readers, anti-jackpotting controls, locked service access.
- **H6:** encrypt, block unapproved USB. **H7:** isolate. **H8:** control firmware, clear memory between tenants.

## 5. Threats

| Threat | Prevent | Detect |
|---|---|---|
| Implant or counterfeit | Authorized supply | Inspection, attestation |
| Firmware persistence | Signed firmware | Measurement drift |
| Side channel or fault attack | Validated modules | Module tamper response |
| Theft | Encryption | Location and check-in loss |
| Skimming, jackpotting | Hardened terminals | Cash and device anomalies |

**Residual risk:** a compromised manufacturer. Diversity, attestation and network containment limit it.
