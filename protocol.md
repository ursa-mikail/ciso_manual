# CISO Manual, Volume 6: PROTOCOL AND ALGORITHM

**Scope:** cryptographic algorithms, keys and communication protocols
**Owner:** Group CISO. **Co-owner:** Head of Cryptography
**Version:** 1.0, 24 December 2026.

## 0. Act on these first

[NIST IR 8547 is final](https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography): quantum-vulnerable public-key algorithms are deprecated after 2030 and disallowed after 2035. US federal high-value and high-impact systems have earlier dates, [2030 for key establishment and 2031 for signatures](https://postquantum.com/security-pqc/nist-ir-8547-final/). Those do not bind banks directly. Use them as planning dates.

## 1. Doctrine

Use standard, reviewed cryptography, and be able to replace any of it.

| ID | Invariant |
|---|---|
| PR-1 | No custom cryptographic algorithms or protocols. |
| PR-2 | No cleartext credentials or sensitive data in transit or at rest. |
| PR-3 | Every key has an owner, purpose, lifetime and destruction path. |
| PR-4 | Every algorithm can be changed without rebuilding the business service. |
| PR-5 | Peers are authenticated and downgrade fails closed. |

## 2. Approved and banned

| Purpose | Use | Do not use |
|---|---|---|
| Symmetric encryption | AES-256-GCM, ChaCha20-Poly1305 | DES, 3DES, RC4, ECB mode |
| Hash | SHA-256 and above, SHA-3 | MD5, SHA-1 |
| Password storage | Argon2id, or PBKDF2 where FIPS requires | Plain or fast hashes |
| Key establishment | Hybrid X25519 with ML-KEM-768 (FIPS 203), ECDHE where not yet possible | Static RSA key exchange |
| Signatures | ML-DSA (FIPS 204), SLH-DSA (FIPS 205), current ECDSA or RSA-3072 during transition | RSA below 2048 |
| Transport | TLS 1.3, TLS 1.2 with forward secrecy | SSL, TLS 1.0 and 1.1 |
| Remote access | SSH with modern suites, IKEv2 | Telnet, FTP, IKEv1 |
| Directory and mail | LDAPS or signed LDAP, enforced TLS | NTLMv1, anonymous bind |
| Identity | OIDC with PKCE, FIDO2, mutual TLS | Implicit and password grants, SMS codes |

Validated modules (FIPS 140-3) are required where regulation says so.

## 3. Coverage test

**Classes:** C1 Data at rest. C2 Data in transit. C3 Signing and code integrity. C4 Identity protocols. C5 Payment and card cryptography. C6 Key lifecycle. C7 Routing, naming and time protocols. C8 Randomness and libraries.

**Stages:** Inventory, Select, Implement, Operate, Detect, Migrate. 8 x 6 = **48 cells**.

## 4. Controls

| ID | Requirement | Verify |
|---|---|---|
| PRO-INV-1 | Cryptographic bill of materials: algorithm, key size, library, data lifetime, owner | Code and network scans reconciled |
| PRO-SEL-1 | Algorithms from the approved table only. Exceptions expire | Policy as code |
| PRO-IMP-1 | Vetted libraries, central wrappers, no hard-coded keys | Static analysis |
| PRO-IMP-2 | Certificate and signature validation never disabled | Test with invalid certificate |
| PRO-IMP-3 | Operating-system random generator only | Code rule |
| PRO-OPS-1 | Keys generated, rotated, revoked and destroyed by procedure, separated by purpose and environment | Key audit |
| PRO-OPS-2 | Payment flows signed end to end with replay protection | Replay test |
| PRO-DET-1 | Alert on weak suites, downgrade and unexpected issuers | Negative test |
| PRO-MIG-1 | Post-quantum roadmap ranked by data lifetime and exposure | Board-approved plan |
| PRO-MIG-2 | Algorithm swap exercised on one Tier 1 service | Exercise record |

## 5. Post-quantum roadmap (proposed)

| By | Outcome |
|---|---|
| End 2027 | Inventory complete, vendor commitments obtained |
| End 2028 | Hybrid key establishment on exposed channels |
| End 2030 | Key establishment migrated for Tier 0 and 1 |
| End 2031 | Signatures migrated for Tier 0 and 1 |
| End 2035 | No quantum-vulnerable algorithms remain |

Long-lived secrets go first, because traffic captured today can be decrypted later.

## 6. Threats

| Threat | Prevent | Detect |
|---|---|---|
| Harvest now, decrypt later | Hybrid key establishment | Bulk capture indicators |
| Downgrade | Disable old versions | Handshake monitoring |
| Key theft | HSMs, short lifetimes | Unusual key use |
| Implementation flaw | Vetted libraries, patching | Advisory tracking |
| Replay and forgery | Nonces, signatures | Duplicate detection |

**Residual risk:** a break in a new algorithm. Hybrids and agility are the answer.
