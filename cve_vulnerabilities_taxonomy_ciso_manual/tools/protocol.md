# protocol.md — CISO Manual, Volume 6: Protocols and Algorithms

**Scope:** TLS, IPsec, SSH, DNS, BGP, HTTP, wireless, authentication protocols, ciphers, hashes, signatures and randomness.

@@TAX@@

## 1. What the record says
@@STATS@@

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
