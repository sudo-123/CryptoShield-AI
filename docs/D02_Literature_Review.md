# Deliverable D2: Literature Review

**Project:** CyberEDT CryptoShield AI  
**Prepared by:** Nirav | **Reference Set Version:** 2026.12.01

---

## 1. Introduction: Cryptographic Visibility and the Post-Quantum Transition
Cryptography underpins confidentiality, integrity, authentication, and key establishment across banking, healthcare, government, cloud APIs, and software supply chains. Organisations frequently lack a complete inventory of embedded cryptographic primitives across source code, dependencies, and configurations. Without visibility, teams cannot remediate weak configurations or plan an orderly transition to Post-Quantum Cryptography (PQC).

## 2. Conventional Cryptography vs. AI & Quantum Threats
### 2.1 Clarifying AI vs. Quantum Computing Claims on RSA-2048
Public rumours occasionally conflate AI-assisted cryptanalysis research with a practical break of RSA-2048. As established in authoritative cryptographic guidance (NIST, BSI, Reuters/RFC 9958 context), **no publicly demonstrated AI model has factored RSA-2048**. Conventional AI can assist code auditing or research exploration, whereas a **Cryptographically Relevant Quantum Computer (CRQC)** running **Shor's algorithm** poses the theoretical long-term threat to integer-factorisation (RSA) and discrete-logarithm (ECC, ECDH, ECDSA, EdDSA) schemes.

### 2.2 Harvest-Now, Decrypt-Later (HNDL)
Adversaries can intercept and archive encrypted communications today for future decryption once CRQCs mature. Consequently, migration urgency depends on **confidentiality lifetime** and **data sensitivity**, not merely algorithm choice.

### 2.3 Symmetric Cryptography and Hash Functions
Shor's algorithm does not break symmetric ciphers such as AES or cryptographic hash functions such as SHA-256. Generic quantum search (Grover's algorithm) reduces brute-force work factors quadratically, meaning AES-256 provides a stronger long-term margin than AES-128, and SHA-256 should **not** be falsely labelled "broken" (NIST IR 8547).

---

## 3. Authoritative Standards & Guidance Reviewed
| Reference ID | Standard / Document | Key Contribution to CryptoShield AI |
|---|---|---|
| `NIST-FIPS-203` | **NIST FIPS 203 (Aug 2024):** Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM) | Standardizes ML-KEM-512/768/1024 for shared-secret establishment; **does not directly encrypt files or replace AES**. |
| `NIST-FIPS-204` | **NIST FIPS 204 (Aug 2024):** Module-Lattice-Based Digital Signature Standard (ML-DSA) | Standardizes ML-DSA-44/65/87 for digital signatures; replaces RSA/ECDSA/EdDSA signing rather than key exchange. |
| `NIST-FIPS-205` | **NIST FIPS 205 (Aug 2024):** Stateless Hash-Based Digital Signature Standard (SLH-DSA) | Conservative hash-based signature alternative with larger signature-size trade-offs. |
| `NIST-IR-8547` | **NIST IR 8547 (Oct 2026):** Transition to Post-Quantum Cryptography Standards | Establishes transition priorities away from quantum-vulnerable public-key algorithms toward PQC schemes. |
| `NIST-NCCOE-PQC` | **NIST NCCoE Migration to PQC Project & FAQ (Nov 2026)** | Emphasizes staged workflow: Discovery → Inventory → Prioritisation → Pilot/Interoperability → Migration. |
| `NIST-CSWP-39` | **NIST CSWP 39:** Considerations for Achieving Crypto Agility | Advocates decoupled cryptographic abstractions and inventory traceability to reduce transition disruption. |
| `ECMA-424-CBOM` | **Ecma-424 (2nd ed., Dec 2025) / OWASP CycloneDX CBOM** | Defines interoperable JSON representation for cryptographic assets, parameters, locations, and dependencies. |
| `OWASP-CRYPTO-STORAGE` | **OWASP Cryptographic Storage & Key Management Cheat Sheets** | Defines conventional baseline rules (ban DES/3DES/RC4/MD5/SHA-1/ECB, RSA < 2048, hardcoded secrets). |

---

## 4. Existing Ecosystem & Positioning Gap
Enterprise tools such as **IBM Quantum Safe** and **Keyfactor** provide large-scale cryptographic discovery and orchestration, while **CycloneDX** provides the open CBOM schema. CryptoShield AI does **not** claim to invent cryptographic inventory. Instead, it investigates a **developer-first, local-first, transparent workflow** tailored for small/medium teams and academic evaluation—combining AST/syntax-level source evidence, strict separation of conventional vs. quantum findings, explicit `unverified` uncertainty reporting, open context-aware scoring, and guardrail-enforced AI explanations without transmitting proprietary source code externally.
