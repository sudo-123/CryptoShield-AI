# Final OJT Research Report (Deliverable D12)

**Title:** Design and Development of an AI-Assisted Cryptographic Security Assessment and Post-Quantum Cryptography Readiness Platform (*CyberEDT CryptoShield AI*)  
**Author:** Nirav (OJT Intern)  
**Host Organisation:** CyberEDT  
**Version:** 1.0.0 | **Date:** December 2026

---

## Table of Contents
1. Executive Summary & Abstract  
2. Introduction & Problem Context  
3. Literature Review & Authoritative Standards  
4. Research Aim, Questions & Hypotheses  
5. System Requirements & Architecture  
6. Implementation Details  
7. Experimental Evaluation & Results  
8. Market Validation & Product Direction  
9. Limitations & Future Work  
10. Conclusion  
11. References  

---

## 1. Executive Summary & Abstract
Organisations rely on public-key and symmetric cryptography embedded across application code, dependencies, and configuration files. Yet small and medium software teams frequently lack an accurate inventory of where cryptography is used, which configurations violate classical baselines, and which public-key assets face future quantum-computing exposure ("harvest-now, decrypt-later"). **CyberEDT CryptoShield AI** addresses this gap as a local-first, read-only cryptographic security assessment and Post-Quantum Cryptography (PQC) readiness prototype. It combines deterministic Python AST and JavaScript syntax-aware scanning, secret redaction, CycloneDX 1.6 CBOM export, a transparent five-dimension priority model, and guardrail-enforced AI explanations anchored to NIST FIPS 203/204/205, NIST IR 8547, and OWASP guidance. On a frozen 40-case synthetic benchmark, the prototype achieved **100.0% precision (31/31)**, **96.9% recall (31/32)**, **0.0% false-positive rate (0/8)**, and **100.0% AI citation-guardrail compliance (38/38)** in **16.44 ms**.

---

## 2. Introduction & Problem Context
- **Cryptographic Visibility Gap:** Cryptographic calls are distributed across modules, wrappers, and third-party packages (`cryptography`, `pycryptodome`, `node:crypto`, `WebCrypto`, `liboqs`).
- **Quantum Transition & HNDL:** While current AI models cannot factor RSA-2048, a future Cryptographically Relevant Quantum Computer (CRQC) running Shor's algorithm threatens RSA, ECC, ECDH, ECDSA, and EdDSA. Data requiring long-term confidentiality is already exposed to *harvest-now, decrypt-later* collection.
- **Need for Separation:** Marking every `RSA-2048` call as a "critical vulnerability" creates alert fatigue. Systems must distinguish **conventional weaknesses** (e.g., RSA-1024, DES, SHA-1, AES-ECB, hardcoded keys) from **quantum-vulnerability exposure** (e.g., RSA-2048, ECDSA P-256).

---

## 3. Literature Review & Authoritative Standards
*(Summary of Deliverable D2 — full details in `docs/D02_Literature_Review.md`)*  
- **NIST FIPS 203 (ML-KEM):** Key-encapsulation mechanism for shared secrets; does *not* replace AES bulk encryption.
- **NIST FIPS 204 (ML-DSA) & FIPS 205 (SLH-DSA):** Standardized post-quantum digital signatures replacing RSA/ECDSA/EdDSA signing.
- **NIST IR 8547 (Oct 2026) & NCCoE Migration Project:** Define staged discovery, inventory, prioritisation, and interoperability testing.
- **Ecma-424 / CycloneDX CBOM:** Standardizes machine-readable cryptographic asset inventories.
- **OWASP Cryptographic Storage Cheat Sheet:** Establishes conventional security hygiene rules.

---

## 4. Research Aim, Questions & Hypotheses
- **Research Methodology:** Applied Design Science—problem definition, standards-derived requirements, artefact construction, controlled evaluation against frozen ground truth, and honest limitation reporting.
- **RQ1–RQ5 & H1–H4:** Evaluated scanner accuracy vs. regex baseline (`H1`), evidence traceability (`H2`), context-aware priority vs. algorithm-only labels (`H3`), and evidence-grounded AI safety (`H4`).

---

## 5. System Requirements & Architecture
*(Full SRS & Threat Model in `docs/D03_SRS_Architecture_and_Threat_Model.md`)*  
- **Core Workflow:** `Discover → Inventory → Assess → Prioritise → Plan → Verify`.
- **Strict Safety Boundaries:** Read-only file intake, zero execution of scanned code, automatic secret redaction (`secret_redactor.py`), prompt-injection sanitization (`guardrails.py`), and immutable separation between deterministic rules (`backend/rules/`) and AI explanations (`backend/ai/`).
- **Persistence:** SQLite schema implementing `Project`, `Scan`, `CryptoAsset`, `Evidence`, `Finding`, `Dependency`, `Assessment`, `MigrationPlan`, `AIExplanationLog`, and `CBOMRecord`.

---

## 6. Implementation Details
1. **Scanner Layer (`backend/scanner/`):**
   - `python_ast.py`: AST visitor resolving import aliases (`from ... import ... as ...`) and module constants without reading comments/docstrings as code.
   - `js_scanner.py`: State-machine comment stripper preserving exact line numbers, supporting `node:crypto`, `WebCrypto`, `crypto-js`, `mlkem`, and `@noble/post-quantum`.
   - `config_dep_scanner.py`: Inspects `requirements.txt`, `package.json`, TLS configs, and `.pem` headers (never persists private keys).
2. **Rule Engine (`backend/rules/catalog.py`):** 20 versioned rules (`v1.0.0`) with explicit rationale, limitation, confidence, and standards mappings.
3. **CBOM (`backend/cbom/generator.py`):** CycloneDX `1.6` JSON generator with `cryptoProperties`, `evidence.occurrences`, `dependencies`, and explicit `cryptoshield:*` conformance notes.
4. **Experimental Risk Model (`backend/risk/scorer.py`):** $R = 0.25C + 0.25Q + 0.20D + 0.15L + 0.15E$ with documented 0–100 rubrics and an `Unknown / Insufficient evidence` fallback when owner inputs `D, L, E` are absent.
5. **AI Layer (`backend/ai/`):** Deterministic reference-grounded explainer + optional local Ollama integration (`localhost:11434`), enforced by regex/citation guardrails.
6. **Dashboard & Reports (`frontend/`, `backend/reports/`):** Offline-capable dark-mode UI, SVG charts, before/after remediation comparison, Jinja2 HTML report, and pure-Python PDF 1.4 generator.
7. **Automated Verification (`tests/`):** 12 unit and integration tests passing in `0.77s` via `python -m pytest -v`.

---

## 7. Experimental Evaluation & Results
*(Full report in `docs/D10_Experimental_Evaluation_Report.md`)*  
- **H1 (Layered vs. Regex):** On 40 frozen synthetic cases, CryptoShield achieved **100.0% precision (31/31)**, **96.9% recall (31/32)**, **98.4% F1**, and **0.0% FPR (0/8)** in **16.44 ms**, outperforming the regex-only baseline (**78.6% precision**, **68.8% recall**, **73.3% F1**, **75.0% FPR**).
- **Regression Discipline:** Preserved Baseline Run 1 (`29/30` precision, `1` FP on `TLSv1.3`, `2` FNs on `createCipheriv`), fixed both defects, and verified Regression Run 2 (`31/31` precision).
- **Genuine Static Limitation (`TC-37`):** Runtime string concatenation `"sha" + "1"` in `hashlib.new()` was safely marked `RULE-UNVERIFIED-001` instead of guessing.
- **H3 (Context Model):** RSA-2048 scored **68.0 (High)** in a sensitive long-lived production profile vs. **27.0 (Moderate)** in an ephemeral test profile (**41.0-point delta**).
- **H4 (AI Guardrails):** **38/38 (100.0%)** generated explanations passed citation and anti-hallucination validation.

---

## 8. Market Validation & Product Direction
Target segment hypothesis: small/medium software firms, SaaS startups, fintech teams, and IT consultancies needing an affordable, local-first assessment workflow complementary to CycloneDX rather than heavy enterprise suites (IBM Quantum Safe, Keyfactor). Post-OJT validation requires 10–15 discovery interviews and supervised pilots prior to any commercial pricing claims.

---

## 9. Limitations & Future Work
- **Current Limitations:** Limited to Python, JavaScript/TypeScript, and selected manifest/config patterns; intra-procedural constant tracking only; no live network TLS handshake probing; synthetic evaluation corpus rather than large-scale enterprise codebases.
- **Future Work:** Tree-sitter Java/Go parsers, authorised TLS endpoint certificate inspection, CI/CD non-blocking GitHub Action reporter, and empirical user studies with software developers.

---

## 10. Conclusion
CryptoShield AI demonstrates that connecting deterministic source-level evidence, CycloneDX-compatible CBOM generation, transparent context-aware prioritisation, and guardrail-enforced AI explanations makes cryptographic visibility and post-quantum transition planning actionable without overclaiming mathematical breaks or formal compliance certification.

---

## 11. References
1. NIST IR 8547 (October 2026), *Transition to Post-Quantum Cryptography Standards*.  
2. NIST FIPS 203 (2024), *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*.  
3. NIST FIPS 204 (2024), *Module-Lattice-Based Digital Signature Standard (ML-DSA)*.  
4. NIST FIPS 205 (2024), *Stateless Hash-Based Digital Signature Standard (SLH-DSA)*.  
5. NIST NCCoE, *Migration to Post-Quantum Cryptography Project & FAQ* (November 2026).  
6. Ecma International, *ECMA-424: CycloneDX Bill of Materials Specification*, 2nd ed. (December 2025).  
7. OWASP, *Cryptographic Storage Cheat Sheet* & *Key Management Cheat Sheet*.  
8. NIST CSWP 39 (2024), *Considerations for Achieving Crypto Agility: Strategies and Practices*.
