# Deliverable D12: 15-Slide OJT Presentation Deck Outline

*(Aligned with Handbook Section 10.1)*

---

### Slide 1 — Title, Intern, CyberEDT & Supervisor
- **Title:** Design and Development of an AI-Assisted Cryptographic Security Assessment and Post-Quantum Cryptography Readiness Platform (*CyberEDT CryptoShield AI*)
- **Presented by:** Nirav (OJT Intern) | **Organisation:** CyberEDT | **Duration:** 60 Days

### Slide 2 — Background: Cryptography & Quantum Transition
- Cryptography protects confidentiality, integrity, authentication, and key exchange.
- Current AI models **cannot** factor RSA-2048; the long-term threat is a Cryptographically Relevant Quantum Computer (CRQC) running Shor's algorithm.
- **Harvest-Now, Decrypt-Later (HNDL):** Adversaries can capture encrypted traffic today for future decryption.

### Slide 3 — Problem Statement & Motivation
- Software teams lack complete visibility into where RSA, ECC, AES, hashes, and legacy ciphers live in code and dependencies.
- Manual inventory misses third-party libraries and unsafe configurations.
- Teams need an affordable, local-first, evidence-backed prioritisation workflow.

### Slide 4 — Research Review: NIST PQC, CBOM & Existing Approaches
- **NIST PQC Standards (Aug 2024) & IR 8547 (Oct 2026):** ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205).
- **Key Distinction:** ML-KEM establishes shared secrets—it does *not* replace AES; ML-DSA/SLH-DSA are signatures.
- **ECMA-424 CycloneDX CBOM** & **OWASP Cryptographic Storage** vs. enterprise tools (IBM Quantum Safe, Keyfactor).

### Slide 5 — Research Aim, Objectives, Questions & Hypotheses
- **Aim:** Build & experimentally evaluate a read-only, evidence-backed PQC readiness prototype.
- **Hypotheses:** H1 (AST/syntax > regex baseline), H2 (evidence traceability), H3 (context-aware > algorithm-only), H4 (grounded AI guardrails prevent unsupported claims).

### Slide 6 — Proposed CryptoShield Solution & Scope
- **Core Workflow:** `Discover → Inventory → Assess → Prioritise → Plan → Verify`.
- **In Scope:** Python AST + JS syntax + config/manifest scanning, secret redaction, CBOM, risk model, grounded AI, dashboard, PDF/HTML/JSON reports.
- **Exclusions:** No RSA cracking, no auto-modifying production code, no compliance certification.

### Slide 7 — System Architecture & Processing Pipeline
- Visual pipeline diagram (`docs/D03_SRS_Architecture_and_Threat_Model.md`).
- Deterministic rules control security classification; AI is strictly an assistive explanation layer.
- Threat-model controls: zero code execution, secret redaction, prompt-injection sanitization.

### Slide 8 — Cryptographic Discovery & Evidence Capture
- Layered detection: Python `ast.parse` (import aliases + constants), JS comment-stripping syntax scanner, manifest/TLS config parser.
- Every finding records: `file_alias`, `line`, `api`, `redacted snippet`, `rule_id`, `confidence`, and `limitation`.

### Slide 9 — CBOM / Inventory Output
- Exports **CycloneDX 1.6 / ECMA-424** JSON (`cryptographic-asset` + `library` dependencies).
- Explicit `cryptoshield:*` conformance notes—transparent disclosure of custom fields.

### Slide 10 — Weakness Classification & PQC Mapping
- Strict separation (FR-05):
  - *Conventional Weaknesses:* RSA-1024, DES, SHA-1/MD5, AES-ECB, legacy TLSv1.0, hardcoded secrets.
  - *Quantum Exposure:* RSA-2048, ECDH, ECDSA, Ed25519 → mapped to ML-KEM / ML-DSA / SLH-DSA.
  - *Unverified State:* Dynamic imports/wrappers flagged honestly rather than guessed.

### Slide 11 — Risk Model & AI Governance
- Experimental 5-dimension formula: $R = 0.25C + 0.25Q + 0.20D + 0.15L + 0.15E$.
- Displays component breakdown + `Unknown / Insufficient evidence` state when context is missing.
- AI Guardrails: prompt-injection filtering, mandatory Finding ID & NIST/OWASP Reference citations, deterministic fallback + optional local Ollama.

### Slide 12 — Working Dashboard & Live Demonstration
- Live walk-through of local web dashboard (`http://127.0.0.1:8000`) with real scan results across Demo A (Conventional), Demo B (Weak), and Demo C (PQC-ready).

### Slide 13 — Experimental Method & Measured Results
- **40-Case Frozen Corpus:** Precision **100.0% (31/31)**, Recall **96.9% (31/32)**, F1 **98.4%**, FPR **0.0% (0/8)** in **16.44 ms** vs. Regex Baseline (**78.6%** precision, **75.0%** FPR).
- **Regression Proof:** Baseline Run 1 caught 2 real scanner bugs (`TLSv1.3` regex & `createCipheriv` case) fixed in Run 2.
- **H3 Context Delta:** 41.0-point separation for RSA-2048 (`68.0 High` vs. `27.0 Moderate`).
- **H4 AI Guardrails:** **38/38 (100.0%)** verified.

### Slide 14 — Limitations, Future Work & Market Validation
- Limitations: Python/JS/config scope, intra-procedural constants (`TC-37` `"sha"+"1"` limitation), synthetic corpus.
- Future: Tree-sitter Java/Go, authorised TLS endpoint inspection, CI/CD non-blocking reporting, 10–15 SME customer discovery interviews.

### Slide 15 — Conclusion & Q&A
- Summary of reproducible research contribution + live Q&A.
