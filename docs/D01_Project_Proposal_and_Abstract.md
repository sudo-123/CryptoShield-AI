# Deliverable D1: Project Proposal & Abstract

**Project Title:** Design and Development of an AI-Assisted Cryptographic Security Assessment and Post-Quantum Cryptography Readiness Platform  
**Product Name:** CyberEDT CryptoShield AI  
**Intern:** Nirav | **Host Organisation:** CyberEDT | **Duration:** 60 Days (OJT)

---

## 1. Abstract
Modern digital infrastructure depends heavily on public-key cryptography (such as RSA and Elliptic Curve Cryptography) and symmetric primitives embedded across application source code, third-party dependencies, and configuration files. While sufficiently capable fault-tolerant quantum computers running Shor's algorithm remain a future threat, organisations face an immediate **"harvest-now, decrypt-later"** exposure for data requiring long-term confidentiality, alongside persistent classical configuration weaknesses (weak key sizes, deprecated ciphers such as DES/3DES, legacy hashes such as SHA-1/MD5, and hardcoded secrets).

This OJT research project designs, implements, and experimentally evaluates **CyberEDT CryptoShield AI**, a local-first, read-only cryptographic security assessment and post-quantum cryptography (PQC) readiness prototype. Rather than using AI to guess mathematical security or automatically rewrite production code, the platform separates deterministic static analysis (Python AST, syntax-aware JavaScript scanning, manifest/config inspection, and secret redaction) from an evidence-grounded AI explanation layer anchored to versioned NIST (FIPS 203, 204, 205; IR 8547; CSWP 39), OWASP, and CycloneDX (ECMA-424) references. Discovered assets are exported as a CycloneDX-compatible Cryptography Bill of Materials (CBOM) and prioritised using a transparent five-dimension model ($R = 0.25C + 0.25Q + 0.20D + 0.15L + 0.15E$). Evaluated against a frozen 40-case synthetic test corpus, the layered scanner achieved **100.0% precision (31/31)** and **96.9% recall (31/32)** (0.0% false-positive rate) compared with **78.6% precision** and **75.0% false-positive rate** for a regex-only baseline, while demonstrating 100.0% (38/38) guardrail compliance in AI explanations.

---

## 2. Problem Statement
Software development teams—particularly small and medium engineering teams—lack an affordable, transparent, and local-first mechanism to:
1. Discover where cryptographic algorithms and libraries are used across authorised repositories;
2. Distinguish immediate conventional weaknesses from long-term quantum-vulnerability exposure;
3. Generate a structured, machine-readable Cryptographic Bill of Materials (CBOM); and
4. Prioritise PQC migration based on data sensitivity and confidentiality lifetime rather than raw algorithm labels alone.

---

## 3. Research Aim, Questions, and Hypotheses
- **Primary Aim:** Design, implement, and experimentally evaluate a defensive prototype that discovers supported cryptographic assets, builds an evidence-backed CBOM, separates conventional vs. quantum findings, and generates grounded PQC migration guidance.
- **RQ1:** How accurately can a lightweight static scanner identify selected cryptographic API usage in Python and JavaScript test applications?
- **RQ2:** Does evidence-linked AST/syntax classification reduce false positives compared with simple keyword/regex matching?
- **RQ3:** Does a context-aware priority model produce more useful migration ordering than an algorithm-only list?
- **RQ4:** Do evidence-constrained AI explanations improve report usefulness without introducing unsupported claims?
- **RQ5:** Can the prototype produce a useful CycloneDX-compatible CBOM from the supported test corpus?
- **Testable Hypotheses:**
  - **H1:** AST- and API-aware detection will produce higher precision and lower false-positive rate than a regex-only baseline on the defined test corpus.
  - **H2:** Recording source location, API, parameters, and evidence will support verifiable reviewer validation.
  - **H3:** A documented context-aware priority model will distinguish migration urgency across differing data-sensitivity contexts for the same algorithm.
  - **H4:** Evidence-constrained AI explanations with citation guardrails will achieve high factual grounding without fabricated claims.

---

## 4. Scope & Explicit Exclusions
- **In Scope (MVP):** Read-only Python & JavaScript scanning, manifest/TLS config checks, secret redaction, deterministic rule engine, CycloneDX 1.6 CBOM export, transparent 5-dimension risk scoring, grounded AI explanation (offline + optional local Ollama), web dashboard, JSON/HTML/PDF reports, before/after remediation comparison, and 40-case experimental evaluation.
- **Explicit Exclusions:** No factoring of RSA-2048; no custom encryption algorithms; no automatic edits to production cryptography; no storage of private keys; no unauthorised network scanning; no compliance certification claims.
