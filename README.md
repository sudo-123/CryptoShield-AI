# CyberEDT CryptoShield AI

**Official Research Project Title:**  
*Design and Development of an AI-Assisted Cryptographic Security Assessment and Post-Quantum Cryptography Readiness Platform*

**Author / Intern:** Nirav Pathar | **Organisation:** CyberEDT | **Version:** 1.0.0

---

> **SAFE-USE & DEFENSIVE SCOPE WARNING**  
> CryptoShield AI is a **read-only, local-first defensive assessment and planning prototype**.  
> - It **does not** execute scanned source code.  
> - It **does not** crack RSA-2048, break encryption, or invent new cryptographic primitives.  
> - It **does not** automatically modify production source code, keys, certificates, or configurations.  
> - It **does not** certify legal/regulatory compliance or prove an application secure.  
> - All findings and migration plans require review by a qualified cryptography-aware reviewer.

---

## 1. Key Capabilities (MVP)

- **Layered Read-Only Static Scanner (`backend/scanner/`)**:
  - **Python AST Scanner**: Import-alias resolution and parameter extraction (`cryptography`, `hashlib`, `PyCryptodome`, `liboqs`/`oqs`, `ssl`) while ignoring comments and docstrings.
  - **JavaScript/TypeScript Syntax Scanner**: Comment-stripping scanner supporting `node:crypto`, `WebCrypto` (`crypto.subtle`), `crypto-js`, `mlkem`, and `@noble/post-quantum`.
  - **Dependency & Configuration Scanner**: Parses `requirements.txt`, `package.json`, TLS configs, and `.pem` headers (metadata only).
  - **Secret Hygiene & Redaction**: Automatically redacts synthetic private keys/tokens prior to SQLite storage, CBOM export, or reporting.
- **Deterministic Rule Engine (`backend/rules/`)**: Strictly separates *Conventional Weaknesses* (e.g., RSA-1024, DES, SHA-1, ECB, legacy TLS) from *Quantum-Vulnerability Exposure* (e.g., RSA-2048, ECDH, ECDSA, Ed25519) and *PQC Readiness* (NIST FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA), plus an explicit `unverified` state for dynamic/ambiguous calls.
- **CycloneDX-Compatible CBOM Export (`backend/cbom/`)**: Outputs CycloneDX `1.6` / ECMA-424-aligned JSON with explicit conformance notes for custom `cryptoshield:*` properties.
- **Transparent Context-Aware Priority Model (`backend/risk/`)**: Computes $R = 0.25C + 0.25Q + 0.20D + 0.15L + 0.15E$ with per-dimension rationale and an `Unknown / Insufficient evidence` state when owner context (`D, L, E`) is omitted.
- **Evidence-Grounded AI Assistant (`backend/ai/`)**: Explains deterministic findings citing exact Finding IDs and versioned NIST/OWASP/CycloneDX references, neutralizes prompt-injection text in scanned files, and supports offline deterministic synthesis or optional local Ollama (`http://127.0.0.1:11434`).
- **Interactive Local Dashboard & Reports (`frontend/`, `backend/reports/`)**: Offline-capable web UI plus CLI export to JSON, CycloneDX CBOM, printable HTML, and multi-page binary PDF.
- **Before/After Remediation Verification**: Compares baseline vs. remediated directories to verify resolved findings.

---

## 2. Quickstart (Python 3.12+)

### Prerequisites
- Python **3.11+** (tested on **Python 3.12.10**)
- Dependencies: `Jinja2`, `pytest` (`pip install -r requirements.txt`)

### Start the Local Web Dashboard
```powershell
python -m backend.cli serve --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000` in your browser. Select `demo_a_conventional`, `demo_b_weak`, `demo_c_pqc_ready`, or `demo_d_remediated` from the dropdown and click **Run Read-Only Scan**.

### Run via CLI
```powershell
# Scan Demo A with context inputs and export CBOM, HTML, and PDF reports
python -m backend.cli scan "samples/synthetic-projects/demo_a_conventional" --sensitivity 85 --lifetime 90 --exposure 75 --cbom-out demo_a_cbom.json --report-html demo_a.html --report-pdf demo_a.pdf

# Verify before/after remediation (Demo B -> Demo D)
python -m backend.cli verify-remediation "samples/synthetic-projects/demo_b_weak" "samples/synthetic-projects/demo_d_remediated"
```

### Run Automated Tests & Frozen Evaluation Benchmark
```powershell
# Run unit & integration test suite (12 tests)
python -m pytest -v

# Run 40-case frozen corpus evaluation (vs. regex-only baseline)
python -m evaluation.run_evaluation
```

---

## 3. Repository Structure
```text
d:\CryptoShield AI\
├── backend/
│   ├── api/            # Local ThreadingHTTPServer REST API & static file server
│   ├── scanner/        # Intake, Python AST, JS syntax, config/dep, secret redactor, regex baseline
│   ├── rules/          # Versioned deterministic rule catalog (v1.0.0)
│   ├── cbom/           # CycloneDX 1.6 / ECMA-424 CBOM generator & structural validator
│   ├── risk/           # 5-dimension transparent priority model & H3 comparator
│   ├── ai/             # Versioned references, prompt-injection guardrails, explainer, migration planner
│   ├── reports/        # Jinja2 HTML report & pure-Python PDF 1.4 exporter
│   ├── models.py       # Domain dataclasses
│   ├── db.py           # Local SQLite persistence (no raw secrets stored)
│   └── cli.py          # CLI entrypoint
├── frontend/           # Offline-capable dark-mode Web Dashboard (HTML/CSS/ES Modules/SVG)
├── samples/
│   └── synthetic-projects/  # Demo A (conventional), B (weak), C (PQC), D (remediated)
├── evaluation/
│   ├── corpus/         # 40-case frozen synthetic benchmark (Python, JS, Config, PEM)
│   ├── ground_truth.json
│   ├── run_evaluation.py
│   └── results/        # Baseline Run 1 & Regression Run 2 measured metrics
├── tests/
│   ├── unit/
│   └── integration/
└── docs/               # Complete University OJT Deliverables (D01–D12)
```

---

## 4. Documented Limitations
1. Static analysis covers supported Python (`ast`), JavaScript/TypeScript syntax patterns, dependency manifests, and TLS config tokens; it does not trace arbitrary inter-procedural data flow or runtime-computed strings (e.g., `"sha" + "1"`).
2. Dynamic imports and opaque wrapper functions are marked `unverified` for manual inspection rather than guessed.
3. CycloneDX CBOM conformance covers core structural fields (`bomFormat`, `specVersion: 1.6`, `cryptoProperties`, `evidence`, `dependencies`); CyberEDT-specific fields are explicitly namespaced under `cryptoshield:*`.
