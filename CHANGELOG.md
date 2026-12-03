# Changelog

All notable changes to **CyberEDT CryptoShield AI** are documented in this file.

## [1.0.0] - 2026-12-03 (Final OJT Release)
### Added
- Complete local-first read-only scanner supporting Python (`ast`), JavaScript (`js_scanner`), dependency manifests (`requirements.txt`, `package.json`), TLS configs, and `.pem` header metadata (`backend/scanner/`).
- Secret hygiene detector and automatic redactor (`backend/scanner/secret_redactor.py`).
- Versioned rule catalog (`v1.0.0`) separating conventional weaknesses, quantum exposure, PQC detections, secret hygiene, and unverified observations (`backend/rules/catalog.py`).
- CycloneDX 1.6 / ECMA-424 compatible CBOM JSON generator and structural validator (`backend/cbom/generator.py`).
- Transparent 5-dimension experimental priority model ($R = 0.25C + 0.25Q + 0.20D + 0.15L + 0.15E$) with explicit `Unknown / Insufficient evidence` state (`backend/risk/scorer.py`).
- Evidence-grounded AI explanation engine with prompt-injection sanitization, citation verification, deterministic fallback, and optional local Ollama support (`backend/ai/`).
- Staged PQC migration planner and before/after remediation verifier.
- Pure-Python PDF 1.4 report generator, Jinja2 HTML report, JSON export, CLI, SQLite persistence, and offline-capable Web Dashboard (`frontend/`).
- Four synthetic demo repositories (`demo_a_conventional`, `demo_b_weak`, `demo_c_pqc_ready`, `demo_d_remediated`).
- Frozen 40-case synthetic evaluation corpus and automated evaluation harness (`evaluation/`), plus 12 unit & integration tests (`tests/`).
- Full University OJT submission documentation pack (`docs/D01` through `docs/D12`).

### Fixed (Regression Run 2 after Baseline Run 1)
- Fixed `LEGACY_TLS_CONF_RE` in `backend/scanner/config_dep_scanner.py` using negative lookahead `(?![.\d])` so `TLSv1.3` / `TLSv1.2` no longer false-positive as `TLSv1` (`TC-34`).
- Fixed case-sensitive regex `create(?:De)?[Cc]ipheriv` in `backend/scanner/js_scanner.py` so `crypto.createCipheriv(...)` accurately extracts algorithm strings (`TC-10`, `TC-20`).
