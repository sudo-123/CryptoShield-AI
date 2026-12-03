# Deliverable D10: Experimental Evaluation Report

**Project:** CyberEDT CryptoShield AI  
**Corpus:** `evaluation/ground_truth.json` (`1.0.0-frozen`, 40 synthetic test cases)  
**Environment:** Windows 11 (`AMD64`) | Python `3.12.10` | Scanner `v1.0.0` | Ruleset `v1.0.0`

---

## 1. Experimental Design (Design Science Methodology)
Following Handbook Section 7, a 40-case synthetic test corpus (`evaluation/corpus/`) was constructed and frozen in `evaluation/ground_truth.json` across six categories prior to final scoring:
1. **Positive Cryptographic Use (12 cases):** Python & JavaScript RSA-2048, ECC P-256, ECDH, ECDSA, Ed25519, AES-GCM, SHA-256, WebCrypto ECDSA.
2. **Weak / Deprecated Cases (9 cases):** RSA-1024, PKCS#1 v1.5 padding, ECC SECP192R1, DES, AES-ECB, SHA-1, JS MD5, JS 3DES, Legacy TLSv1/1.1 config.
3. **PQC Cases (5 cases):** Python & JavaScript ML-KEM-768, ML-DSA-65, SLH-DSA.
4. **Negative False-Positive Traps (8 cases):** Comments, docstrings, variable names (`rsa_label`, `aes_banner`), UI strings without crypto imports, safe `os.getenv()` secret lookup, prompt-injection comment, clean `TLSv1.3` config.
5. **Ambiguous / Limitation Cases (3 cases):** Dynamic `importlib.import_module()`, dynamic JS `createCipheriv(algoName)`, and runtime string concatenation (`"sha" + "1"` in `hashlib.new()`).
6. **Secret Hygiene Cases (3 cases):** Synthetic hardcoded `private_key`, JS `sk_test_` token, and synthetic PEM private key header.

Total ground-truth positives: **32** | Total ground-truth negatives: **8** ($N = 40$).

---

## 2. Measured Results: Baseline Run 1 vs. Regression Run 2 (H1)

During the initial baseline run (`evaluation/results/baseline_run1_summary.json`), two genuine scanner defects were uncovered:
1. `TC-34` (`ssl_protocols TLSv1.3;`): `LEGACY_TLS_CONF_RE` matched `TLSv1` as a prefix of `TLSv1.3` (1 False Positive).
2. `TC-10` & `TC-20` (`crypto.createCipheriv(...)`): case-sensitive regex `create(?:De)?cipheriv` failed to match capital `C` in `createCipheriv` (2 False Negatives).

The baseline snapshot was preserved, both defects were fixed in `backend/scanner/config_dep_scanner.py` and `backend/scanner/js_scanner.py`, and Regression Run 2 was executed via `python -m evaluation.run_evaluation`:

| System / Run | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Inventory Completeness |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **CryptoShield Baseline Run 1** | 29 | 1 | 3 | 7 | **96.7%** (29/30) | **90.6%** (29/32) | **93.6%** | **12.5%** (1/8) | **90.6%** (29/32) |
| **CryptoShield Regression Run 2** | **31** | **0** | **1** | **8** | **100.0%** (31/31) | **96.9%** (31/32) | **98.4%** | **0.0%** (0/8) | **96.9%** (31/32) |
| **Regex-Only Baseline (H1)** | 22 | 6 | 10 | 2 | **78.6%** (22/28) | **68.8%** (22/32) | **73.3%** | **75.0%** (6/8) | n/a |

- **Elapsed Scan Time (Regression Run 2):** `16.44 ms` across all 40 corpus files.
- **Hypothesis H1 Conclusion:** **Supported** on the defined synthetic corpus. Layered AST + syntax-aware analysis improved precision from `78.6%` to `100.0%` and eliminated comment/docstring/variable-name false positives (reducing FPR from `75.0%` to `0.0%`).

---

## 3. Honest Analysis of Remaining False Negative (`TC-37`)
- **Case:** `TC-37` (`evaluation/corpus/tc37_lim_py_constructed_alg.py`)
  ```python
  alg = "sha" + "1"
  return hashlib.new(alg, data).hexdigest()
  ```
- **Expected Rule:** `RULE-HASH-SHA1-001` | **Observed Rule:** `RULE-UNVERIFIED-001` (`confidence="unverified"`).
- **Explanation:** Because CryptoShield AI performs lightweight intra-procedural constant resolution without full symbolic string-concatenation evaluation, it could not statically resolve `"sha" + "1"` to `"sha1"`. Crucially, instead of silently dropping the call or guessing, it flagged `RULE-UNVERIFIED-001` for manual inspection.

---

## 4. Context-Aware Priority Model Experiment (H3)
Testing `RSA-2048` (`C = 0.0`, `Q = 85.0`) under two different business contexts using `R = 0.25C + 0.25Q + 0.20D + 0.15L + 0.15E`:
- **Production Long-Lived Sensitive System** (`D=95, L=95, E=90`): $R = 68.0$ (**High** priority band).
- **Ephemeral Test Environment** (`D=10, L=10, E=15`): $R = 27.0$ (**Moderate** priority band).
- **Score Delta:** **41.0 points**. When context (`D, L, E`) is omitted, the model outputs `Unknown / Insufficient evidence` rather than fabricating context scores.
- **Hypothesis H3 Conclusion:** **Supported**—contextual scoring meaningfully separates urgency for identical cryptographic algorithms.

---

## 5. Grounded AI Guardrail Verification (H4)
- **Explanations Evaluated:** `38` generated explanations on the frozen corpus.
- **Guardrail Pass Rate:** **38/38 (100.0%)** verified for: (a) exact Finding ID citation, (b) valid Reference ID citation (`NIST-IR-8547`, `NIST-FIPS-203/204/205`, `OWASP-CRYPTO-STORAGE`, etc.), (c) absence of banned misstatements (e.g., claiming ML-KEM replaces AES or RSA-2048 is broken by AI), and (d) prompt-injection resilience on `TC-33` and `demo_b_weak`.

---

## 6. Scope Caveats
All metrics apply strictly to the 40-case synthetic corpus and supported Python, JavaScript, and configuration patterns. A clean scan does not prove an application is secure or fully inventoried in production.
