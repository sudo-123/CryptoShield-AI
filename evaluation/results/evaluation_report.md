# CryptoShield AI — Experimental Evaluation Results

- **Corpus:** 1.0.0-frozen (40 synthetic cases)
- **Scanner / Ruleset:** v1.0.0 / v1.0.0
- **Environment:** Windows 11 | Python 3.12.10
- **Elapsed Scan Time:** 16.44 ms across 40 files

## Detection Metrics (CryptoShield Layered vs. Regex Baseline — H1)

| System | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Inventory Completeness |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CryptoShield (AST + Syntax) | 31 | 0 | 1 | 8 | 100.0% (31/31) | 96.9% (31/32) | 98.4% | 0.0% (0/8) | 96.9% (31/32) |
| Regex-Only Baseline | 22 | 6 | 10 | 2 | 78.6% (22/28) | 68.8% (22/32) | 73.3% | 75.0% (6/8) | n/a |

## AI Grounding Verification (H4)
- Guardrail-verified explanations: 38/38 (100.0%)

## Context-Aware Priority Comparison (H3)
- Algorithm: RSA-2048 (Q=85.0)
- High-Sensitivity Long-Lived Context: R=68.0 (High)
- Ephemeral Test Environment Context: R=27.0 (Moderate)

## False Negatives / Limitations Observed
- **TC-37** (`tc37_lim_py_constructed_alg.py`): Expected `RULE-HASH-SHA1-001`, observed `['RULE-UNVERIFIED-001']` — Genuine static limitation: string concatenation 'sha'+'1' cannot be resolved to SHA-1 statically