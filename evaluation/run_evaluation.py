"""Reproducible experimental evaluation harness (Handbook Section 7).

Evaluates:
1. CryptoShield Layered Scanner (AST + Syntax + Config/Secret) against frozen ground truth.
2. Regex-only baseline on the exact same 40-case corpus (Hypothesis H1).
3. Context-aware Risk Model vs. Algorithm-only baseline (Hypothesis H3).
4. Grounded AI explanation citation & guardrail pass rate (Hypothesis H4).
"""

from __future__ import annotations

import json
import platform
import sys
from pathlib import Path
from typing import Any

from backend import __ruleset_version__, __scanner_version__
from backend.ai.guardrails import validate_ai_output
from backend.ai.references import REFERENCE_LIBRARY
from backend.models import ScanContext
from backend.risk.scorer import compare_algorithm_only_vs_context
from backend.scanner.engine import run_full_scan
from backend.scanner.regex_baseline import scan_with_regex_baseline

EVAL_DIR = Path(__file__).resolve().parent
CORPUS_DIR = EVAL_DIR / "corpus"
GROUND_TRUTH_PATH = EVAL_DIR / "ground_truth.json"
RESULTS_DIR = EVAL_DIR / "results"


def _compute_metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
    }


def run_evaluation() -> dict[str, Any]:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    gt = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    cases: list[dict[str, Any]] = gt["cases"]

    ctx = ScanContext(data_sensitivity=80.0, confidentiality_lifetime=85.0, exposure_criticality=75.0)
    scan, _ = run_full_scan(CORPUS_DIR, context=ctx, project_name="frozen-eval-corpus", include_ai_explanations=True)

    # Index CryptoShield findings by file_alias
    findings_by_file: dict[str, list[str]] = {}
    for f in scan.findings:
        if f.evidence:
            findings_by_file.setdefault(f.evidence.file_alias, []).append(f.rule_id)

    cs_tp = cs_fp = cs_fn = cs_tn = 0
    rb_tp = rb_fp = rb_fn = rb_tn = 0
    expected_positive_total = 0
    assets_detected_for_positives = 0

    case_details: list[dict[str, Any]] = []
    fp_examples: list[dict[str, Any]] = []
    fn_examples: list[dict[str, Any]] = []

    for c in cases:
        fname = c["file"]
        expected_pos = bool(c["expected_positive"])
        expected_rule = c["expected_rule"]
        detected_rules = findings_by_file.get(fname, [])

        # CryptoShield outcome
        if expected_pos:
            expected_positive_total += 1
            if expected_rule in detected_rules:
                cs_tp += 1
                assets_detected_for_positives += 1
                cs_outcome = "TP"
            else:
                cs_fn += 1
                cs_outcome = "FN"
                fn_examples.append(
                    {
                        "test_id": c["test_id"],
                        "file": fname,
                        "expected_rule": expected_rule,
                        "observed_rules": detected_rules,
                        "notes": c["notes"],
                    }
                )
        else:
            if len(detected_rules) == 0:
                cs_tn += 1
                cs_outcome = "TN"
            else:
                cs_fp += 1
                cs_outcome = "FP"
                fp_examples.append(
                    {
                        "test_id": c["test_id"],
                        "file": fname,
                        "observed_rules": detected_rules,
                        "notes": c["notes"],
                    }
                )

        # Regex baseline outcome
        raw_text = (CORPUS_DIR / fname).read_text(encoding="utf-8", errors="replace")
        rb_matches = scan_with_regex_baseline(fname, raw_text)
        if expected_pos:
            if len(rb_matches) > 0:
                rb_tp += 1
                rb_outcome = "TP"
            else:
                rb_fn += 1
                rb_outcome = "FN"
        else:
            if len(rb_matches) == 0:
                rb_tn += 1
                rb_outcome = "TN"
            else:
                rb_fp += 1
                rb_outcome = "FP"

        case_details.append(
            {
                "test_id": c["test_id"],
                "file": fname,
                "group": c["group"],
                "expected_positive": expected_pos,
                "expected_rule": expected_rule,
                "cryptoshield_observed_rules": detected_rules,
                "cryptoshield_outcome": cs_outcome,
                "regex_baseline_matches": [m.algorithm_label for m in rb_matches],
                "regex_baseline_outcome": rb_outcome,
            }
        )

    cs_metrics = _compute_metrics(cs_tp, cs_fp, cs_fn, cs_tn)
    cs_metrics["inventory_completeness"] = round(
        assets_detected_for_positives / expected_positive_total if expected_positive_total else 0.0, 4
    )
    rb_metrics = _compute_metrics(rb_tp, rb_fp, rb_fn, rb_tn)

    # AI grounding check across all generated explanations
    valid_refs = set(REFERENCE_LIBRARY.keys())
    ai_total = len(scan.explanations)
    ai_valid = 0
    for exp in scan.explanations:
        ok, _ = validate_ai_output(
            f"{exp.summary} {exp.quantum_context}",
            exp.cited_finding_ids,
            exp.finding_id,
            exp.cited_reference_ids,
            valid_refs,
        )
        if ok:
            ai_valid += 1

    # Context-aware priority experiment (H3)
    h3_experiment = compare_algorithm_only_vs_context(
        "RSA-2048",
        c_score=0.0,
        q_score=85.0,
        high_ctx=ScanContext(data_sensitivity=95.0, confidentiality_lifetime=95.0, exposure_criticality=90.0),
        low_ctx=ScanContext(data_sensitivity=10.0, confidentiality_lifetime=10.0, exposure_criticality=15.0),
    )

    summary = {
        "corpus_version": gt["corpus_version"],
        "corpus_size": len(cases),
        "scanner_version": __scanner_version__,
        "ruleset_version": __ruleset_version__,
        "scan_elapsed_ms": scan.elapsed_ms,
        "environment": {
            "os": f"{platform.system()} {platform.release()}",
            "python_version": sys.version.split()[0],
            "machine": platform.machine(),
        },
        "cryptoshield_metrics": cs_metrics,
        "regex_baseline_metrics": rb_metrics,
        "ai_grounding_check": {
            "explanations_evaluated": ai_total,
            "guardrail_passed_count": ai_valid,
            "pass_rate": round(ai_valid / ai_total if ai_total else 0.0, 4),
        },
        "h3_context_experiment": h3_experiment,
        "false_positive_examples": fp_examples,
        "false_negative_examples": fn_examples,
        "cases": case_details,
    }

    (RESULTS_DIR / "evaluation_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    # Also write readable Markdown summary
    md_lines = [
        "# CryptoShield AI — Experimental Evaluation Results",
        "",
        f"- **Corpus:** {gt['corpus_version']} ({len(cases)} synthetic cases)",
        f"- **Scanner / Ruleset:** v{__scanner_version__} / v{__ruleset_version__}",
        f"- **Environment:** {summary['environment']['os']} | Python {summary['environment']['python_version']}",
        f"- **Elapsed Scan Time:** {scan.elapsed_ms} ms across {scan.files_scanned} files",
        "",
        "## Detection Metrics (CryptoShield Layered vs. Regex Baseline — H1)",
        "",
        "| System | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Inventory Completeness |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        f"| CryptoShield (AST + Syntax) | {cs_tp} | {cs_fp} | {cs_fn} | {cs_tn} | {cs_metrics['precision']*100:.1f}% ({cs_tp}/{cs_tp+cs_fp}) | {cs_metrics['recall']*100:.1f}% ({cs_tp}/{cs_tp+cs_fn}) | {cs_metrics['f1']*100:.1f}% | {cs_metrics['fpr']*100:.1f}% ({cs_fp}/{cs_fp+cs_tn}) | {cs_metrics['inventory_completeness']*100:.1f}% ({assets_detected_for_positives}/{expected_positive_total}) |",
        f"| Regex-Only Baseline | {rb_tp} | {rb_fp} | {rb_fn} | {rb_tn} | {rb_metrics['precision']*100:.1f}% ({rb_tp}/{rb_tp+rb_fp}) | {rb_metrics['recall']*100:.1f}% ({rb_tp}/{rb_tp+rb_fn}) | {rb_metrics['f1']*100:.1f}% | {rb_metrics['fpr']*100:.1f}% ({rb_fp}/{rb_fp+rb_tn}) | n/a |",
        "",
        "## AI Grounding Verification (H4)",
        f"- Guardrail-verified explanations: {ai_valid}/{ai_total} ({summary['ai_grounding_check']['pass_rate']*100:.1f}%)",
        "",
        "## Context-Aware Priority Comparison (H3)",
        f"- Algorithm: {h3_experiment['algorithm']} (Q={h3_experiment['algorithm_only_q']})",
        f"- High-Sensitivity Long-Lived Context: R={h3_experiment['high_sensitivity_long_lived_score']} ({h3_experiment['high_sensitivity_band']})",
        f"- Ephemeral Test Environment Context: R={h3_experiment['ephemeral_test_env_score']} ({h3_experiment['ephemeral_test_env_band']})",
        "",
        "## False Negatives / Limitations Observed",
    ]
    if fn_examples:
        for ex in fn_examples:
            md_lines.append(
                f"- **{ex['test_id']}** (`{ex['file']}`): Expected `{ex['expected_rule']}`, observed `{ex['observed_rules']}` — {ex['notes']}"
            )
    else:
        md_lines.append("- None observed in frozen corpus.")

    (RESULTS_DIR / "evaluation_report.md").write_text("\n".join(md_lines), encoding="utf-8")
    return summary


if __name__ == "__main__":
    res = run_evaluation()
    print(json.dumps({
        "corpus_size": res["corpus_size"],
        "scan_elapsed_ms": res["scan_elapsed_ms"],
        "cryptoshield_metrics": res["cryptoshield_metrics"],
        "regex_baseline_metrics": res["regex_baseline_metrics"],
        "ai_grounding_check": res["ai_grounding_check"],
        "false_negative_examples": res["false_negative_examples"],
    }, indent=2))
