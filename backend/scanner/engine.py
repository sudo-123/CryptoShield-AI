"""Full end-to-end CryptoShield AI scan orchestrator and before/after remediation verifier."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.ai.explainer import explain_findings
from backend.ai.migration_planner import build_migration_plan
from backend.cbom.generator import generate_cbom
from backend.models import ScanContext, ScanResult
from backend.risk.scorer import assess_assets
from backend.scanner.core_scanner import scan_directory_core


def run_full_scan(
    target_dir: str | Path,
    context: ScanContext | None = None,
    project_name: str | None = None,
    include_ai_explanations: bool = True,
    use_ollama: bool = False,
    ollama_model: str = "llama3.2",
) -> tuple[ScanResult, dict[str, Any]]:
    """Run complete deterministic scan + risk scoring + CBOM + optional grounded AI + migration plan."""
    scan = scan_directory_core(target_dir, context=context, project_name=project_name)
    scan.assessments = assess_assets(scan.assets, scan.findings, scan.context)
    if include_ai_explanations:
        scan.explanations = explain_findings(
            scan.findings,
            scan.assets,
            use_ollama=use_ollama,
            ollama_model=ollama_model,
        )
    scan.migration_plan = build_migration_plan(scan.assets, scan.findings)
    cbom_doc = generate_cbom(scan)
    return scan, cbom_doc


def compare_before_after_scans(
    before_dir: str | Path,
    after_dir: str | Path,
    context: ScanContext | None = None,
) -> dict[str, Any]:
    """Compare baseline vs. remediated repository scans (stretch goal Sec 4.2)."""
    before_scan, _ = run_full_scan(before_dir, context=context, include_ai_explanations=False)
    after_scan, _ = run_full_scan(after_dir, context=context, include_ai_explanations=False)

    b_sum = before_scan.summary_counts()
    a_sum = after_scan.summary_counts()

    before_rules = {(f.rule_id, f.evidence.api if f.evidence else f.asset_id) for f in before_scan.findings}
    after_rules = {(f.rule_id, f.evidence.api if f.evidence else f.asset_id) for f in after_scan.findings}

    resolved = sorted([f"{r} ({api})" for r, api in before_rules - after_rules])
    newly_introduced = sorted([f"{r} ({api})" for r, api in after_rules - before_rules])

    return {
        "before_project": before_scan.project_name,
        "after_project": after_scan.project_name,
        "before_summary": b_sum,
        "after_summary": a_sum,
        "delta": {
            "conventional_weaknesses": a_sum["conventional_weaknesses"] - b_sum["conventional_weaknesses"],
            "quantum_vulnerable": a_sum["quantum_vulnerable"] - b_sum["quantum_vulnerable"],
            "secret_hygiene": a_sum["secret_hygiene"] - b_sum["secret_hygiene"],
            "pqc_detected": a_sum["pqc_detected"] - b_sum["pqc_detected"],
        },
        "resolved_findings": resolved,
        "newly_introduced_findings": newly_introduced,
        "verification_note": (
            "Before/after comparison verifies static pattern changes within supported scope; "
            "functional correctness and interoperability require dedicated test execution."
        ),
    }
