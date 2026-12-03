"""Command-line interface for CyberEDT CryptoShield AI."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from backend.api.server import run_server
from backend.db import DEFAULT_DB_PATH, Database
from backend.models import ScanContext
from backend.reports.html_report import render_html_report
from backend.reports.pdf_report import render_pdf_report
from backend.rules.catalog import export_rules_json
from backend.scanner.engine import compare_before_after_scans, run_full_scan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cryptoshield",
        description="CyberEDT CryptoShield AI — Read-Only Cryptographic Security & PQC Readiness CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Run a read-only scan on a local authorised directory.")
    p_scan.add_argument("target", help="Path to local authorised project folder.")
    p_scan.add_argument("--name", default=None, help="Optional project display name.")
    p_scan.add_argument("--sensitivity", type=float, default=None, help="Data sensitivity D (0-100).")
    p_scan.add_argument("--lifetime", type=float, default=None, help="Confidentiality lifetime L (0-100).")
    p_scan.add_argument("--exposure", type=float, default=None, help="Exposure/dependency criticality E (0-100).")
    p_scan.add_argument("--no-ai", action="store_true", help="Skip AI explanation generation.")
    p_scan.add_argument("--ollama", action="store_true", help="Attempt local Ollama LLM explanation.")
    p_scan.add_argument("--ollama-model", default="llama3.2", help="Local Ollama model name.")
    p_scan.add_argument("--cbom-out", default=None, help="Write CycloneDX-compatible CBOM JSON to path.")
    p_scan.add_argument("--report-html", default=None, help="Write HTML report to path.")
    p_scan.add_argument("--report-pdf", default=None, help="Write PDF report to path.")
    p_scan.add_argument("--report-json", default=None, help="Write full JSON output to path.")
    p_scan.add_argument("--db", default=str(DEFAULT_DB_PATH), help="SQLite DB path.")

    # verify-remediation
    p_ver = sub.add_parser("verify-remediation", help="Compare before/after directories to verify fixes.")
    p_ver.add_argument("before", help="Path to baseline (before) directory.")
    p_ver.add_argument("after", help="Path to remediated (after) directory.")

    # export-rules
    p_rules = sub.add_parser("export-rules", help="Export versioned rule catalog JSON.")
    p_rules.add_argument("out", help="Output JSON path.")

    # serve
    p_serve = sub.add_parser("serve", help="Start the local dashboard and REST API.")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1).")
    p_serve.add_argument("--port", type=int, default=8000, help="Port (default 8000).")
    p_serve.add_argument("--db", default=str(DEFAULT_DB_PATH), help="SQLite DB path.")

    args = parser.parse_args(argv)

    if args.command == "scan":
        ctx = ScanContext(
            data_sensitivity=args.sensitivity,
            confidentiality_lifetime=args.lifetime,
            exposure_criticality=args.exposure,
        )
        scan, cbom_doc = run_full_scan(
            args.target,
            context=ctx,
            project_name=args.name,
            include_ai_explanations=not args.no_ai,
            use_ollama=args.ollama,
            ollama_model=args.ollama_model,
        )
        db = Database(args.db)
        db.save_scan(scan, cbom_doc=cbom_doc)
        scan_dict = scan.to_dict()
        scan_dict["cbom"] = cbom_doc

        if args.cbom_out:
            Path(args.cbom_out).write_text(json.dumps(cbom_doc, indent=2), encoding="utf-8")
        if args.report_html:
            Path(args.report_html).write_text(render_html_report(scan_dict), encoding="utf-8")
        if args.report_pdf:
            Path(args.report_pdf).write_bytes(render_pdf_report(scan_dict))
        if args.report_json:
            Path(args.report_json).write_text(json.dumps(scan_dict, indent=2), encoding="utf-8")

        s = scan.summary_counts()
        print(f"Scan complete: {scan.project_name} ({scan.scan_id}) in {scan.elapsed_ms} ms")
        print(
            f"Files scanned: {scan.files_scanned} | Assets: {s['assets_found']} | "
            f"Quantum-Vulnerable: {s['quantum_vulnerable']} | Weak Configs: {s['conventional_weaknesses']} | "
            f"Secret Hygiene: {s['secret_hygiene']} | PQC Detected: {s['pqc_detected']} | Unverified: {s['unverified']}"
        )
        return 0

    if args.command == "verify-remediation":
        diff = compare_before_after_scans(args.before, args.after)
        print(json.dumps(diff, indent=2))
        return 0

    if args.command == "export-rules":
        export_rules_json(args.out)
        print(f"Exported rules to {args.out}")
        return 0

    if args.command == "serve":
        run_server(host=args.host, port=args.port, db_path=args.db)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
