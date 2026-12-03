"""Local-first HTTP REST API & static dashboard server for CryptoShield AI."""

from __future__ import annotations

import json
import mimetypes
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from backend import __ruleset_version__, __scanner_version__
from backend.db import DEFAULT_DB_PATH, Database
from backend.models import ScanContext
from backend.reports.html_report import render_html_report
from backend.reports.pdf_report import render_pdf_report
from backend.scanner.engine import compare_before_after_scans, run_full_scan

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FRONTEND_DIR = REPO_ROOT / "frontend"
SAMPLES_DIR = REPO_ROOT / "samples" / "synthetic-projects"
EVAL_RESULTS_PATH = REPO_ROOT / "evaluation" / "results" / "evaluation_summary.json"


def _parse_optional_float(val: Any) -> float | None:
    if val is None or val == "":
        return None
    return float(val)


def create_app_handler(db: Database, frontend_dir: Path = FRONTEND_DIR) -> type[BaseHTTPRequestHandler]:
    """Build a request handler bound to the provided Database and frontend directory."""

    class CryptoShieldHandler(BaseHTTPRequestHandler):
        server_version = f"CryptoShieldAI/{__scanner_version__}"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep server output clean during tests and demos
            return

        def _send_json(self, status: int, payload: Any) -> None:
            raw = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(self, status: int, content_type: str, data: bytes, download_name: str | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            if download_name:
                self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
            self.end_headers()
            self.wfile.write(data)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/health":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "scanner_version": __scanner_version__,
                        "ruleset_version": __ruleset_version__,
                        "mode": "local_read_only",
                    },
                )
                return

            if path == "/api/samples":
                samples = []
                if SAMPLES_DIR.exists():
                    for p in sorted(SAMPLES_DIR.iterdir()):
                        if p.is_dir():
                            samples.append({"name": p.name, "path": str(p)})
                self._send_json(HTTPStatus.OK, {"samples": samples})
                return

            if path == "/api/scans":
                self._send_json(HTTPStatus.OK, {"scans": db.list_scans()})
                return

            if path == "/api/evaluation":
                if EVAL_RESULTS_PATH.exists():
                    data = json.loads(EVAL_RESULTS_PATH.read_text(encoding="utf-8"))
                    self._send_json(HTTPStatus.OK, data)
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Evaluation report not generated yet."})
                return

            m_cbom = re.match(r"^/api/scans/([A-Za-z0-9_\-]+)/cbom$", path)
            if m_cbom:
                scan_dict = db.get_scan_dict(m_cbom.group(1))
                if not scan_dict or not scan_dict.get("cbom"):
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "CBOM not found for scan."})
                    return
                cbom_bytes = json.dumps(scan_dict["cbom"], indent=2).encode("utf-8")
                self._send_bytes(
                    HTTPStatus.OK,
                    "application/vnd.cyclonedx+json; charset=utf-8",
                    cbom_bytes,
                    download_name=f"{m_cbom.group(1)}_cbom.json",
                )
                return

            m_rep = re.match(r"^/api/scans/([A-Za-z0-9_\-]+)/report/(html|pdf|json)$", path)
            if m_rep:
                scan_id, fmt = m_rep.group(1), m_rep.group(2)
                scan_dict = db.get_scan_dict(scan_id)
                if not scan_dict:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Scan not found."})
                    return
                if fmt == "json":
                    self._send_bytes(
                        HTTPStatus.OK,
                        "application/json; charset=utf-8",
                        json.dumps(scan_dict, indent=2).encode("utf-8"),
                        download_name=f"{scan_id}_report.json",
                    )
                elif fmt == "html":
                    html_str = render_html_report(scan_dict)
                    self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", html_str.encode("utf-8"))
                elif fmt == "pdf":
                    pdf_bytes = render_pdf_report(scan_dict)
                    self._send_bytes(
                        HTTPStatus.OK,
                        "application/pdf",
                        pdf_bytes,
                        download_name=f"{scan_id}_report.pdf",
                    )
                return

            m_scan = re.match(r"^/api/scans/([A-Za-z0-9_\-]+)$", path)
            if m_scan:
                scan_dict = db.get_scan_dict(m_scan.group(1))
                if not scan_dict:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Scan not found."})
                    return
                self._send_json(HTTPStatus.OK, scan_dict)
                return

            # Static frontend files
            rel = "index.html" if path == "/" else path.lstrip("/")
            candidate = (frontend_dir / rel).resolve()
            if not str(candidate).startswith(str(frontend_dir.resolve())) or not candidate.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Resource not found."})
                return

            ctype, _ = mimetypes.guess_type(str(candidate))
            self._send_bytes(
                HTTPStatus.OK,
                ctype or "application/octet-stream",
                candidate.read_bytes(),
            )

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json_body()
            except json.JSONDecodeError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body."})
                return

            if path == "/api/scans":
                target_path = str(body.get("path", "")).strip()
                if not target_path:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'path' is required."})
                    return
                ctx = ScanContext(
                    data_sensitivity=_parse_optional_float(body.get("data_sensitivity")),
                    confidentiality_lifetime=_parse_optional_float(body.get("confidentiality_lifetime")),
                    exposure_criticality=_parse_optional_float(body.get("exposure_criticality")),
                    owner=str(body.get("owner", "Nirav / CyberEDT")),
                    notes=str(body.get("notes", "")),
                )
                try:
                    scan, cbom_doc = run_full_scan(
                        target_dir=target_path,
                        context=ctx,
                        project_name=body.get("project_name"),
                        include_ai_explanations=bool(body.get("include_ai", True)),
                        use_ollama=bool(body.get("use_ollama", False)),
                        ollama_model=str(body.get("ollama_model", "llama3.2")),
                    )
                except (FileNotFoundError, NotADirectoryError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                db.save_scan(scan, cbom_doc=cbom_doc)
                payload = scan.to_dict()
                payload["cbom"] = cbom_doc
                self._send_json(HTTPStatus.CREATED, payload)
                return

            if path == "/api/verify-remediation":
                before_p = str(body.get("before_path", "")).strip()
                after_p = str(body.get("after_path", "")).strip()
                if not before_p or not after_p:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "before_path and after_path are required."})
                    return
                try:
                    diff = compare_before_after_scans(before_p, after_p)
                except (FileNotFoundError, NotADirectoryError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, diff)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})

    return CryptoShieldHandler


def run_server(host: str = "127.0.0.1", port: int = 8000, db_path: str | Path = DEFAULT_DB_PATH) -> None:
    """Start the local CryptoShield AI HTTP server."""
    db = Database(db_path)
    handler = create_app_handler(db)
    httpd = ThreadingHTTPServer((host, port), handler)
    print(f"CyberEDT CryptoShield AI dashboard running at http://{host}:{port}")
    print("Mode: Local-first, read-only static scanning. Press Ctrl+C to stop.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down CryptoShield AI server.")
    finally:
        httpd.server_close()
