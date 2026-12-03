"""Integration tests for Demo A/B/C/D, SQLite persistence, CLI, and HTTP API."""

import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen

from backend.api.server import create_app_handler
from backend.cli import main as cli_main
from backend.db import Database
from backend.models import ScanContext
from backend.scanner.engine import compare_before_after_scans, run_full_scan

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SAMPLES_DIR = REPO_ROOT / "samples" / "synthetic-projects"


def test_demo_a_b_c_scans_and_before_after_verification():
    # Demo A: conventional RSA-2048/ECDSA/ECDH/AES-GCM/SHA-256 -> 0 conventional weaknesses
    scan_a, _ = run_full_scan(SAMPLES_DIR / "demo_a_conventional")
    sum_a = scan_a.summary_counts()
    assert sum_a["conventional_weaknesses"] == 0
    assert sum_a["quantum_vulnerable"] >= 4

    # Demo B: weak RSA-1024, DES, ECB, SHA-1, MD5, TLSv1, synthetic secret (redacted!)
    scan_b, _ = run_full_scan(SAMPLES_DIR / "demo_b_weak")
    sum_b = scan_b.summary_counts()
    assert sum_b["conventional_weaknesses"] >= 5
    assert sum_b["secret_hygiene"] >= 2
    serialized_b = json.dumps(scan_b.to_dict())
    assert "CYBEREDT_SYNTHETIC_DEMO_998877" not in serialized_b
    assert "NOT_A_REAL_KEY_VALUE_123456" not in serialized_b

    # Demo C: PQC ML-KEM / ML-DSA / SLH-DSA
    scan_c, _ = run_full_scan(SAMPLES_DIR / "demo_c_pqc_ready")
    sum_c = scan_c.summary_counts()
    assert sum_c["pqc_detected"] >= 4

    # Before/After verification (Demo B -> Demo D)
    diff = compare_before_after_scans(SAMPLES_DIR / "demo_b_weak", SAMPLES_DIR / "demo_d_remediated")
    assert diff["delta"]["conventional_weaknesses"] < 0
    assert diff["delta"]["secret_hygiene"] < 0
    assert diff["delta"]["pqc_detected"] > 0


def test_cli_scan_and_api_roundtrip(tmp_path):
    db_file = tmp_path / "test.db"
    cbom_out = tmp_path / "cbom.json"
    pdf_out = tmp_path / "report.pdf"
    html_out = tmp_path / "report.html"

    rc = cli_main(
        [
            "scan",
            str(SAMPLES_DIR / "demo_a_conventional"),
            "--sensitivity",
            "85",
            "--lifetime",
            "90",
            "--exposure",
            "75",
            "--cbom-out",
            str(cbom_out),
            "--report-pdf",
            str(pdf_out),
            "--report-html",
            str(html_out),
            "--db",
            str(db_file),
        ]
    )
    assert rc == 0
    assert cbom_out.exists()
    assert pdf_out.read_bytes().startswith(b"%PDF-1.4")
    assert "CryptoShield AI" in html_out.read_text(encoding="utf-8")

    # Spin up API handler briefly on ephemeral port
    db = Database(db_file)
    handler = create_app_handler(db)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        with urlopen(f"http://127.0.0.1:{port}/api/health", timeout=5) as resp:
            assert resp.status == 200
            health = json.loads(resp.read().decode("utf-8"))
            assert health["mode"] == "local_read_only"

        with urlopen(f"http://127.0.0.1:{port}/api/scans", timeout=5) as resp:
            scans = json.loads(resp.read().decode("utf-8"))["scans"]
            assert len(scans) == 1
            sid = scans[0]["scan_id"]

        with urlopen(f"http://127.0.0.1:{port}/api/scans/{sid}/cbom", timeout=5) as resp:
            cbom = json.loads(resp.read().decode("utf-8"))
            assert cbom["bomFormat"] == "CycloneDX"

        req = Request(
            f"http://127.0.0.1:{port}/api/scans",
            data=json.dumps({"path": str(SAMPLES_DIR / "demo_c_pqc_ready")}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(req, timeout=5) as resp:
            assert resp.status == 201
            created = json.loads(resp.read().decode("utf-8"))
            assert created["summary"]["pqc_detected"] >= 4
    finally:
        server.shutdown()
        server.server_close()
