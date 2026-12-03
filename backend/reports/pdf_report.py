"""Pure-Python multi-page PDF 1.4 report exporter (zero external binary dependencies)."""

from __future__ import annotations

import textwrap
from typing import Any


def _escape_pdf_text(text: str) -> str:
    # Keep printable ASCII to ensure clean rendering with Type1 Helvetica
    ascii_text = text.encode("ascii", errors="replace").decode("ascii")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render_pdf_report(scan_dict: dict[str, Any]) -> bytes:
    """Generate a valid multi-page PDF 1.4 assessment report from a ScanResult dict."""
    lines: list[tuple[str, int, bool]] = []  # (text, font_size, is_bold)

    def add_heading(txt: str) -> None:
        lines.append(("", 8, False))
        lines.append((txt, 13, True))
        lines.append(("-" * 88, 9, False))

    def add_wrapped(txt: str, size: int = 9, bold: bool = False, width: int = 94) -> None:
        for para in txt.splitlines() or [""]:
            wrapped = textwrap.wrap(para, width=width) or [""]
            for w in wrapped:
                lines.append((w, size, bold))

    lines.append(("CYBEREDT CRYPTOSHIELD AI - ASSESSMENT & PQC READINESS REPORT", 14, True))
    lines.append((
        f"Project: {scan_dict['project_name']} | Scan ID: {scan_dict['scan_id']} | Date: {scan_dict['timestamp']}",
        9,
        False,
    ))
    lines.append((
        f"Scanner v{scan_dict['scanner_version']} | Ruleset v{scan_dict['ruleset_version']} | "
        f"Files Scanned: {scan_dict['files_scanned']} | Elapsed: {scan_dict['elapsed_ms']} ms",
        9,
        False,
    ))
    add_wrapped(
        "NOTICE: Read-only static security assessment prototype. Does not crack RSA, execute scanned code, "
        "or certify compliance. Human review required.",
        size=8,
        bold=True,
    )

    s = scan_dict["summary"]
    add_heading("1. EXECUTIVE SUMMARY")
    add_wrapped(
        f"Assets Found: {s['assets_found']} | Quantum-Vulnerable Findings: {s['quantum_vulnerable']} | "
        f"Conventional Weaknesses: {s['conventional_weaknesses']} | Secret Hygiene: {s['secret_hygiene']} | "
        f"PQC Detected: {s['pqc_detected']} | Unverified: {s['unverified']}",
        size=10,
        bold=True,
    )

    add_heading("2. CRYPTOGRAPHIC INVENTORY")
    for a in scan_dict.get("assets", []):
        add_wrapped(
            f"[{a['asset_id']}] {a['algorithm']} ({a['family']}) | Purpose: {a['purpose']} | "
            f"Lib: {a['library']} | Quantum: {a['quantum_status']} | Loc: {a['file_alias']}:{a['line']} | Conf: {a['confidence']}",
            size=9,
        )

    add_heading("3. FINDINGS (CONVENTIONAL WEAKNESS VS. QUANTUM EXPOSURE)")
    for f in scan_dict.get("findings", []):
        ev = f.get("evidence") or {}
        loc = f"{ev.get('file_alias', 'n/a')}:{ev.get('line', 0)}"
        add_wrapped(
            f"[{f['finding_id']} | {f['rule_id']}] ({f['category']} / {f['severity']}) {f['title']}",
            size=9,
            bold=True,
        )
        add_wrapped(f"  Evidence: {ev.get('api', 'n/a')} at {loc} | Snippet: {ev.get('snippet_redacted', '')}", size=8)
        add_wrapped(f"  Rationale: {f['rationale']}", size=8)
        add_wrapped(f"  Limitation: {f['limitation']}", size=8)

    add_heading("4. TRANSPARENT EXPERIMENTAL RISK PRIORITY (R = 0.25C + 0.25Q + 0.20D + 0.15L + 0.15E)")
    for r in scan_dict.get("assessments", []):
        add_wrapped(
            f"[{r['assessment_id']}] {r['algorithm']} ({r['asset_id']}) -> C={r['conventional_weakness_c']}, "
            f"Q={r['quantum_exposure_q']}, D={r['data_sensitivity_d']}, L={r['confidentiality_lifetime_l']}, "
            f"E={r['exposure_criticality_e']} | R={r['total_score']} | Band: {r['priority_band']}",
            size=8,
        )

    if scan_dict.get("explanations"):
        add_heading("5. EVIDENCE-GROUNDED AI EXPLANATIONS")
        for e in scan_dict["explanations"]:
            add_wrapped(
                f"[{e['finding_id']}] (Provider: {e['provider']}, Refs: {', '.join(e['cited_reference_ids'])}) {e['summary']}",
                size=8,
            )
            add_wrapped(f"  Guidance: {e['quantum_context']}", size=8)

    add_heading("6. STAGED PQC MIGRATION ROADMAP")
    for m in scan_dict.get("migration_plan", []):
        add_wrapped(f"[{m['plan_id']}] {m['stage']}: {m['recommendation']}", size=8, bold=True)
        add_wrapped(f"  Standards: {', '.join(m['target_standards'])}", size=8)

    add_heading("7. DOCUMENTED LIMITATIONS")
    for lim in scan_dict.get("limitations", []):
        add_wrapped(f"- {lim}", size=8)

    # Paginate into A4 pages (595 x 842 pt)
    pages_cmds: list[str] = []
    y = 800
    current_cmds: list[str] = []
    for txt, size, is_bold in lines:
        step = size + 4
        if y - step < 48:
            pages_cmds.append("\n".join(current_cmds))
            current_cmds = []
            y = 800
        font_key = "/F2" if is_bold else "/F1"
        escaped = _escape_pdf_text(txt)
        current_cmds.append(f"BT {font_key} {size} Tf 42 {y} Td ({escaped}) Tj ET")
        y -= step
    if current_cmds:
        pages_cmds.append("\n".join(current_cmds))

    # Build PDF objects
    objects: list[bytes] = []

    def add_obj(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    # 1: Catalog, 2: Pages placeholder, 3: F1 Helvetica, 4: F2 Helvetica-Bold
    add_obj(b"<< /Type /Catalog /Pages 2 0 R >>")
    add_obj(b"<< /Type /Pages /Kids [] /Count 0 >>")  # updated after pages built
    f1_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    f2_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

    page_ids: list[int] = []
    for stream_text in pages_cmds:
        stream_bytes = stream_text.encode("latin-1", errors="replace")
        content_id = add_obj(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream"
        )
        page_id = add_obj(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 {f1_id} 0 R /F2 {f2_id} 0 R >> >> "
            f"/Contents {content_id} 0 R >>".encode("ascii")
        )
        page_ids.append(page_id)

    kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[1] = f"<< /Type /Pages /Kids [{kids_str}] /Count {len(page_ids)} >>".encode("ascii")

    # Assemble PDF with xref table
    buf = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for idx, obj in enumerate(objects, start=1):
        offsets.append(len(buf))
        buf.extend(f"{idx} 0 obj\n".encode("ascii"))
        buf.extend(obj)
        buf.extend(b"\nendobj\n")

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    buf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(buf)
