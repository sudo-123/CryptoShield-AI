"""Core read-only cryptographic discovery & classification pipeline (Sec 5.2)."""

from __future__ import annotations

import hashlib
import time
from datetime import datetime, timezone
from pathlib import Path

from backend import __reference_set_version__, __ruleset_version__, __scanner_version__
from backend.models import (
    CryptoAsset,
    DependencyRecord,
    EvidenceRecord,
    Finding,
    ScanContext,
    ScanResult,
)
from backend.rules.catalog import get_rule
from backend.scanner.config_dep_scanner import ParsedDependency, scan_manifest_or_config
from backend.scanner.intake import collect_project_files
from backend.scanner.js_scanner import scan_js_source
from backend.scanner.python_ast import RawDetection, scan_python_source


def _stable_id(prefix: str, *parts: str) -> str:
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:10]
    return f"{prefix}-{digest}"


def scan_directory_core(
    target_dir: str | Path,
    context: ScanContext | None = None,
    project_name: str | None = None,
) -> ScanResult:
    """Execute read-only static discovery and deterministic rule classification."""
    start = time.perf_counter()
    manifest = collect_project_files(target_dir)
    ctx = context or ScanContext()
    proj_name = project_name or manifest.root_alias
    proj_id = _stable_id("proj", str(manifest.root_path))
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    scan_id = _stable_id("scan", proj_id, now_iso, str(time.time_ns()))

    raw_detections: list[RawDetection] = []
    parsed_deps: list[ParsedDependency] = []

    for dfile in manifest.files:
        try:
            text = dfile.abs_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            manifest.skipped.append({"file": dfile.alias, "reason": f"read_error: {exc}"})
            continue

        if dfile.extension == ".py":
            raw_detections.extend(scan_python_source(dfile.alias, text))
        elif dfile.extension in {".js", ".mjs", ".cjs", ".ts"}:
            raw_detections.extend(scan_js_source(dfile.alias, text))
        else:
            dets, deps = scan_manifest_or_config(dfile.alias, text)
            raw_detections.extend(dets)
            parsed_deps.extend(deps)

    # Sort deterministically for FR-07 reproducibility
    raw_detections.sort(key=lambda d: (d.file_alias, d.line, d.api, d.algorithm))

    assets: list[CryptoAsset] = []
    findings: list[Finding] = []
    dependencies: list[DependencyRecord] = []

    finding_counter = 1
    asset_counter = 1

    # Track dependency-to-asset linking
    dep_by_pkg = {d.package.lower(): d for d in parsed_deps}

    for det in raw_detections:
        primary_rule = get_rule(det.rule_ids[0])
        asset_id = f"AST-{asset_counter:03d}"
        asset_counter += 1

        # Determine quantum status & PQC direction from rules (weakness rules take secondary precedence if needed)
        quantum_status = primary_rule.quantum_status
        pqc_direction = primary_rule.pqc_direction
        for rid in det.rule_ids:
            r = get_rule(rid)
            if r.category == "quantum_exposure":
                quantum_status = "vulnerable"
                pqc_direction = r.pqc_direction

        lib_ver = "unknown"
        if det.library.lower() in dep_by_pkg:
            lib_ver = dep_by_pkg[det.library.lower()].version

        asset = CryptoAsset(
            asset_id=asset_id,
            algorithm=det.algorithm,
            family=det.family,
            purpose=det.purpose,
            parameters=det.parameters,
            library=det.library,
            version=lib_ver,
            quantum_status=quantum_status,
            pqc_replacement_direction=pqc_direction,
            file_alias=det.file_alias,
            line=det.line,
            confidence=det.confidence,  # type: ignore[arg-type]
        )
        assets.append(asset)

        ev_id = f"EV-{asset_id}"
        evidence = EvidenceRecord(
            evidence_id=ev_id,
            file_alias=det.file_alias,
            line=det.line,
            column=det.column,
            api=det.api,
            snippet_redacted=det.snippet_redacted,
            snippet_hash=det.snippet_hash,
            confidence=det.confidence,  # type: ignore[arg-type]
            detection_layer=det.detection_layer,
            secrets_redacted=det.secrets_redacted,
        )

        # Emit one Finding per triggered rule so conventional weakness & quantum exposure stay strictly separate (FR-05)
        for rid in det.rule_ids:
            rule = get_rule(rid)
            f_id = f"F-{finding_counter:03d}"
            finding_counter += 1
            findings.append(
                Finding(
                    finding_id=f_id,
                    asset_id=asset_id,
                    rule_id=rule.rule_id,
                    title=rule.title,
                    category=rule.category,  # type: ignore[arg-type]
                    severity=rule.severity,  # type: ignore[arg-type]
                    confidence=det.confidence,  # type: ignore[arg-type]
                    rationale=rule.rationale,
                    limitation=rule.limitation,
                    reference_ids=list(rule.reference_ids),
                    evidence=evidence,
                    unverified_reason=det.unverified_reason,
                )
            )

        if det.library.lower() in dep_by_pkg:
            pdep = dep_by_pkg[det.library.lower()]
            dependencies.append(
                DependencyRecord(
                    dependency_id=f"DEP-{len(dependencies) + 1:03d}",
                    asset_id=asset_id,
                    package=pdep.package,
                    version=pdep.version,
                    relationship="direct_manifest",
                    source_file=pdep.source_file,
                    pqc_support_status=pdep.pqc_support_status,
                )
            )

    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)

    limitations = [
        "Static analysis covers supported Python AST, JavaScript syntax, and manifest/config patterns only; it does not execute scanned code.",
        "Dynamic imports, reflection, runtime-computed algorithm names, and opaque wrappers are marked 'unverified' rather than guessed.",
        "A clean scan does not prove an application is secure, PQC-ready, or compliant with regulatory standards.",
        "TLS certificate/endpoint probing is outside the read-only local source scan unless explicitly evaluated separately.",
    ]

    return ScanResult(
        scan_id=scan_id,
        project_id=proj_id,
        project_name=proj_name,
        project_path_alias=manifest.root_alias,
        timestamp=now_iso,
        scanner_version=__scanner_version__,
        ruleset_version=__ruleset_version__,
        reference_set_version=__reference_set_version__,
        elapsed_ms=elapsed_ms,
        files_scanned=len(manifest.files),
        files_skipped=len(manifest.skipped),
        skipped_reasons=manifest.skipped,
        context=ctx,
        assets=assets,
        findings=findings,
        dependencies=dependencies,
        limitations=limitations,
    )
