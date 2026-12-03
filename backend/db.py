"""SQLite persistence layer matching Handbook Section 5.4 entities.

Important security rule: Never store private keys, raw tokens, or secret key material.
Only redacted snippet previews and SHA-256 hashes are persisted.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from backend.models import ScanResult

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "cryptoshield.db"


class Database:
    """Lightweight local-first SQLite repository for CryptoShield AI."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS Project (
                    project_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    path_alias TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS Scan (
                    scan_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    scanner_version TEXT NOT NULL,
                    rule_set_version TEXT NOT NULL,
                    reference_set_version TEXT NOT NULL,
                    elapsed_ms REAL NOT NULL,
                    files_scanned INTEGER NOT NULL,
                    files_skipped INTEGER NOT NULL,
                    context_json TEXT NOT NULL,
                    limitations_json TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    FOREIGN KEY (project_id) REFERENCES Project(project_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS CryptoAsset (
                    asset_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    algorithm TEXT NOT NULL,
                    family TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    parameters_json TEXT NOT NULL,
                    library TEXT NOT NULL,
                    version TEXT NOT NULL,
                    quantum_status TEXT NOT NULL,
                    pqc_replacement_direction TEXT NOT NULL,
                    file_alias TEXT NOT NULL,
                    line INTEGER NOT NULL,
                    confidence TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES Scan(scan_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS Evidence (
                    evidence_id TEXT PRIMARY KEY,
                    asset_id TEXT NOT NULL,
                    scan_id TEXT NOT NULL,
                    file_alias TEXT NOT NULL,
                    line INTEGER NOT NULL,
                    column_num INTEGER,
                    api TEXT NOT NULL,
                    snippet_redacted TEXT NOT NULL,
                    snippet_hash TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    detection_layer TEXT NOT NULL,
                    secrets_redacted INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (asset_id) REFERENCES CryptoAsset(asset_id) ON DELETE CASCADE,
                    FOREIGN KEY (scan_id) REFERENCES Scan(scan_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS Finding (
                    finding_id TEXT PRIMARY KEY,
                    asset_id TEXT NOT NULL,
                    scan_id TEXT NOT NULL,
                    evidence_id TEXT,
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    limitation TEXT NOT NULL,
                    reference_ids_json TEXT NOT NULL,
                    unverified_reason TEXT NOT NULL DEFAULT '',
                    FOREIGN KEY (asset_id) REFERENCES CryptoAsset(asset_id) ON DELETE CASCADE,
                    FOREIGN KEY (scan_id) REFERENCES Scan(scan_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS Dependency (
                    dependency_id TEXT PRIMARY KEY,
                    asset_id TEXT NOT NULL,
                    scan_id TEXT NOT NULL,
                    package TEXT NOT NULL,
                    version TEXT NOT NULL,
                    relationship TEXT NOT NULL,
                    source_file TEXT NOT NULL,
                    pqc_support_status TEXT NOT NULL,
                    FOREIGN KEY (asset_id) REFERENCES CryptoAsset(asset_id) ON DELETE CASCADE,
                    FOREIGN KEY (scan_id) REFERENCES Scan(scan_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS Assessment (
                    assessment_id TEXT PRIMARY KEY,
                    asset_id TEXT NOT NULL,
                    scan_id TEXT NOT NULL,
                    algorithm TEXT NOT NULL,
                    dimension_scores_json TEXT NOT NULL,
                    total REAL,
                    priority_band TEXT NOT NULL,
                    is_partial_context INTEGER NOT NULL,
                    rationale_json TEXT NOT NULL,
                    FOREIGN KEY (asset_id) REFERENCES CryptoAsset(asset_id) ON DELETE CASCADE,
                    FOREIGN KEY (scan_id) REFERENCES Scan(scan_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS MigrationPlan (
                    plan_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    scan_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    recommendation TEXT NOT NULL,
                    target_standards_json TEXT NOT NULL,
                    assumptions_json TEXT NOT NULL,
                    verification_steps_json TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    status TEXT NOT NULL,
                    FOREIGN KEY (project_id) REFERENCES Project(project_id) ON DELETE CASCADE,
                    FOREIGN KEY (scan_id) REFERENCES Scan(scan_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS AIExplanationLog (
                    explanation_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model_version TEXT NOT NULL,
                    prompt_template_version TEXT NOT NULL,
                    reference_set_version TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES Scan(scan_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS CBOMRecord (
                    cbom_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    spec_version TEXT NOT NULL,
                    cbom_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES Scan(scan_id) ON DELETE CASCADE
                );
                """
            )

    def save_scan(self, scan: ScanResult, cbom_doc: dict[str, Any] | None = None) -> None:
        """Persist a full ScanResult atomically into SQLite."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO Project (project_id, name, path_alias, owner, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(project_id) DO UPDATE SET
                    name = excluded.name,
                    path_alias = excluded.path_alias,
                    owner = excluded.owner
                """,
                (
                    scan.project_id,
                    scan.project_name,
                    scan.project_path_alias,
                    scan.context.owner,
                    scan.timestamp,
                ),
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO Scan (
                    scan_id, project_id, timestamp, scanner_version, rule_set_version,
                    reference_set_version, elapsed_ms, files_scanned, files_skipped,
                    context_json, limitations_json, summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan.scan_id,
                    scan.project_id,
                    scan.timestamp,
                    scan.scanner_version,
                    scan.ruleset_version,
                    scan.reference_set_version,
                    scan.elapsed_ms,
                    scan.files_scanned,
                    scan.files_skipped,
                    json.dumps(scan.context.to_dict()),
                    json.dumps(scan.limitations),
                    json.dumps(scan.summary_counts()),
                ),
            )

            for asset in scan.assets:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO CryptoAsset (
                        asset_id, scan_id, algorithm, family, purpose, parameters_json,
                        library, version, quantum_status, pqc_replacement_direction,
                        file_alias, line, confidence
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        asset.asset_id,
                        scan.scan_id,
                        asset.algorithm,
                        asset.family,
                        asset.purpose,
                        json.dumps(asset.parameters),
                        asset.library,
                        asset.version,
                        asset.quantum_status,
                        asset.pqc_replacement_direction,
                        asset.file_alias,
                        asset.line,
                        asset.confidence,
                    ),
                )

            for finding in scan.findings:
                ev_id = None
                if finding.evidence is not None:
                    ev = finding.evidence
                    ev_id = ev.evidence_id
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO Evidence (
                            evidence_id, asset_id, scan_id, file_alias, line, column_num,
                            api, snippet_redacted, snippet_hash, confidence,
                            detection_layer, secrets_redacted
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ev.evidence_id,
                            finding.asset_id,
                            scan.scan_id,
                            ev.file_alias,
                            ev.line,
                            ev.column,
                            ev.api,
                            ev.snippet_redacted,
                            ev.snippet_hash,
                            ev.confidence,
                            ev.detection_layer,
                            1 if ev.secrets_redacted else 0,
                        ),
                    )

                conn.execute(
                    """
                    INSERT OR REPLACE INTO Finding (
                        finding_id, asset_id, scan_id, evidence_id, rule_id, title,
                        category, severity, confidence, rationale, limitation,
                        reference_ids_json, unverified_reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        finding.finding_id,
                        finding.asset_id,
                        scan.scan_id,
                        ev_id,
                        finding.rule_id,
                        finding.title,
                        finding.category,
                        finding.severity,
                        finding.confidence,
                        finding.rationale,
                        finding.limitation,
                        json.dumps(finding.reference_ids),
                        finding.unverified_reason,
                    ),
                )

            for dep in scan.dependencies:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO Dependency (
                        dependency_id, asset_id, scan_id, package, version,
                        relationship, source_file, pqc_support_status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        dep.dependency_id,
                        dep.asset_id,
                        scan.scan_id,
                        dep.package,
                        dep.version,
                        dep.relationship,
                        dep.source_file,
                        dep.pqc_support_status,
                    ),
                )

            for assess in scan.assessments:
                dims = {
                    "C": assess.conventional_weakness_c,
                    "Q": assess.quantum_exposure_q,
                    "D": assess.data_sensitivity_d,
                    "L": assess.confidentiality_lifetime_l,
                    "E": assess.exposure_criticality_e,
                }
                conn.execute(
                    """
                    INSERT OR REPLACE INTO Assessment (
                        assessment_id, asset_id, scan_id, algorithm,
                        dimension_scores_json, total, priority_band,
                        is_partial_context, rationale_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        assess.assessment_id,
                        assess.asset_id,
                        scan.scan_id,
                        assess.algorithm,
                        json.dumps(dims),
                        assess.total_score,
                        assess.priority_band,
                        1 if assess.is_partial_context else 0,
                        json.dumps(assess.rationale),
                    ),
                )

            for plan in scan.migration_plan:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO MigrationPlan (
                        plan_id, project_id, scan_id, stage, recommendation,
                        target_standards_json, assumptions_json,
                        verification_steps_json, owner, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        plan.plan_id,
                        scan.project_id,
                        scan.scan_id,
                        plan.stage,
                        plan.recommendation,
                        json.dumps(plan.target_standards),
                        json.dumps(plan.assumptions),
                        json.dumps(plan.verification_steps),
                        plan.owner,
                        plan.status,
                    ),
                )

            for exp in scan.explanations:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO AIExplanationLog (
                        explanation_id, scan_id, finding_id, provider, model_version,
                        prompt_template_version, reference_set_version, payload_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        exp.explanation_id,
                        scan.scan_id,
                        exp.finding_id,
                        exp.provider,
                        exp.model_version,
                        exp.prompt_template_version,
                        exp.reference_set_version,
                        json.dumps(exp.to_dict()),
                        scan.timestamp,
                    ),
                )

            if cbom_doc is not None:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO CBOMRecord (
                        cbom_id, scan_id, spec_version, cbom_json, created_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        f"cbom-{scan.scan_id}",
                        scan.scan_id,
                        str(cbom_doc.get("specVersion", "1.6")),
                        json.dumps(cbom_doc),
                        scan.timestamp,
                    ),
                )

    def list_scans(self) -> list[dict[str, Any]]:
        """List recent scans with project metadata and summary counts."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT s.scan_id, s.project_id, p.name AS project_name, p.path_alias,
                       s.timestamp, s.scanner_version, s.rule_set_version,
                       s.elapsed_ms, s.files_scanned, s.summary_json
                FROM Scan s
                JOIN Project p ON p.project_id = s.project_id
                ORDER BY s.timestamp DESC
                """
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            results.append(
                {
                    "scan_id": row["scan_id"],
                    "project_id": row["project_id"],
                    "project_name": row["project_name"],
                    "project_path_alias": row["path_alias"],
                    "timestamp": row["timestamp"],
                    "scanner_version": row["scanner_version"],
                    "ruleset_version": row["rule_set_version"],
                    "elapsed_ms": row["elapsed_ms"],
                    "files_scanned": row["files_scanned"],
                    "summary": json.loads(row["summary_json"]),
                }
            )
        return results

    def get_scan_dict(self, scan_id: str) -> dict[str, Any] | None:
        """Reconstruct full scan dictionary from SQLite tables."""
        with self._connect() as conn:
            scan_row = conn.execute(
                """
                SELECT s.*, p.name AS project_name, p.path_alias
                FROM Scan s
                JOIN Project p ON p.project_id = s.project_id
                WHERE s.scan_id = ?
                """,
                (scan_id,),
            ).fetchone()
            if scan_row is None:
                return None

            assets = [
                {
                    "asset_id": r["asset_id"],
                    "algorithm": r["algorithm"],
                    "family": r["family"],
                    "purpose": r["purpose"],
                    "parameters": json.loads(r["parameters_json"]),
                    "library": r["library"],
                    "version": r["version"],
                    "quantum_status": r["quantum_status"],
                    "pqc_replacement_direction": r["pqc_replacement_direction"],
                    "file_alias": r["file_alias"],
                    "line": r["line"],
                    "confidence": r["confidence"],
                }
                for r in conn.execute(
                    "SELECT * FROM CryptoAsset WHERE scan_id = ?", (scan_id,)
                ).fetchall()
            ]

            ev_rows = {
                r["evidence_id"]: {
                    "evidence_id": r["evidence_id"],
                    "file_alias": r["file_alias"],
                    "line": r["line"],
                    "column": r["column_num"],
                    "api": r["api"],
                    "snippet_redacted": r["snippet_redacted"],
                    "snippet_hash": r["snippet_hash"],
                    "confidence": r["confidence"],
                    "detection_layer": r["detection_layer"],
                    "secrets_redacted": bool(r["secrets_redacted"]),
                }
                for r in conn.execute(
                    "SELECT * FROM Evidence WHERE scan_id = ?", (scan_id,)
                ).fetchall()
            }

            findings = [
                {
                    "finding_id": r["finding_id"],
                    "asset_id": r["asset_id"],
                    "rule_id": r["rule_id"],
                    "title": r["title"],
                    "category": r["category"],
                    "severity": r["severity"],
                    "confidence": r["confidence"],
                    "rationale": r["rationale"],
                    "limitation": r["limitation"],
                    "reference_ids": json.loads(r["reference_ids_json"]),
                    "evidence": ev_rows.get(r["evidence_id"]),
                    "unverified_reason": r["unverified_reason"],
                }
                for r in conn.execute(
                    "SELECT * FROM Finding WHERE scan_id = ?", (scan_id,)
                ).fetchall()
            ]

            dependencies = [
                {
                    "dependency_id": r["dependency_id"],
                    "asset_id": r["asset_id"],
                    "package": r["package"],
                    "version": r["version"],
                    "relationship": r["relationship"],
                    "source_file": r["source_file"],
                    "pqc_support_status": r["pqc_support_status"],
                }
                for r in conn.execute(
                    "SELECT * FROM Dependency WHERE scan_id = ?", (scan_id,)
                ).fetchall()
            ]

            assessments = []
            for r in conn.execute(
                "SELECT * FROM Assessment WHERE scan_id = ?", (scan_id,)
            ).fetchall():
                dims = json.loads(r["dimension_scores_json"])
                assessments.append(
                    {
                        "assessment_id": r["assessment_id"],
                        "asset_id": r["asset_id"],
                        "algorithm": r["algorithm"],
                        "conventional_weakness_c": dims.get("C", 0.0),
                        "quantum_exposure_q": dims.get("Q", 0.0),
                        "data_sensitivity_d": dims.get("D"),
                        "confidentiality_lifetime_l": dims.get("L"),
                        "exposure_criticality_e": dims.get("E"),
                        "total_score": r["total"],
                        "priority_band": r["priority_band"],
                        "is_partial_context": bool(r["is_partial_context"]),
                        "rationale": json.loads(r["rationale_json"]),
                        "disclaimer": (
                            "Experimental prototype priority score "
                            "(R = 0.25C + 0.25Q + 0.20D + 0.15L + 0.15E); "
                            "not a NIST formula or universal security certification."
                        ),
                    }
                )

            migration_plan = [
                {
                    "plan_id": r["plan_id"],
                    "stage": r["stage"],
                    "target_assets": [],
                    "recommendation": r["recommendation"],
                    "target_standards": json.loads(r["target_standards_json"]),
                    "assumptions": json.loads(r["assumptions_json"]),
                    "verification_steps": json.loads(r["verification_steps_json"]),
                    "owner": r["owner"],
                    "status": r["status"],
                }
                for r in conn.execute(
                    "SELECT * FROM MigrationPlan WHERE scan_id = ?", (scan_id,)
                ).fetchall()
            ]

            explanations = [
                json.loads(r["payload_json"])
                for r in conn.execute(
                    "SELECT payload_json FROM AIExplanationLog WHERE scan_id = ?",
                    (scan_id,),
                ).fetchall()
            ]

            cbom_row = conn.execute(
                "SELECT cbom_json FROM CBOMRecord WHERE scan_id = ?", (scan_id,)
            ).fetchone()

            return {
                "scan_id": scan_row["scan_id"],
                "project_id": scan_row["project_id"],
                "project_name": scan_row["project_name"],
                "project_path_alias": scan_row["path_alias"],
                "timestamp": scan_row["timestamp"],
                "scanner_version": scan_row["scanner_version"],
                "ruleset_version": scan_row["rule_set_version"],
                "reference_set_version": scan_row["reference_set_version"],
                "elapsed_ms": scan_row["elapsed_ms"],
                "files_scanned": scan_row["files_scanned"],
                "files_skipped": scan_row["files_skipped"],
                "skipped_reasons": [],
                "summary": json.loads(scan_row["summary_json"]),
                "context": json.loads(scan_row["context_json"]),
                "assets": assets,
                "findings": findings,
                "dependencies": dependencies,
                "assessments": assessments,
                "explanations": explanations,
                "migration_plan": migration_plan,
                "limitations": json.loads(scan_row["limitations_json"]),
                "cbom": json.loads(cbom_row["cbom_json"]) if cbom_row else None,
            }
