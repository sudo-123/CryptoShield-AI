"""Core domain models for CyberEDT CryptoShield AI."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

ConfidenceLevel = Literal["high", "medium", "low", "unverified"]
FindingCategory = Literal[
    "conventional_weakness",
    "quantum_exposure",
    "pqc_detected",
    "secret_hygiene",
    "inventory_gap",
    "unverified_observation",
]
SeverityLevel = Literal["critical", "high", "medium", "low", "info", "unknown"]
PriorityBand = Literal["Urgent review", "High", "Moderate", "Lower", "Unknown / Insufficient evidence"]


@dataclass
class ScanContext:
    """Optional owner-supplied business context for prioritisation (FR-03, Sec 6.2)."""

    data_sensitivity: float | None = None       # 0-100; None => unknown
    confidentiality_lifetime: float | None = None  # 0-100; None => unknown
    exposure_criticality: float | None = None    # 0-100; None => unknown
    owner: str = "unassigned"
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EvidenceRecord:
    """Source-level evidence captured without storing secret material."""

    evidence_id: str
    file_alias: str
    line: int
    column: int | None
    api: str
    snippet_redacted: str
    snippet_hash: str
    confidence: ConfidenceLevel
    detection_layer: str  # python_ast | js_syntax | config_dep | secret_redactor | heuristic
    secrets_redacted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CryptoAsset:
    """Normalized cryptographic asset discovered in the scanned project."""

    asset_id: str
    algorithm: str
    family: str
    purpose: str
    parameters: dict[str, Any] = field(default_factory=dict)
    library: str = "unknown"
    version: str = "unknown"
    quantum_status: str = "unknown"  # vulnerable | resistant | reduced_margin | unknown
    pqc_replacement_direction: str = "Review required"
    file_alias: str = ""
    line: int = 0
    confidence: ConfidenceLevel = "medium"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """Deterministic assessment finding linked to rule ID, evidence, and limitations."""

    finding_id: str
    asset_id: str
    rule_id: str
    title: str
    category: FindingCategory
    severity: SeverityLevel
    confidence: ConfidenceLevel
    rationale: str
    limitation: str
    reference_ids: list[str] = field(default_factory=list)
    evidence: EvidenceRecord | None = None
    unverified_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data


@dataclass
class DependencyRecord:
    """Detected cryptographic dependency from manifests or imports."""

    dependency_id: str
    asset_id: str
    package: str
    version: str
    relationship: str  # direct_manifest | source_import | indirect
    source_file: str
    pqc_support_status: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RiskAssessment:
    """Transparent 5-dimension experimental priority score (Sec 6.2)."""

    assessment_id: str
    asset_id: str
    algorithm: str
    conventional_weakness_c: float
    quantum_exposure_q: float
    data_sensitivity_d: float | None
    confidentiality_lifetime_l: float | None
    exposure_criticality_e: float | None
    total_score: float | None
    priority_band: PriorityBand
    is_partial_context: bool
    rationale: list[str] = field(default_factory=list)
    disclaimer: str = (
        "Experimental prototype priority score (R = 0.25C + 0.25Q + 0.20D + 0.15L + 0.15E); "
        "not a NIST formula or universal security certification."
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AIExplanation:
    """Evidence-grounded, audited AI explanation (never mutates findings)."""

    explanation_id: str
    finding_id: str
    summary: str
    quantum_context: str
    recommended_next_steps: list[str]
    assumptions: list[str]
    uncertainty_note: str
    cited_finding_ids: list[str]
    cited_reference_ids: list[str]
    provider: str  # deterministic_grounded | ollama:<model>
    model_version: str
    prompt_template_version: str
    reference_set_version: str
    guardrail_passed: bool
    human_review_required: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class MigrationPlanItem:
    """Staged PQC migration recommendation item."""

    plan_id: str
    stage: str  # Discover | Assess | Design | Pilot | Verify | Deploy
    target_assets: list[str]
    recommendation: str
    target_standards: list[str]
    assumptions: list[str]
    verification_steps: list[str]
    owner: str = "Security & Engineering Lead"
    status: str = "pending_human_review"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    """Complete immutable output of a read-only CryptoShield AI scan."""

    scan_id: str
    project_id: str
    project_name: str
    project_path_alias: str
    timestamp: str
    scanner_version: str
    ruleset_version: str
    reference_set_version: str
    elapsed_ms: float
    files_scanned: int
    files_skipped: int
    skipped_reasons: list[dict[str, str]]
    context: ScanContext
    assets: list[CryptoAsset] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    dependencies: list[DependencyRecord] = field(default_factory=list)
    assessments: list[RiskAssessment] = field(default_factory=list)
    explanations: list[AIExplanation] = field(default_factory=list)
    migration_plan: list[MigrationPlanItem] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def summary_counts(self) -> dict[str, int]:
        """Compute exact measured counts without inventing values."""
        return {
            "assets_found": len(self.assets),
            "findings_total": len(self.findings),
            "quantum_vulnerable": sum(
                1 for f in self.findings if f.category == "quantum_exposure"
            ),
            "conventional_weaknesses": sum(
                1 for f in self.findings if f.category == "conventional_weakness"
            ),
            "secret_hygiene": sum(
                1 for f in self.findings if f.category == "secret_hygiene"
            ),
            "pqc_detected": sum(
                1 for f in self.findings if f.category == "pqc_detected"
            ),
            "unverified": sum(
                1
                for f in self.findings
                if f.category == "unverified_observation" or f.confidence == "unverified"
            ),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "project_id": self.project_id,
            "project_name": self.project_name,
            "project_path_alias": self.project_path_alias,
            "timestamp": self.timestamp,
            "scanner_version": self.scanner_version,
            "ruleset_version": self.ruleset_version,
            "reference_set_version": self.reference_set_version,
            "elapsed_ms": self.elapsed_ms,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "skipped_reasons": self.skipped_reasons,
            "summary": self.summary_counts(),
            "context": self.context.to_dict(),
            "assets": [a.to_dict() for a in self.assets],
            "findings": [f.to_dict() for f in self.findings],
            "dependencies": [d.to_dict() for d in self.dependencies],
            "assessments": [a.to_dict() for a in self.assessments],
            "explanations": [e.to_dict() for e in self.explanations],
            "migration_plan": [m.to_dict() for m in self.migration_plan],
            "limitations": self.limitations,
        }
