"""Transparent 5-dimension experimental priority model (Handbook Sec 6.2).

Formula: R = 0.25*C + 0.25*Q + 0.20*D + 0.15*L + 0.15*E
Disclaimer: Starting research hypothesis; not a NIST formula or universal security metric.
Unknown contextual inputs remain 'unknown / insufficient evidence' rather than fabricated.
"""

from __future__ import annotations

from backend.models import CryptoAsset, Finding, PriorityBand, RiskAssessment, ScanContext


def _score_conventional_c(asset: CryptoAsset, asset_findings: list[Finding]) -> tuple[float, str]:
    if any(f.category == "secret_hygiene" for f in asset_findings):
        return 95.0, "C=95: Hardcoded key/secret pattern detected (redacted)."
    if any(f.rule_id in {"RULE-DES-001", "RULE-HASH-SHA1-001", "RULE-AES-MODE-002", "RULE-TLS-LEGACY-001"} for f in asset_findings):
        return 85.0, "C=85: Deprecated algorithm, ECB mode, or legacy TLS protocol detected."
    if any(f.rule_id in {"RULE-RSA-WEAK-002", "RULE-ECC-WEAK-002"} for f in asset_findings):
        return 85.0, "C=85: Weak asymmetric key size or curve (< classical baseline)."
    if any(f.rule_id == "RULE-RSA-PADDING-003" for f in asset_findings):
        return 60.0, "C=60: Legacy PKCS#1 v1.5 RSA padding detected."
    if any(f.category == "unverified_observation" for f in asset_findings):
        return 40.0, "C=40: Unverified dynamic/wrapper cryptographic usage requires manual inspection."
    if asset.family == "Cryptographic Dependency":
        return 10.0, "C=10: Declared dependency; runtime weakness unverified."
    return 0.0, "C=0: No conventional configuration weakness detected within supported rules."


def _score_quantum_q(asset: CryptoAsset, asset_findings: list[Finding]) -> tuple[float, str]:
    if asset.quantum_status == "vulnerable":
        if any(f.rule_id in {"RULE-ECDH-001", "RULE-RSA-001", "RULE-ECC-001"} for f in asset_findings):
            return 85.0, "Q=85: Quantum-vulnerable public-key family (Shor's algorithm target; harvest-now-decrypt-later relevant)."
        return 80.0, "Q=80: Quantum-vulnerable cryptographic family."
    if asset.quantum_status == "reduced_margin":
        if "128" in asset.algorithm or "AES" in asset.family:
            return 25.0, "Q=25: Symmetric/hash family not broken by Shor; generic quantum search margin considered."
        return 20.0, "Q=20: Hash family retained classically; review security margin for target lifetime."
    if asset.quantum_status == "resistant":
        return 0.0, "Q=0: NIST PQC standardized algorithm family referenced (verify parameter set & interoperability)."
    return 35.0, "Q=35: Quantum exposure unknown pending manual verification."


def _band_for_score(score: float) -> PriorityBand:
    if score >= 75.0:
        return "Urgent review"
    if score >= 50.0:
        return "High"
    if score >= 25.0:
        return "Moderate"
    return "Lower"


def assess_assets(
    assets: list[CryptoAsset],
    findings: list[Finding],
    context: ScanContext,
) -> list[RiskAssessment]:
    """Compute transparent per-asset priority assessments with explicit unknown handling."""
    findings_by_asset: dict[str, list[Finding]] = {}
    for f in findings:
        findings_by_asset.setdefault(f.asset_id, []).append(f)

    assessments: list[RiskAssessment] = []
    for idx, asset in enumerate(assets, start=1):
        af = findings_by_asset.get(asset.asset_id, [])
        c_score, c_rat = _score_conventional_c(asset, af)
        q_score, q_rat = _score_quantum_q(asset, af)

        d_val = context.data_sensitivity
        l_val = context.confidentiality_lifetime
        e_val = context.exposure_criticality

        rationale = [c_rat, q_rat]

        if d_val is None or l_val is None or e_val is None:
            is_partial = True
            total = None
            band: PriorityBand = "Unknown / Insufficient evidence"
            tech_partial = round(0.25 * c_score + 0.25 * q_score, 2)
            rationale.append(
                f"Context inputs (D={d_val}, L={l_val}, E={e_val}) are incomplete; "
                f"technical sub-score (0.25C + 0.25Q) = {tech_partial}/50. Supply D, L, E for full priority."
            )
        else:
            is_partial = False
            d_clamped = max(0.0, min(100.0, float(d_val)))
            l_clamped = max(0.0, min(100.0, float(l_val)))
            e_clamped = max(0.0, min(100.0, float(e_val)))
            total = round(
                0.25 * c_score
                + 0.25 * q_score
                + 0.20 * d_clamped
                + 0.15 * l_clamped
                + 0.15 * e_clamped,
                2,
            )
            band = _band_for_score(total)
            rationale.append(
                f"Context inputs: D={d_clamped}, L={l_clamped}, E={e_clamped} -> R={total} ({band})."
            )

        assessments.append(
            RiskAssessment(
                assessment_id=f"ASM-{idx:03d}",
                asset_id=asset.asset_id,
                algorithm=asset.algorithm,
                conventional_weakness_c=c_score,
                quantum_exposure_q=q_score,
                data_sensitivity_d=d_val,
                confidentiality_lifetime_l=l_val,
                exposure_criticality_e=e_val,
                total_score=total,
                priority_band=band,
                is_partial_context=is_partial,
                rationale=rationale,
            )
        )

    # Sort highest priority first (putting full-context scores ahead of partial, sorted by technical subscore)
    assessments.sort(
        key=lambda a: (
            a.total_score if a.total_score is not None else (0.25 * a.conventional_weakness_c + 0.25 * a.quantum_exposure_q)
        ),
        reverse=True,
    )
    return assessments


def compare_algorithm_only_vs_context(
    asset_name: str,
    c_score: float,
    q_score: float,
    high_ctx: ScanContext,
    low_ctx: ScanContext,
) -> dict[str, object]:
    """Demonstrate Hypothesis H3: same algorithm produces different priority under different context."""
    def _calc(ctx: ScanContext) -> float:
        d = ctx.data_sensitivity or 0.0
        l = ctx.confidentiality_lifetime or 0.0
        e = ctx.exposure_criticality or 0.0
        return round(0.25 * c_score + 0.25 * q_score + 0.20 * d + 0.15 * l + 0.15 * e, 2)

    r_high = _calc(high_ctx)
    r_low = _calc(low_ctx)
    return {
        "algorithm": asset_name,
        "algorithm_only_q": q_score,
        "high_sensitivity_long_lived_score": r_high,
        "high_sensitivity_band": _band_for_score(r_high),
        "ephemeral_test_env_score": r_low,
        "ephemeral_test_env_band": _band_for_score(r_low),
        "score_delta": round(r_high - r_low, 2),
    }
