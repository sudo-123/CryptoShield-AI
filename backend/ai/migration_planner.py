"""Staged post-quantum migration roadmap generator (Discover -> Assess -> Design -> Pilot -> Verify -> Deploy)."""

from __future__ import annotations

from backend.models import CryptoAsset, Finding, MigrationPlanItem


def build_migration_plan(
    assets: list[CryptoAsset],
    findings: list[Finding],
) -> list[MigrationPlanItem]:
    """Build a human-reviewed staged migration roadmap grounded in scan findings."""
    plan: list[MigrationPlanItem] = []

    secret_assets = [f.asset_id for f in findings if f.category == "secret_hygiene"]
    conv_assets = [f.asset_id for f in findings if f.category == "conventional_weakness"]
    kem_assets = [
        a.asset_id
        for a in assets
        if a.quantum_status == "vulnerable" and a.purpose in {"key_generation", "key_agreement"}
    ]
    sig_assets = [
        a.asset_id
        for a in assets
        if a.quantum_status == "vulnerable" and a.purpose == "digital_signature"
    ]
    unverified_assets = [f.asset_id for f in findings if f.category == "unverified_observation"]

    if secret_assets or conv_assets:
        plan.append(
            MigrationPlanItem(
                plan_id="PLAN-01-HYGIENE",
                stage="Assess & Remediate Classical Baseline",
                target_assets=sorted(set(secret_assets + conv_assets)),
                recommendation=(
                    "Immediately remediate conventional weaknesses (RSA < 2048, DES/3DES, SHA-1/MD5, ECB mode, "
                    "legacy TLS, or hardcoded test/production secrets) before attempting PQC migration."
                ),
                target_standards=["OWASP-CRYPTO-STORAGE", "NIST-IR-8547"],
                assumptions=["Findings reflect reachable application paths; hardcoded items verified for sensitivity."],
                verification_steps=[
                    "Remove hardcoded secrets and inject via environment/secrets manager.",
                    "Replace DES/SHA-1/ECB with AES-256-GCM and SHA-256+.",
                    "Re-run CryptoShield AI scan to confirm conventional weakness count drops to zero.",
                ],
            )
        )

    if kem_assets:
        plan.append(
            MigrationPlanItem(
                plan_id="PLAN-02-PQC-KEM",
                stage="Design & Pilot (Key Establishment)",
                target_assets=sorted(set(kem_assets)),
                recommendation=(
                    "Evaluate NIST FIPS 203 (ML-KEM-768/1024) or an approved hybrid KEM for RSA/ECDH key "
                    "establishment protecting long-lived confidential data. Retain AES-256-GCM for bulk data encryption."
                ),
                target_standards=["NIST-FIPS-203", "NIST-IR-8547", "NIST-NCCOE-PQC"],
                assumptions=[
                    "Target libraries/protocols support ML-KEM or hybrid TLS 1.3 key shares.",
                    "ML-KEM is used strictly for shared-secret establishment, paired with AEAD symmetric encryption.",
                ],
                verification_steps=[
                    "Benchmark handshake latency and key/ciphertext sizes in isolated staging.",
                    "Verify interoperability with peer services and rollback procedures.",
                ],
            )
        )

    if sig_assets:
        plan.append(
            MigrationPlanItem(
                plan_id="PLAN-03-PQC-SIG",
                stage="Design & Pilot (Digital Signatures)",
                target_assets=sorted(set(sig_assets)),
                recommendation=(
                    "Plan transition of ECDSA/EdDSA/RSA signing flows to NIST FIPS 204 (ML-DSA) or "
                    "FIPS 205 (SLH-DSA) based on signature size, latency, and certificate-chain constraints."
                ),
                target_standards=["NIST-FIPS-204", "NIST-FIPS-205", "NIST-CSWP-39"],
                assumptions=["Certificate authorities, HSMs, and token formats support chosen PQC signature OIDs."],
                verification_steps=[
                    "Test signature verification across downstream consumers and payload size limits.",
                    "Validate crypto-agile algorithm identifier negotiation and rollback path.",
                ],
            )
        )

    if unverified_assets:
        plan.append(
            MigrationPlanItem(
                plan_id="PLAN-04-MANUAL-VERIFY",
                stage="Discover & Verify Gaps",
                target_assets=sorted(set(unverified_assets)),
                recommendation=(
                    "Conduct manual security code review of dynamic imports and opaque wrapper functions "
                    "marked 'unverified' to establish complete cryptographic inventory coverage."
                ),
                target_standards=["ECMA-424-CBOM", "NIST-CSWP-39"],
                assumptions=["Dynamic algorithm selection occurs via runtime configuration not visible statically."],
                verification_steps=[
                    "Document resolved algorithm names and parameters in CBOM review notes.",
                    "Refactor dynamic crypto factories into explicit typed interfaces.",
                ],
            )
        )

    plan.append(
        MigrationPlanItem(
            plan_id="PLAN-05-VERIFY-AGILITY",
            stage="Verify & Maintain CBOM",
            target_assets=[a.asset_id for a in assets[:8]],
            recommendation=(
                "Export and archive CycloneDX-compatible CBOM JSON per release, establish regression re-scanning "
                "after remediation, and require human cryptography-aware sign-off before production rollout."
            ),
            target_standards=["ECMA-424-CBOM", "NIST-NCCOE-PQC"],
            assumptions=["Production changes undergo formal change management and security sign-off."],
            verification_steps=[
                "Compare before/after CBOM exports using CryptoShield AI remediation verification.",
                "Record residual limitations and vendor dependency blockers.",
            ],
        )
    )

    return plan
