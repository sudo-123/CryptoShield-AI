"""Versioned cryptographic rule definitions and taxonomy."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class RuleDefinition:
    rule_id: str
    title: str
    category: str
    severity: str
    quantum_status: str
    pqc_direction: str
    rationale: str
    limitation: str
    reference_ids: tuple[str, ...]


RULE_CATALOG: dict[str, RuleDefinition] = {
    "RULE-RSA-001": RuleDefinition(
        rule_id="RULE-RSA-001",
        title="RSA public-key usage (quantum-vulnerable family)",
        category="quantum_exposure",
        severity="medium",
        quantum_status="vulnerable",
        pqc_direction="NIST FIPS 203 (ML-KEM) for key establishment; NIST FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA) for signatures",
        rationale=(
            "RSA relies on integer factorisation, which would be threatened by a sufficiently capable "
            "fault-tolerant quantum computer running Shor's algorithm. This is a future transition "
            "exposure, not evidence of a present-day break of RSA-2048."
        ),
        limitation=(
            "Static call detection cannot determine runtime key rotation schedules, network exposure, "
            "or protocol interoperability constraints without contextual review."
        ),
        reference_ids=("NIST-IR-8547", "NIST-FIPS-203", "NIST-FIPS-204"),
    ),
    "RULE-RSA-WEAK-002": RuleDefinition(
        rule_id="RULE-RSA-WEAK-002",
        title="Weak RSA key size (< 2048 bits)",
        category="conventional_weakness",
        severity="high",
        quantum_status="vulnerable",
        pqc_direction="Upgrade to >= 2048 bits immediately for classical baseline while planning PQC transition (FIPS 203/204)",
        rationale=(
            "RSA keys shorter than 2048 bits do not provide an adequate conventional security margin "
            "against classical factorisation attacks."
        ),
        limitation="Key size is extracted from static arguments; dynamic config overrides may alter runtime size.",
        reference_ids=("OWASP-CRYPTO-STORAGE", "NIST-IR-8547"),
    ),
    "RULE-RSA-PADDING-003": RuleDefinition(
        rule_id="RULE-RSA-PADDING-003",
        title="Legacy PKCS#1 v1.5 RSA padding detected",
        category="conventional_weakness",
        severity="medium",
        quantum_status="vulnerable",
        pqc_direction="Use OAEP (encryption) or PSS (signatures) for classical hardening; plan FIPS 203/204 transition",
        rationale=(
            "RSA PKCS#1 v1.5 encryption padding has historically suffered from padding-oracle attacks "
            "(Bleichenbacher-style) when error handling is imperfect."
        ),
        limitation="Static analysis identifies padding API usage without verifying whether it is used for encryption or signing context in all wrappers.",
        reference_ids=("OWASP-CRYPTO-STORAGE",),
    ),
    "RULE-ECC-001": RuleDefinition(
        rule_id="RULE-ECC-001",
        title="Elliptic-Curve Cryptography (quantum-vulnerable family)",
        category="quantum_exposure",
        severity="medium",
        quantum_status="vulnerable",
        pqc_direction="NIST FIPS 203 (ML-KEM) for key agreement or NIST FIPS 204 (ML-DSA) for signatures",
        rationale=(
            "ECC relies on the elliptic-curve discrete logarithm problem, which is vulnerable to "
            "Shor's algorithm on a future cryptographically relevant quantum computer."
        ),
        limitation="Static detection records the curve or API call where visible; dynamic curve negotiation requires protocol testing.",
        reference_ids=("NIST-IR-8547", "NIST-FIPS-203", "NIST-FIPS-204"),
    ),
    "RULE-ECC-WEAK-002": RuleDefinition(
        rule_id="RULE-ECC-WEAK-002",
        title="Weak or deprecated elliptic curve (< 224-bit security)",
        category="conventional_weakness",
        severity="high",
        quantum_status="vulnerable",
        pqc_direction="Move to P-256+ classically and plan PQC migration to ML-KEM / ML-DSA",
        rationale="Curves smaller than 224 bits (e.g., secp192r1/secp160r1) fall below recommended conventional security margins.",
        limitation="Curve names supplied via external config files are only captured if those config files are in scan scope.",
        reference_ids=("OWASP-CRYPTO-STORAGE", "NIST-IR-8547"),
    ),
    "RULE-ECDH-001": RuleDefinition(
        rule_id="RULE-ECDH-001",
        title="ECDH key agreement (quantum-vulnerable key establishment)",
        category="quantum_exposure",
        severity="medium",
        quantum_status="vulnerable",
        pqc_direction="NIST FIPS 203 (ML-KEM) or an approved hybrid KEM transition where supported",
        rationale=(
            "ECDH performs key agreement using elliptic-curve discrete logarithms, exposing "
            "long-lived encrypted sessions to harvest-now, decrypt-later risk."
        ),
        limitation="Does not replace bulk encryption (e.g. AES); ML-KEM establishes shared secrets only.",
        reference_ids=("NIST-IR-8547", "NIST-FIPS-203", "NIST-NCCOE-PQC"),
    ),
    "RULE-ECDSA-001": RuleDefinition(
        rule_id="RULE-ECDSA-001",
        title="ECDSA digital signature (quantum-vulnerable signature family)",
        category="quantum_exposure",
        severity="medium",
        quantum_status="vulnerable",
        pqc_direction="NIST FIPS 204 (ML-DSA) or NIST FIPS 205 (SLH-DSA)",
        rationale="ECDSA signatures are based on elliptic-curve discrete logarithms and are vulnerable to Shor's algorithm.",
        limitation="Signature size and verification latency trade-offs must be evaluated before migrating to ML-DSA or SLH-DSA.",
        reference_ids=("NIST-IR-8547", "NIST-FIPS-204", "NIST-FIPS-205"),
    ),
    "RULE-EDDSA-001": RuleDefinition(
        rule_id="RULE-EDDSA-001",
        title="EdDSA (Ed25519/Ed448) signature (quantum-vulnerable family)",
        category="quantum_exposure",
        severity="medium",
        quantum_status="vulnerable",
        pqc_direction="NIST FIPS 204 (ML-DSA) or NIST FIPS 205 (SLH-DSA)",
        rationale="Ed25519/Ed448 provide strong classical security but rely on discrete logarithms vulnerable to future CRQCs.",
        limitation="Verify hardware token, library, and certificate-chain support before planning EdDSA migration.",
        reference_ids=("NIST-IR-8547", "NIST-FIPS-204"),
    ),
    "RULE-AES-001": RuleDefinition(
        rule_id="RULE-AES-001",
        title="AES symmetric encryption detected",
        category="inventory_gap",
        severity="info",
        quantum_status="reduced_margin",
        pqc_direction="Generally retain AES (prefer AES-256 for long-term confidentiality margin); verify mode and key management",
        rationale=(
            "AES is not broken by Shor's algorithm. Generic quantum search (Grover) reduces effective "
            "brute-force margin, making AES-256 preferable for long-lived secrets."
        ),
        limitation="Static API detection does not verify runtime key generation entropy or IV/nonce uniqueness.",
        reference_ids=("NIST-IR-8547", "OWASP-CRYPTO-STORAGE"),
    ),
    "RULE-AES-MODE-002": RuleDefinition(
        rule_id="RULE-AES-MODE-002",
        title="Insecure symmetric cipher mode (ECB)",
        category="conventional_weakness",
        severity="high",
        quantum_status="reduced_margin",
        pqc_direction="Migrate to authenticated encryption (AES-256-GCM or ChaCha20-Poly1305)",
        rationale="ECB mode leaks plaintext block patterns and provides no integrity or authentication.",
        limitation="Only flags explicit ECB mode references visible in AST or cipher strings.",
        reference_ids=("OWASP-CRYPTO-STORAGE",),
    ),
    "RULE-DES-001": RuleDefinition(
        rule_id="RULE-DES-001",
        title="Deprecated legacy symmetric cipher (DES / 3DES / RC4)",
        category="conventional_weakness",
        severity="high",
        quantum_status="vulnerable",
        pqc_direction="Replace immediately with AES-256-GCM",
        rationale="DES, 3DES, and RC4 are deprecated and unsuitable for modern designs due to small key/block sizes or structural weaknesses.",
        limitation="Flagged based on cipher API/string recognition; reachability depends on application execution paths.",
        reference_ids=("OWASP-CRYPTO-STORAGE",),
    ),
    "RULE-HASH-SHA1-001": RuleDefinition(
        rule_id="RULE-HASH-SHA1-001",
        title="Deprecated hash algorithm (SHA-1 / MD5)",
        category="conventional_weakness",
        severity="high",
        quantum_status="reduced_margin",
        pqc_direction="Replace with SHA-256 / SHA-384 / SHA-3 for integrity and signatures",
        rationale="MD5 and SHA-1 are vulnerable to practical collision attacks and are deprecated for security-critical integrity and signature uses.",
        limitation="Non-cryptographic checksum uses (e.g. cache keys) cannot always be distinguished statically without developer annotation.",
        reference_ids=("OWASP-CRYPTO-STORAGE",),
    ),
    "RULE-HASH-SHA2-001": RuleDefinition(
        rule_id="RULE-HASH-SHA2-001",
        title="SHA-2 family hash usage detected",
        category="inventory_gap",
        severity="info",
        quantum_status="reduced_margin",
        pqc_direction="Generally retain SHA-256 / SHA-384 / SHA-512; assess collision/preimage margin against requirements",
        rationale="SHA-256 is not broken by Shor's algorithm and remains standard; do not label SHA-256 simply broken.",
        limitation="Static detection does not verify whether password hashing incorrectly uses bare SHA-256 instead of Argon2/bcrypt.",
        reference_ids=("NIST-IR-8547", "OWASP-CRYPTO-STORAGE"),
    ),
    "RULE-PQC-MLKEM-001": RuleDefinition(
        rule_id="RULE-PQC-MLKEM-001",
        title="Post-quantum key encapsulation detected (ML-KEM / FIPS 203)",
        category="pqc_detected",
        severity="info",
        quantum_status="resistant",
        pqc_direction="Verify parameter set (e.g., ML-KEM-768/1024), library provenance, and protocol interoperability",
        rationale=(
            "ML-KEM is a NIST FIPS 203 standardized post-quantum key-encapsulation mechanism used to "
            "establish shared secrets (paired with symmetric encryption such as AES)."
        ),
        limitation="Presence of ML-KEM API calls does not guarantee full system PQC readiness or valid certificate/protocol integration.",
        reference_ids=("NIST-FIPS-203", "NIST-NCCOE-PQC"),
    ),
    "RULE-PQC-MLDSA-001": RuleDefinition(
        rule_id="RULE-PQC-MLDSA-001",
        title="Post-quantum digital signature detected (ML-DSA / FIPS 204)",
        category="pqc_detected",
        severity="info",
        quantum_status="resistant",
        pqc_direction="Verify parameter set (ML-DSA-44/65/87), key lifecycle, and signature interoperability",
        rationale="ML-DSA is a NIST FIPS 204 standardized module-lattice digital signature algorithm.",
        limitation="Presence of ML-DSA API calls does not certify production compliance or hardware security integration.",
        reference_ids=("NIST-FIPS-204", "NIST-NCCOE-PQC"),
    ),
    "RULE-PQC-SLHDSA-001": RuleDefinition(
        rule_id="RULE-PQC-SLHDSA-001",
        title="Post-quantum stateless hash-based signature detected (SLH-DSA / FIPS 205)",
        category="pqc_detected",
        severity="info",
        quantum_status="resistant",
        pqc_direction="Verify parameter set and performance/signature-size trade-offs for target environment",
        rationale="SLH-DSA is a NIST FIPS 205 stateless hash-based digital signature standard.",
        limitation="Large signature sizes and signing latency require target workload testing.",
        reference_ids=("NIST-FIPS-205", "NIST-NCCOE-PQC"),
    ),
    "RULE-TLS-LEGACY-001": RuleDefinition(
        rule_id="RULE-TLS-LEGACY-001",
        title="Legacy TLS/SSL protocol version referenced (< TLS 1.2)",
        category="conventional_weakness",
        severity="high",
        quantum_status="vulnerable",
        pqc_direction="Enforce TLS 1.2+ immediately (prefer TLS 1.3) and evaluate hybrid PQC key exchange readiness",
        rationale="SSLv2, SSLv3, TLS 1.0, and TLS 1.1 have known protocol weaknesses and are deprecated.",
        limitation="Configuration presence does not prove live endpoint negotiation behaviour without authorised endpoint checks.",
        reference_ids=("OWASP-CRYPTO-STORAGE", "NIST-IR-8547"),
    ),
    "RULE-SECRET-KEY-001": RuleDefinition(
        rule_id="RULE-SECRET-KEY-001",
        title="Potential hardcoded key or secret pattern detected (redacted)",
        category="secret_hygiene",
        severity="critical",
        quantum_status="unknown",
        pqc_direction="Remove hardcoded key material from source; load via secrets manager or environment variables",
        rationale=(
            "Hardcoded private keys or secret tokens in source code compromise confidentiality regardless "
            "of algorithm strength. Evidence is automatically redacted before storage."
        ),
        limitation="Synthetic/test keys in sample repositories trigger the same pattern; human review confirms sensitivity.",
        reference_ids=("OWASP-CRYPTO-STORAGE",),
    ),
    "RULE-UNVERIFIED-001": RuleDefinition(
        rule_id="RULE-UNVERIFIED-001",
        title="Ambiguous or dynamic cryptographic reference (unverified)",
        category="unverified_observation",
        severity="unknown",
        quantum_status="unknown",
        pqc_direction="Manual code review required to resolve dynamic import, wrapper, or indirect dependency",
        rationale=(
            "A wrapper function, dynamic import, or indirect cryptographic reference was observed, "
            "but static analysis could not verify the underlying algorithm or parameters."
        ),
        limitation="Static AST/syntax analysis cannot trace runtime-computed algorithm names or external dynamic modules.",
        reference_ids=("NIST-CSWP-39",),
    ),
    "RULE-DEP-CRYPTO-001": RuleDefinition(
        rule_id="RULE-DEP-CRYPTO-001",
        title="Cryptographic dependency declared in manifest",
        category="inventory_gap",
        severity="info",
        quantum_status="unknown",
        pqc_direction="Verify whether declared dependency is actively invoked and check vendor PQC roadmap",
        rationale=(
            "A third-party cryptographic package is declared in dependency manifests. A library import "
            "or dependency alone does not prove which algorithms are reachable in runtime execution."
        ),
        limitation="Manifest parsing records declared version constraints; transitive dependencies require lockfile/SBOM analysis.",
        reference_ids=("ECMA-424-CBOM", "NIST-CSWP-39"),
    ),
}


def get_rule(rule_id: str) -> RuleDefinition:
    """Return a rule definition by ID, raising KeyError if unknown."""
    return RULE_CATALOG[rule_id]


def export_rules_json(target_path: str | Path) -> None:
    """Write versioned rules catalog to JSON for auditability."""
    payload: dict[str, Any] = {
        "ruleset_version": "1.0.0",
        "rules": {
            rid: {
                "rule_id": r.rule_id,
                "title": r.title,
                "category": r.category,
                "severity": r.severity,
                "quantum_status": r.quantum_status,
                "pqc_direction": r.pqc_direction,
                "rationale": r.rationale,
                "limitation": r.limitation,
                "reference_ids": list(r.reference_ids),
            }
            for rid, r in RULE_CATALOG.items()
        },
    }
    Path(target_path).write_text(json.dumps(payload, indent=2), encoding="utf-8")
