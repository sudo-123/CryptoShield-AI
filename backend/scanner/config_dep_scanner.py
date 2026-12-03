"""Dependency manifest, configuration, and metadata-only PEM scanner."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from backend.scanner.python_ast import RawDetection
from backend.scanner.secret_redactor import redact_snippet, scan_lines_for_secrets

KNOWN_CRYPTO_PACKAGES: dict[str, dict[str, str]] = {
    "cryptography": {"pqc_support": "partial_or_version_dependent", "notes": "Standard Python crypto library"},
    "pycryptodome": {"pqc_support": "none_verified", "notes": "Classical symmetric/asymmetric suite"},
    "pycryptodomex": {"pqc_support": "none_verified", "notes": "Classical symmetric/asymmetric suite"},
    "pyopenssl": {"pqc_support": "depends_on_openssl", "notes": "OpenSSL Python bindings"},
    "paramiko": {"pqc_support": "none_verified", "notes": "SSH protocol implementation"},
    "pynacl": {"pqc_support": "none_verified", "notes": "NaCl / Ed25519 / Curve25519 bindings"},
    "liboqs-python": {"pqc_support": "pqc_capable", "notes": "Open Quantum Safe Python wrapper (ML-KEM, ML-DSA, SLH-DSA)"},
    "pqcrypto": {"pqc_support": "pqc_capable", "notes": "Post-quantum cryptography primitives"},
    "jose": {"pqc_support": "none_verified", "notes": "JWT/JWS/JWE implementation"},
    "jsonwebtoken": {"pqc_support": "none_verified", "notes": "JWT signing/verification (RSA/ECDSA/HMAC)"},
    "node-forge": {"pqc_support": "none_verified", "notes": "JavaScript TLS/RSA/PKI toolkit"},
    "elliptic": {"pqc_support": "none_verified", "notes": "JavaScript elliptic curve cryptography"},
    "crypto-js": {"pqc_support": "none_verified", "notes": "JavaScript symmetric/hash utilities"},
    "mlkem": {"pqc_support": "pqc_capable", "notes": "JavaScript FIPS 203 ML-KEM implementation"},
    "@noble/post-quantum": {"pqc_support": "pqc_capable", "notes": "Audited JS ML-KEM, ML-DSA, SLH-DSA"},
}

LEGACY_TLS_CONF_RE = re.compile(r"\b(SSLv2|SSLv3|TLSv1(?:\.0|\.1)?(?![.\d])|TLS_RSA_WITH_3DES|RC4)\b", re.IGNORECASE)


@dataclass
class ParsedDependency:
    package: str
    version: str
    source_file: str
    pqc_support_status: str


def scan_manifest_or_config(file_alias: str, content: str) -> tuple[list[RawDetection], list[ParsedDependency]]:
    """Inspect dependency manifests, TLS configs, and PEM headers safely."""
    detections: list[RawDetection] = []
    deps: list[ParsedDependency] = []
    lower_name = file_alias.lower()

    # 1. requirements.txt
    if lower_name.endswith("requirements.txt") or lower_name.endswith("requirements-dev.txt"):
        for idx, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = re.match(r"^([A-Za-z0-9_.\-]+)\s*([=<>!~].+)?$", stripped)
            if not m:
                continue
            pkg = m.group(1).lower()
            ver = (m.group(2) or "unspecified").strip()
            if pkg in KNOWN_CRYPTO_PACKAGES:
                info = KNOWN_CRYPTO_PACKAGES[pkg]
                deps.append(
                    ParsedDependency(
                        package=pkg,
                        version=ver,
                        source_file=file_alias,
                        pqc_support_status=info["pqc_support"],
                    )
                )
                snip, _, snip_hash = redact_snippet(stripped)
                detections.append(
                    RawDetection(
                        file_alias=file_alias,
                        line=idx,
                        column=0,
                        api=f"manifest:{pkg}",
                        algorithm=f"Dependency ({pkg})",
                        family="Cryptographic Dependency",
                        purpose="dependency_declaration",
                        library=pkg,
                        parameters={"version": ver, "pqc_support": info["pqc_support"]},
                        rule_ids=["RULE-DEP-CRYPTO-001"],
                        confidence="medium",
                        detection_layer="config_dep",
                        snippet_redacted=snip,
                        snippet_hash=snip_hash,
                    )
                )
        return detections, deps

    # 2. package.json
    if lower_name.endswith("package.json"):
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return detections, deps
        for sec in ("dependencies", "devDependencies"):
            block = data.get(sec, {})
            if not isinstance(block, dict):
                continue
            for pkg, ver in block.items():
                pkg_low = pkg.lower()
                if pkg_low in KNOWN_CRYPTO_PACKAGES:
                    info = KNOWN_CRYPTO_PACKAGES[pkg_low]
                    deps.append(
                        ParsedDependency(
                            package=pkg,
                            version=str(ver),
                            source_file=file_alias,
                            pqc_support_status=info["pqc_support"],
                        )
                    )
                    snip, _, snip_hash = redact_snippet(f'"{pkg}": "{ver}"')
                    detections.append(
                        RawDetection(
                            file_alias=file_alias,
                            line=1,
                            column=0,
                            api=f"package.json:{pkg}",
                            algorithm=f"Dependency ({pkg})",
                            family="Cryptographic Dependency",
                            purpose="dependency_declaration",
                            library=pkg,
                            parameters={"version": str(ver), "pqc_support": info["pqc_support"]},
                            rule_ids=["RULE-DEP-CRYPTO-001"],
                            confidence="medium",
                            detection_layer="config_dep",
                            snippet_redacted=snip,
                            snippet_hash=snip_hash,
                        )
                    )
        return detections, deps

    # 3. PEM files (metadata/header check only; NEVER store private key contents)
    if lower_name.endswith(".pem"):
        for idx, line in enumerate(content.splitlines(), start=1):
            if "PRIVATE KEY-----" in line and "BEGIN" in line:
                detections.append(
                    RawDetection(
                        file_alias=file_alias,
                        line=idx,
                        column=0,
                        api="PEM_PRIVATE_KEY_FILE",
                        algorithm="HARDCODED_SECRET",
                        family="Secret Hygiene",
                        purpose="private_key_file",
                        library="pem",
                        parameters={"redacted": True},
                        rule_ids=["RULE-SECRET-KEY-001"],
                        confidence="high",
                        detection_layer="secret_redactor",
                        snippet_redacted="[REDACTED_PRIVATE_KEY_HEADER]",
                        snippet_hash="pem-redacted",
                        secrets_redacted=True,
                    )
                )
        return detections, deps

    # 4. TLS / Config files (.conf, .yml, .yaml, .json, .ini, .cfg)
    for idx, line in enumerate(content.splitlines(), start=1):
        if line.strip().startswith(("#", "//", ";")):
            continue
        m = LEGACY_TLS_CONF_RE.search(line)
        if m:
            snip, was_redacted, snip_hash = redact_snippet(line)
            detections.append(
                RawDetection(
                    file_alias=file_alias,
                    line=idx,
                    column=m.start(),
                    api="config:tls_protocol",
                    algorithm=m.group(1),
                    family="TLS",
                    purpose="transport_security",
                    library="config",
                    parameters={"protocol_token": m.group(1)},
                    rule_ids=["RULE-TLS-LEGACY-001"],
                    confidence="high",
                    detection_layer="config_dep",
                    snippet_redacted=snip,
                    snippet_hash=snip_hash,
                    secrets_redacted=was_redacted,
                )
            )

    # Check config files for accidental hardcoded secrets too
    for line_no, kind, redacted_preview in scan_lines_for_secrets(content):
        _, _, snip_hash = redact_snippet(redacted_preview)
        detections.append(
            RawDetection(
                file_alias=file_alias,
                line=line_no,
                column=0,
                api=kind,
                algorithm="HARDCODED_SECRET",
                family="Secret Hygiene",
                purpose="key_or_secret_material",
                library="config",
                parameters={"redacted": True},
                rule_ids=["RULE-SECRET-KEY-001"],
                confidence="high",
                detection_layer="secret_redactor",
                snippet_redacted=redacted_preview,
                snippet_hash=snip_hash,
                secrets_redacted=True,
            )
        )

    return detections, deps
