"""CycloneDX-compatible CBOM generator & validator (ECMA-424 / v1.6 aligned)."""

from __future__ import annotations

import uuid
from typing import Any

from backend import __ruleset_version__, __scanner_version__
from backend.models import CryptoAsset, ScanResult


def _map_primitive(asset: CryptoAsset) -> str:
    fam = asset.family.lower()
    purpose = asset.purpose.lower()
    if "kem" in fam or "key_encapsulation" in purpose:
        return "kem"
    if "signature" in purpose or "ecdsa" in asset.algorithm.lower() or "eddsa" in fam or "ml-dsa" in fam or "slh-dsa" in fam:
        return "signature"
    if "key_agreement" in purpose or "ecdh" in asset.algorithm.lower():
        return "key-agree"
    if "hash" in purpose or "sha" in fam:
        return "hash"
    if "aes" in fam or "symmetric" in fam:
        return "ae" if "gcm" in str(asset.parameters).lower() else "block-cipher"
    if "rsa" in fam or "ecc" in fam:
        return "pke"
    return "other"


def _map_crypto_functions(purpose: str) -> list[str]:
    p = purpose.lower()
    if "key_generation" in p:
        return ["keygen"]
    if "key_encapsulation" in p:
        return ["encapsulate", "decapsulate"]
    if "key_agreement" in p:
        return ["keyderive"]
    if "signature" in p:
        return ["sign", "verify"]
    if "hashing" in p:
        return ["digest"]
    if "encryption" in p:
        return ["encrypt", "decrypt"]
    return ["other"]


def generate_cbom(scan: ScanResult) -> dict[str, Any]:
    """Build a CycloneDX 1.6 / ECMA-424 compatible CBOM JSON document with explicit conformance notes."""
    serial = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'cryptoshield:{scan.scan_id}')}"

    components: list[dict[str, Any]] = []
    dependencies: list[dict[str, Any]] = []
    seen_libs: dict[str, str] = {}

    # Library components from declared/detected dependencies
    for dep in scan.dependencies:
        lib_ref = f"pkg:{dep.package}@{dep.version}"
        if lib_ref not in seen_libs:
            seen_libs[lib_ref] = dep.package
            components.append(
                {
                    "type": "library",
                    "bom-ref": lib_ref,
                    "name": dep.package,
                    "version": dep.version,
                    "properties": [
                        {"name": "cryptoshield:pqc_support_status", "value": dep.pqc_support_status},
                        {"name": "cryptoshield:source_file", "value": dep.source_file},
                    ],
                }
            )

    # Cryptographic asset components
    for asset in scan.assets:
        if asset.family == "Secret Hygiene" or asset.family == "Cryptographic Dependency":
            # Secret findings are hygiene issues, not valid cryptographic algorithm components
            continue

        bom_ref = f"crypto:{asset.asset_id}:{asset.algorithm.lower().replace(' ', '-')}"
        algo_props: dict[str, Any] = {
            "primitive": _map_primitive(asset),
            "cryptoFunctions": _map_crypto_functions(asset.purpose),
        }
        if "key_size" in asset.parameters and isinstance(asset.parameters["key_size"], int):
            algo_props["parameterSetIdentifier"] = str(asset.parameters["key_size"])
        elif "curve" in asset.parameters:
            algo_props["curve"] = str(asset.parameters["curve"])
        elif "parameter_set" in asset.parameters:
            algo_props["parameterSetIdentifier"] = str(asset.parameters["parameter_set"])

        if "mode" in asset.parameters and asset.parameters["mode"] != "unknown":
            algo_props["mode"] = str(asset.parameters["mode"]).lower()

        comp: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": asset.algorithm,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": algo_props,
            },
            "evidence": {
                "occurrences": [
                    {
                        "location": asset.file_alias,
                        "line": asset.line,
                    }
                ]
            },
            "properties": [
                {"name": "cryptoshield:asset_id", "value": asset.asset_id},
                {"name": "cryptoshield:family", "value": asset.family},
                {"name": "cryptoshield:quantum_status", "value": asset.quantum_status},
                {"name": "cryptoshield:confidence", "value": asset.confidence},
                {"name": "cryptoshield:pqc_direction", "value": asset.pqc_replacement_direction},
            ],
        }
        components.append(comp)

        # Link library dependency if mapped
        matching_deps = [d for d in scan.dependencies if d.asset_id == asset.asset_id]
        if matching_deps:
            dependencies.append(
                {
                    "ref": bom_ref,
                    "dependsOn": [f"pkg:{d.package}@{d.version}" for d in matching_deps],
                }
            )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": scan.timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "CyberEDT CryptoShield AI",
                        "version": __scanner_version__,
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": scan.project_name,
                "bom-ref": f"app:{scan.project_id}",
            },
            "properties": [
                {"name": "cryptoshield:ruleset_version", "value": __ruleset_version__},
                {
                    "name": "cryptoshield:conformance_note",
                    "value": (
                        "CycloneDX 1.6 / ECMA-424 compatible structural target. Custom "
                        "cryptoshield:* properties capture OJT-specific quantum status, confidence, "
                        "and PQC direction; full external JSON-schema certification is not claimed."
                    ),
                },
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }


def validate_cbom_structure(cbom: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validate structural conformance of generated CBOM JSON against core CycloneDX requirements."""
    errors: list[str] = []
    if cbom.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat must equal 'CycloneDX'.")
    if cbom.get("specVersion") not in {"1.6", "1.7"}:
        errors.append("specVersion must be 1.6 or 1.7 for native CBOM cryptoProperties.")
    serial = str(cbom.get("serialNumber", ""))
    if not serial.startswith("urn:uuid:"):
        errors.append("serialNumber must start with 'urn:uuid:'.")
    if "metadata" not in cbom or not isinstance(cbom["metadata"], dict):
        errors.append("metadata object is required.")
    comps = cbom.get("components")
    if not isinstance(comps, list):
        errors.append("components array is required.")
    else:
        for idx, c in enumerate(comps):
            if not c.get("type") or not c.get("name") or not c.get("bom-ref"):
                errors.append(f"Component at index {idx} missing required type/name/bom-ref.")
            if c.get("type") == "cryptographic-asset":
                cp = c.get("cryptoProperties", {})
                if cp.get("assetType") != "algorithm" or "algorithmProperties" not in cp:
                    errors.append(f"Cryptographic component {c.get('bom-ref')} missing algorithmProperties.")
    return len(errors) == 0, errors
