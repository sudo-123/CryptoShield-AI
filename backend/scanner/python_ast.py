"""AST-based static scanner for Python source files (never executes target code)."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Any

from backend.scanner.secret_redactor import redact_snippet, scan_lines_for_secrets


@dataclass
class RawDetection:
    file_alias: str
    line: int
    column: int | None
    api: str
    algorithm: str
    family: str
    purpose: str
    library: str
    parameters: dict[str, Any] = field(default_factory=dict)
    rule_ids: list[str] = field(default_factory=list)
    confidence: str = "high"
    detection_layer: str = "python_ast"
    snippet_redacted: str = ""
    snippet_hash: str = ""
    secrets_redacted: bool = False
    unverified_reason: str = ""


def _resolve_dotted_name(node: ast.AST, aliases: dict[str, str]) -> str:
    """Resolve Attribute/Name chains into canonical dotted module.symbol names."""
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        base = aliases.get(cur.id, cur.id)
        parts.append(base)
        return ".".join(reversed(parts))
    return ""


def _extract_const(node: ast.AST | None, env: dict[str, Any]) -> Any:
    if node is None:
        return None
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name) and node.id in env:
        return env[node.id]
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _resolve_dotted_name(node.func, {})
    return None


def _get_kw_or_pos(call: ast.Call, kw_name: str, pos_idx: int, env: dict[str, Any]) -> Any:
    for kw in call.keywords:
        if kw.arg == kw_name:
            return _extract_const(kw.value, env)
    if pos_idx < len(call.args):
        return _extract_const(call.args[pos_idx], env)
    return None


class _PythonCryptoVisitor(ast.NodeVisitor):
    """AST visitor detecting cryptographic APIs while ignoring comments/docstrings."""

    def __init__(self, file_alias: str, source: str) -> None:
        self.file_alias = file_alias
        self.source = source
        self.lines = source.splitlines()
        self.aliases: dict[str, str] = {}
        self.constants: dict[str, Any] = {}
        self.detections: list[RawDetection] = []
        self.crypto_imported = False

    def _snippet(self, lineno: int) -> tuple[str, bool, str]:
        idx = max(0, min(len(self.lines) - 1, lineno - 1))
        line_text = self.lines[idx] if self.lines else ""
        return redact_snippet(line_text)

    def _add(
        self,
        node: ast.AST,
        api: str,
        algorithm: str,
        family: str,
        purpose: str,
        library: str,
        rule_ids: list[str],
        parameters: dict[str, Any] | None = None,
        confidence: str = "high",
        unverified_reason: str = "",
    ) -> None:
        lineno = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", None)
        snip, was_redacted, snip_hash = self._snippet(lineno)
        self.detections.append(
            RawDetection(
                file_alias=self.file_alias,
                line=lineno,
                column=col,
                api=api,
                algorithm=algorithm,
                family=family,
                purpose=purpose,
                library=library,
                parameters=parameters or {},
                rule_ids=rule_ids,
                confidence=confidence,
                detection_layer="python_ast",
                snippet_redacted=snip,
                snippet_hash=snip_hash,
                secrets_redacted=was_redacted,
                unverified_reason=unverified_reason,
            )
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name.split(".")[0]
            self.aliases[local] = alias.name
            if any(k in alias.name.lower() for k in ("crypto", "hashlib", "oqs", "pqcrypto", "ssl", "nacl", "kyber", "dilithium")):
                self.crypto_imported = True
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            local = alias.asname or alias.name
            full = f"{mod}.{alias.name}" if mod else alias.name
            self.aliases[local] = full
            if any(k in full.lower() for k in ("crypto", "hashlib", "oqs", "pqcrypto", "ssl", "nacl", "kyber", "dilithium")):
                self.crypto_imported = True
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Constant):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.constants[target.id] = node.value.value
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        canonical = _resolve_dotted_name(node.func, self.aliases)
        low = canonical.lower()

        # 1. Dynamic / ambiguous cryptographic invocation checks
        if canonical in {"importlib.import_module", "__import__"}:
            arg0 = _extract_const(node.args[0], self.constants) if node.args else None
            if arg0 is None or (isinstance(arg0, str) and any(k in arg0.lower() for k in ("crypt", "oqs", "hash", "cipher", "rsa", "ecc"))):
                self._add(
                    node,
                    api=canonical,
                    algorithm="UNKNOWN_DYNAMIC",
                    family="Unverified",
                    purpose="dynamic_import",
                    library=str(arg0 or "dynamic"),
                    rule_ids=["RULE-UNVERIFIED-001"],
                    confidence="unverified",
                    unverified_reason="Dynamic module import cannot be statically resolved to an algorithm.",
                )
                self.generic_visit(node)
                return

        if canonical == "getattr" and len(node.args) >= 2:
            target_name = _resolve_dotted_name(node.args[0], self.aliases).lower()
            attr_val = _extract_const(node.args[1], self.constants)
            if any(k in target_name for k in ("hashlib", "crypto", "cipher", "oqs")) and attr_val is None:
                self._add(
                    node,
                    api="getattr",
                    algorithm="UNKNOWN_DYNAMIC",
                    family="Unverified",
                    purpose="dynamic_attribute_lookup",
                    library=target_name,
                    rule_ids=["RULE-UNVERIFIED-001"],
                    confidence="unverified",
                    unverified_reason="Dynamic attribute lookup on cryptographic module cannot be resolved statically.",
                )
                self.generic_visit(node)
                return

        # 2. RSA detection (cryptography & PyCryptodome)
        if canonical.endswith("rsa.generate_private_key") or canonical.endswith("RSA.generate"):
            key_size = _get_kw_or_pos(
                node,
                "key_size" if "generate_private_key" in canonical else "bits",
                1 if "generate_private_key" in canonical else 0,
                self.constants,
            )
            lib = "cryptography" if "cryptography" in low else "pycryptodome"
            rules = ["RULE-RSA-001"]
            params: dict[str, Any] = {}
            if isinstance(key_size, int):
                params["key_size"] = key_size
                if key_size < 2048:
                    rules.append("RULE-RSA-WEAK-002")
            else:
                params["key_size"] = "unknown"
            algo = f"RSA-{key_size}" if isinstance(key_size, int) else "RSA"
            self._add(
                node,
                api=canonical,
                algorithm=algo,
                family="RSA",
                purpose="key_generation",
                library=lib,
                rule_ids=rules,
                parameters=params,
                confidence="high" if isinstance(key_size, int) else "medium",
            )

        # RSA Padding checks
        elif "padding.PKCS1v15" in canonical or "PKCS1_v1_5.new" in canonical:
            self._add(
                node,
                api=canonical,
                algorithm="RSA-PKCS1v15",
                family="RSA",
                purpose="padding",
                library="cryptography" if "cryptography" in low else "pycryptodome",
                rule_ids=["RULE-RSA-PADDING-003"],
                parameters={"padding": "PKCS1v15"},
                confidence="high",
            )

        # 3. ECC / ECDH / ECDSA / EdDSA
        elif canonical.endswith("ec.generate_private_key") or canonical.endswith("ECC.generate"):
            curve = _get_kw_or_pos(node, "curve", 0, self.constants)
            curve_str = str(curve) if curve else "unknown"
            rules = ["RULE-ECC-001"]
            if any(w in curve_str.lower() for w in ("192", "160", "secp112", "sect163")):
                rules.append("RULE-ECC-WEAK-002")
            self._add(
                node,
                api=canonical,
                algorithm=f"ECC ({curve_str})" if curve else "ECC",
                family="ECC",
                purpose="key_generation",
                library="cryptography" if "cryptography" in low else "pycryptodome",
                rule_ids=rules,
                parameters={"curve": curve_str},
                confidence="high" if curve else "medium",
            )

        elif canonical.endswith("ec.ECDH") or ".ECDH" in canonical:
            self._add(
                node,
                api=canonical,
                algorithm="ECDH",
                family="ECC",
                purpose="key_agreement",
                library="cryptography",
                rule_ids=["RULE-ECDH-001"],
                confidence="high",
            )

        elif canonical.endswith("ec.ECDSA") or "DSS.new" in canonical:
            self._add(
                node,
                api=canonical,
                algorithm="ECDSA",
                family="ECC",
                purpose="digital_signature",
                library="cryptography" if "cryptography" in low else "pycryptodome",
                rule_ids=["RULE-ECDSA-001"],
                confidence="high",
            )

        elif "ed25519" in low and ("generate" in low or "from_private_bytes" in low or "signingkey" in low):
            self._add(
                node,
                api=canonical,
                algorithm="Ed25519",
                family="EdDSA",
                purpose="digital_signature",
                library="nacl" if "nacl" in low else "cryptography",
                rule_ids=["RULE-EDDSA-001"],
                parameters={"curve": "Ed25519"},
                confidence="high",
            )

        elif "ed448" in low and ("generate" in low or "from_private_bytes" in low):
            self._add(
                node,
                api=canonical,
                algorithm="Ed448",
                family="EdDSA",
                purpose="digital_signature",
                library="cryptography",
                rule_ids=["RULE-EDDSA-001"],
                parameters={"curve": "Ed448"},
                confidence="high",
            )

        # 4. Symmetric Ciphers (AES, DES, 3DES, ARC4)
        elif canonical.endswith("algorithms.AES") or canonical.endswith("AES.new"):
            mode = _get_kw_or_pos(node, "mode", 1, self.constants)
            mode_str = str(mode) if mode else "unknown"
            rules = ["RULE-AES-001"]
            if "ecb" in mode_str.lower():
                rules.append("RULE-AES-MODE-002")
            self._add(
                node,
                api=canonical,
                algorithm="AES",
                family="AES",
                purpose="symmetric_encryption",
                library="cryptography" if "cryptography" in low else "pycryptodome",
                rule_ids=rules,
                parameters={"mode": mode_str},
                confidence="high",
            )

        elif canonical.endswith("modes.ECB"):
            self._add(
                node,
                api=canonical,
                algorithm="AES-ECB",
                family="AES",
                purpose="cipher_mode",
                library="cryptography",
                rule_ids=["RULE-AES-MODE-002"],
                parameters={"mode": "ECB"},
                confidence="high",
            )

        elif canonical.endswith("modes.GCM"):
            self._add(
                node,
                api=canonical,
                algorithm="AES-GCM",
                family="AES",
                purpose="authenticated_encryption",
                library="cryptography",
                rule_ids=["RULE-AES-001"],
                parameters={"mode": "GCM"},
                confidence="high",
            )

        elif any(
            canonical.endswith(sfx)
            for sfx in ("algorithms.TripleDES", "DES.new", "DES3.new", "ARC4.new", "Blowfish.new")
        ):
            alg_name = canonical.split(".")[-2] if canonical.endswith(".new") else "3DES"
            self._add(
                node,
                api=canonical,
                algorithm=alg_name.upper(),
                family="Legacy Symmetric",
                purpose="symmetric_encryption",
                library="cryptography" if "cryptography" in low else "pycryptodome",
                rule_ids=["RULE-DES-001"],
                confidence="high",
            )

        # 5. Hash functions (SHA-2, SHA-1, MD5)
        elif canonical in {
            "hashlib.sha256",
            "hashlib.sha384",
            "hashlib.sha512",
            "cryptography.hazmat.primitives.hashes.SHA256",
            "cryptography.hazmat.primitives.hashes.SHA384",
            "cryptography.hazmat.primitives.hashes.SHA512",
            "Crypto.Hash.SHA256.new",
        } or canonical.endswith(("hashes.SHA256", "hashes.SHA384", "hashes.SHA512")):
            alg = canonical.split(".")[-1].replace("new", "SHA256").upper()
            if alg == "NEW":
                alg = "SHA256"
            self._add(
                node,
                api=canonical,
                algorithm=alg,
                family="SHA-2",
                purpose="hashing",
                library="hashlib" if "hashlib" in low else "cryptography",
                rule_ids=["RULE-HASH-SHA2-001"],
                confidence="high",
            )

        elif canonical in {"hashlib.sha1", "hashlib.md5"} or canonical.endswith(("hashes.SHA1", "hashes.MD5", "SHA1.new", "MD5.new")):
            alg = "MD5" if "md5" in low else "SHA-1"
            self._add(
                node,
                api=canonical,
                algorithm=alg,
                family="Legacy Hash",
                purpose="hashing",
                library="hashlib" if "hashlib" in low else "cryptography",
                rule_ids=["RULE-HASH-SHA1-001"],
                confidence="high",
            )

        elif canonical == "hashlib.new":
            alg_arg = _get_kw_or_pos(node, "name", 0, self.constants)
            if isinstance(alg_arg, str):
                alg_low = alg_arg.lower()
                if alg_low in {"md5", "sha1", "sha-1"}:
                    self._add(
                        node,
                        api=canonical,
                        algorithm=alg_arg.upper(),
                        family="Legacy Hash",
                        purpose="hashing",
                        library="hashlib",
                        rule_ids=["RULE-HASH-SHA1-001"],
                        confidence="high",
                    )
                elif alg_low in {"sha256", "sha384", "sha512"}:
                    self._add(
                        node,
                        api=canonical,
                        algorithm=alg_arg.upper(),
                        family="SHA-2",
                        purpose="hashing",
                        library="hashlib",
                        rule_ids=["RULE-HASH-SHA2-001"],
                        confidence="high",
                    )
                else:
                    self._add(
                        node,
                        api=canonical,
                        algorithm=alg_arg,
                        family="Hash",
                        purpose="hashing",
                        library="hashlib",
                        rule_ids=["RULE-UNVERIFIED-001"],
                        confidence="unverified",
                        unverified_reason=f"Hash algorithm '{alg_arg}' is outside evaluated rule catalog.",
                    )
            else:
                self._add(
                    node,
                    api=canonical,
                    algorithm="UNKNOWN_HASH",
                    family="Unverified",
                    purpose="hashing",
                    library="hashlib",
                    rule_ids=["RULE-UNVERIFIED-001"],
                    confidence="unverified",
                    unverified_reason="Dynamic hash algorithm argument in hashlib.new().",
                )

        # 6. Post-Quantum Cryptography (ML-KEM, ML-DSA, SLH-DSA / liboqs / pqcrypto)
        elif any(k in low for k in ("keyencapsulation", "ml_kem", "mlkem", "kyber")):
            alg_param = _get_kw_or_pos(node, "alg_name", 0, self.constants)
            alg_label = str(alg_param) if isinstance(alg_param, str) else "ML-KEM"
            self._add(
                node,
                api=canonical,
                algorithm=alg_label,
                family="ML-KEM (FIPS 203)",
                purpose="key_encapsulation",
                library=canonical.split(".")[0],
                rule_ids=["RULE-PQC-MLKEM-001"],
                parameters={"parameter_set": alg_label},
                confidence="high" if isinstance(alg_param, str) else "medium",
            )

        elif any(k in low for k in ("oqs.signature", "ml_dsa", "mldsa", "dilithium", "slh_dsa", "slhdsa", "sphincs")):
            alg_param = _get_kw_or_pos(node, "alg_name", 0, self.constants)
            alg_label = str(alg_param) if isinstance(alg_param, str) else (
                "SLH-DSA" if ("slh" in low or "sphincs" in low) else "ML-DSA"
            )
            is_slh = "slh" in alg_label.lower() or "sphincs" in alg_label.lower()
            self._add(
                node,
                api=canonical,
                algorithm=alg_label,
                family="SLH-DSA (FIPS 205)" if is_slh else "ML-DSA (FIPS 204)",
                purpose="digital_signature",
                library=canonical.split(".")[0],
                rule_ids=["RULE-PQC-SLHDSA-001" if is_slh else "RULE-PQC-MLDSA-001"],
                parameters={"parameter_set": alg_label},
                confidence="high" if isinstance(alg_param, str) else "medium",
            )

        # 7. Legacy TLS checks
        elif "sslcontext" in low or "wrap_socket" in low:
            src_line = self.lines[node.lineno - 1] if node.lineno <= len(self.lines) else ""
            if any(legacy in src_line for legacy in ("TLSv1_1", "PROTOCOL_TLSv1", "PROTOCOL_SSLv3", "PROTOCOL_SSLv2")):
                self._add(
                    node,
                    api=canonical,
                    algorithm="TLS < 1.2",
                    family="TLS",
                    purpose="transport_security",
                    library="ssl",
                    rule_ids=["RULE-TLS-LEGACY-001"],
                    confidence="high",
                )

        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        # Detect opaque crypto wrapper functions when no concrete crypto API is resolved inside
        low_name = node.name.lower()
        crypto_hint = any(k in low_name for k in ("rsa", "ecdsa", "encrypt", "decrypt", "cipher", "pqc"))
        if crypto_hint:
            body_text = ast.get_source_segment(self.source, node) or ""
            # Check if body delegates to opaque callback/getattr/subprocess/external hook without known API
            has_known = any(
                tok in body_text
                for tok in (
                    "generate_private_key",
                    "RSA.generate",
                    "ECC.generate",
                    "AES",
                    "DES",
                    "sha256",
                    "sha1",
                    "md5",
                    "KeyEncapsulation",
                    "ML-KEM",
                    "ML-DSA",
                    "SLH-DSA",
                )
            )
            has_opaque_call = any(
                isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in {"getattr", "eval", "exec"}
                for n in ast.walk(node)
            ) or (self.crypto_imported and not has_known and "return " in body_text and "(" in body_text)
            if has_opaque_call and not has_known:
                self._add(
                    node,
                    api=f"def {node.name}(...)",
                    algorithm="UNVERIFIED_WRAPPER",
                    family="Unverified",
                    purpose="wrapper_function",
                    library="unknown",
                    rule_ids=["RULE-UNVERIFIED-001"],
                    confidence="unverified",
                    unverified_reason=(
                        f"Wrapper function '{node.name}' appears cryptographic by name/import context "
                        "but concrete algorithm could not be statically resolved."
                    ),
                )
        self.generic_visit(node)


def scan_python_source(file_alias: str, source: str) -> list[RawDetection]:
    """Parse Python source with ast.parse (read-only) and return RawDetections."""
    detections: list[RawDetection] = []
    try:
        tree = ast.parse(source, filename=file_alias)
    except SyntaxError as exc:
        snip, was_redacted, snip_hash = redact_snippet(source.splitlines()[0] if source.splitlines() else "")
        detections.append(
            RawDetection(
                file_alias=file_alias,
                line=exc.lineno or 1,
                column=exc.offset,
                api="ast.parse",
                algorithm="UNVERIFIED_SYNTAX",
                family="Unverified",
                purpose="parse_error",
                library="python",
                rule_ids=["RULE-UNVERIFIED-001"],
                confidence="unverified",
                detection_layer="python_ast",
                snippet_redacted=snip,
                snippet_hash=snip_hash,
                secrets_redacted=was_redacted,
                unverified_reason=f"Python syntax error prevented AST parsing: {exc.msg}",
            )
        )
        return detections

    visitor = _PythonCryptoVisitor(file_alias, source)
    visitor.visit(tree)
    detections.extend(visitor.detections)

    # Secret hygiene pass (never stores raw secret values)
    for line_no, kind, redacted_preview in scan_lines_for_secrets(source):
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
                library="source",
                parameters={"redacted": True},
                rule_ids=["RULE-SECRET-KEY-001"],
                confidence="high",
                detection_layer="secret_redactor",
                snippet_redacted=redacted_preview,
                snippet_hash=snip_hash,
                secrets_redacted=True,
            )
        )

    return detections
