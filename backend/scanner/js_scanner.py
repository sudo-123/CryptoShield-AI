"""Syntax- and comment-aware JavaScript/TypeScript cryptographic scanner."""

from __future__ import annotations

import re

from backend.scanner.python_ast import RawDetection
from backend.scanner.secret_redactor import redact_snippet, scan_lines_for_secrets

# Track JS crypto library imports/requires
JS_IMPORT_RE = re.compile(
    r"""(?:import\s+.*?\s+from\s+|require\s*\(\s*)["']([^"']+)["']\)?"""
)
DYNAMIC_REQUIRE_RE = re.compile(r"""require\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)""")

CRYPTO_JS_LIBS = (
    "crypto",
    "node:crypto",
    "jose",
    "node-forge",
    "elliptic",
    "crypto-js",
    "mlkem",
    "crystals-kyber",
    "@noble/post-quantum",
    "liboqs",
)


def strip_js_comments_preserve_lines(source: str) -> str:
    """Strip // and /* */ comments while keeping newline count identical for exact line numbers."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_single = False
    in_double = False
    in_template = False

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if in_single:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue

        if in_double:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue

        if in_template:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == "`":
                in_template = False
            i += 1
            continue

        if ch == "/" and nxt == "/":
            # Line comment: consume until newline
            while i < n and source[i] != "\n":
                i += 1
            continue

        if ch == "/" and nxt == "*":
            # Block comment: preserve newlines only
            i += 2
            while i < n - 1 and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue

        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "`":
            in_template = True

        out.append(ch)
        i += 1

    return "".join(out)


def scan_js_source(file_alias: str, source: str) -> list[RawDetection]:
    """Scan JavaScript/TypeScript code with comment stripping and API context validation."""
    cleaned = strip_js_comments_preserve_lines(source)
    orig_lines = source.splitlines()
    clean_lines = cleaned.splitlines()

    imported_libs: set[str] = set()
    for match in JS_IMPORT_RE.finditer(cleaned):
        mod = match.group(1)
        if any(lib in mod.lower() for lib in CRYPTO_JS_LIBS):
            imported_libs.add(mod)

    has_web_crypto = "crypto.subtle" in cleaned or "window.crypto" in cleaned or "globalThis.crypto" in cleaned
    has_crypto_context = bool(imported_libs) or has_web_crypto

    detections: list[RawDetection] = []

    def _emit(
        line_no: int,
        api: str,
        algorithm: str,
        family: str,
        purpose: str,
        library: str,
        rule_ids: list[str],
        parameters: dict | None = None,
        confidence: str = "high",
        unverified_reason: str = "",
    ) -> None:
        raw_line = orig_lines[line_no - 1] if 0 < line_no <= len(orig_lines) else ""
        snip, was_redacted, snip_hash = redact_snippet(raw_line)
        detections.append(
            RawDetection(
                file_alias=file_alias,
                line=line_no,
                column=0,
                api=api,
                algorithm=algorithm,
                family=family,
                purpose=purpose,
                library=library,
                parameters=parameters or {},
                rule_ids=rule_ids,
                confidence=confidence,
                detection_layer="js_syntax",
                snippet_redacted=snip,
                snippet_hash=snip_hash,
                secrets_redacted=was_redacted,
                unverified_reason=unverified_reason,
            )
        )

    for idx, line in enumerate(clean_lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue

        # Dynamic require check
        dyn_req = DYNAMIC_REQUIRE_RE.search(line)
        if dyn_req and ("crypt" in dyn_req.group(1).lower() or "algo" in dyn_req.group(1).lower()):
            _emit(
                idx,
                api="require(dynamic)",
                algorithm="UNKNOWN_DYNAMIC",
                family="Unverified",
                purpose="dynamic_import",
                library="dynamic",
                rule_ids=["RULE-UNVERIFIED-001"],
                confidence="unverified",
                unverified_reason=f"Dynamic require({dyn_req.group(1)}) cannot be statically resolved.",
            )
            continue

        # Only evaluate crypto APIs if crypto context exists on the file or line
        line_has_api = has_crypto_context or any(
            tok in line for tok in ("crypto.", "CryptoJS.", "forge.", "MlKem", "ml_dsa", "slh_dsa", "ec.genKeyPair")
        )
        if not line_has_api:
            continue

        # 1. Node crypto.generateKeyPair / generateKeyPairSync
        if "generateKeyPair" in line:
            window = "\n".join(clean_lines[idx - 1 : min(len(clean_lines), idx + 5)])
            if re.search(r"""['"]rsa['"]""", window, re.I):
                mod_m = re.search(r"modulusLength\s*:\s*(\d+)", window)
                ksize = int(mod_m.group(1)) if mod_m else None
                rules = ["RULE-RSA-001"]
                if ksize is not None and ksize < 2048:
                    rules.append("RULE-RSA-WEAK-002")
                _emit(
                    idx,
                    api="crypto.generateKeyPair*",
                    algorithm=f"RSA-{ksize}" if ksize else "RSA",
                    family="RSA",
                    purpose="key_generation",
                    library="node:crypto",
                    rule_ids=rules,
                    parameters={"key_size": ksize or "unknown"},
                    confidence="high" if ksize else "medium",
                )
            elif re.search(r"""['"]ec['"]""", window, re.I):
                curve_m = re.search(r"""namedCurve\s*:\s*['"]([^'"]+)['"]""", window)
                curve = curve_m.group(1) if curve_m else "unknown"
                rules = ["RULE-ECC-001"]
                if any(w in curve.lower() for w in ("192", "160", "112")):
                    rules.append("RULE-ECC-WEAK-002")
                _emit(
                    idx,
                    api="crypto.generateKeyPair*",
                    algorithm=f"ECC ({curve})",
                    family="ECC",
                    purpose="key_generation",
                    library="node:crypto",
                    rule_ids=rules,
                    parameters={"curve": curve},
                    confidence="high" if curve != "unknown" else "medium",
                )
            elif re.search(r"""['"]ed25519['"]|['"]ed448['"]""", window, re.I):
                curve = "Ed448" if "ed448" in window.lower() else "Ed25519"
                _emit(
                    idx,
                    api="crypto.generateKeyPair*",
                    algorithm=curve,
                    family="EdDSA",
                    purpose="digital_signature",
                    library="node:crypto",
                    rule_ids=["RULE-EDDSA-001"],
                    parameters={"curve": curve},
                    confidence="high",
                )

        # 2. WebCrypto crypto.subtle.generateKey
        if "subtle.generateKey" in line or ("generateKey" in line and has_web_crypto):
            window = "\n".join(clean_lines[idx - 1 : min(len(clean_lines), idx + 5)])
            if re.search(r"RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5", window, re.I):
                mod_m = re.search(r"modulusLength\s*:\s*(\d+)", window)
                ksize = int(mod_m.group(1)) if mod_m else None
                rules = ["RULE-RSA-001"]
                if ksize is not None and ksize < 2048:
                    rules.append("RULE-RSA-WEAK-002")
                _emit(
                    idx,
                    api="crypto.subtle.generateKey",
                    algorithm=f"RSA-{ksize}" if ksize else "RSA",
                    family="RSA",
                    purpose="key_generation",
                    library="WebCrypto",
                    rule_ids=rules,
                    parameters={"key_size": ksize or "unknown"},
                    confidence="high",
                )
            elif "ECDSA" in window:
                _emit(
                    idx,
                    api="crypto.subtle.generateKey",
                    algorithm="ECDSA",
                    family="ECC",
                    purpose="digital_signature",
                    library="WebCrypto",
                    rule_ids=["RULE-ECDSA-001"],
                    confidence="high",
                )
            elif "ECDH" in window:
                _emit(
                    idx,
                    api="crypto.subtle.generateKey",
                    algorithm="ECDH",
                    family="ECC",
                    purpose="key_agreement",
                    library="WebCrypto",
                    rule_ids=["RULE-ECDH-001"],
                    confidence="high",
                )
            elif "AES-GCM" in window or "AES-CBC" in window:
                mode = "GCM" if "GCM" in window else "CBC"
                _emit(
                    idx,
                    api="crypto.subtle.generateKey",
                    algorithm=f"AES-{mode}",
                    family="AES",
                    purpose="symmetric_encryption",
                    library="WebCrypto",
                    rule_ids=["RULE-AES-001"],
                    parameters={"mode": mode},
                    confidence="high",
                )

        # 3. ECDH / ECDSA / EdDSA calls
        if "createECDH(" in line:
            cm = re.search(r"""createECDH\(\s*['"]([^'"]+)['"]""", line)
            curve = cm.group(1) if cm else "unknown"
            _emit(
                idx,
                api="crypto.createECDH",
                algorithm=f"ECDH ({curve})" if cm else "ECDH",
                family="ECC",
                purpose="key_agreement",
                library="node:crypto",
                rule_ids=["RULE-ECDH-001"],
                parameters={"curve": curve},
                confidence="high" if cm else "medium",
            )

        if "createSign(" in line:
            sm = re.search(r"""createSign\(\s*['"]([^'"]+)['"]""", line)
            alg = sm.group(1) if sm else "unknown"
            rules = []
            fam = "Digital Signature"
            if "sha1" in alg.lower():
                rules.append("RULE-HASH-SHA1-001")
            if "ecdsa" in alg.lower():
                rules.append("RULE-ECDSA-001")
                fam = "ECC"
            elif "rsa" in alg.lower():
                rules.append("RULE-RSA-001")
                fam = "RSA"
            if not rules:
                rules.append("RULE-HASH-SHA2-001" if "sha256" in alg.lower() else "RULE-UNVERIFIED-001")
            _emit(
                idx,
                api="crypto.createSign",
                algorithm=alg,
                family=fam,
                purpose="digital_signature",
                library="node:crypto",
                rule_ids=rules,
                parameters={"signature_algorithm": alg},
                confidence="high" if sm else "unverified",
            )

        # 4. Symmetric Ciphers (createCipheriv / CryptoJS)
        if "createCipheriv(" in line or "createDecipheriv(" in line:
            cm = re.search(r"""create(?:De)?[Cc]ipheriv\(\s*['"]([^'"]+)['"]""", line)
            if cm:
                cipher = cm.group(1).lower()
                if "des" in cipher or "rc4" in cipher or "bf-" in cipher:
                    _emit(
                        idx,
                        api="crypto.createCipheriv",
                        algorithm=cipher.upper(),
                        family="Legacy Symmetric",
                        purpose="symmetric_encryption",
                        library="node:crypto",
                        rule_ids=["RULE-DES-001"],
                        parameters={"cipher": cipher},
                        confidence="high",
                    )
                elif "aes" in cipher:
                    rules = ["RULE-AES-001"]
                    if "ecb" in cipher:
                        rules.append("RULE-AES-MODE-002")
                    _emit(
                        idx,
                        api="crypto.createCipheriv",
                        algorithm=cipher.upper(),
                        family="AES",
                        purpose="symmetric_encryption",
                        library="node:crypto",
                        rule_ids=rules,
                        parameters={"cipher": cipher},
                        confidence="high",
                    )
            else:
                _emit(
                    idx,
                    api="crypto.createCipheriv",
                    algorithm="UNKNOWN_CIPHER",
                    family="Unverified",
                    purpose="symmetric_encryption",
                    library="node:crypto",
                    rule_ids=["RULE-UNVERIFIED-001"],
                    confidence="unverified",
                    unverified_reason="Cipher argument is dynamic and cannot be resolved statically.",
                )

        if "CryptoJS.DES" in line or "CryptoJS.TripleDES" in line or "CryptoJS.RC4" in line:
            _emit(
                idx,
                api="CryptoJS.DES/RC4",
                algorithm="DES/3DES",
                family="Legacy Symmetric",
                purpose="symmetric_encryption",
                library="crypto-js",
                rule_ids=["RULE-DES-001"],
                confidence="high",
            )
        elif "CryptoJS.AES" in line:
            rules = ["RULE-AES-001"]
            if "mode.ECB" in line:
                rules.append("RULE-AES-MODE-002")
            _emit(
                idx,
                api="CryptoJS.AES",
                algorithm="AES",
                family="AES",
                purpose="symmetric_encryption",
                library="crypto-js",
                rule_ids=rules,
                confidence="high",
            )

        # 5. Hash functions
        if "createHash(" in line:
            hm = re.search(r"""createHash\(\s*['"]([^'"]+)['"]""", line)
            if hm:
                halg = hm.group(1).lower()
                if halg in {"md5", "sha1", "sha-1"}:
                    _emit(
                        idx,
                        api="crypto.createHash",
                        algorithm=halg.upper(),
                        family="Legacy Hash",
                        purpose="hashing",
                        library="node:crypto",
                        rule_ids=["RULE-HASH-SHA1-001"],
                        confidence="high",
                    )
                elif halg in {"sha256", "sha384", "sha512"}:
                    _emit(
                        idx,
                        api="crypto.createHash",
                        algorithm=halg.upper(),
                        family="SHA-2",
                        purpose="hashing",
                        library="node:crypto",
                        rule_ids=["RULE-HASH-SHA2-001"],
                        confidence="high",
                    )
            else:
                _emit(
                    idx,
                    api="crypto.createHash",
                    algorithm="UNKNOWN_HASH",
                    family="Unverified",
                    purpose="hashing",
                    library="node:crypto",
                    rule_ids=["RULE-UNVERIFIED-001"],
                    confidence="unverified",
                    unverified_reason="Dynamic hash algorithm name in crypto.createHash().",
                )

        if "CryptoJS.MD5" in line or "CryptoJS.SHA1" in line:
            _emit(
                idx,
                api="CryptoJS.MD5/SHA1",
                algorithm="MD5" if "MD5" in line else "SHA-1",
                family="Legacy Hash",
                purpose="hashing",
                library="crypto-js",
                rule_ids=["RULE-HASH-SHA1-001"],
                confidence="high",
            )

        # 6. PQC JS libraries (mlkem, @noble/post-quantum)
        if re.search(r"\bMlKem(?:512|768|1024)\b|\bml_kem(?:512|768|1024)\b", line):
            m = re.search(r"(MlKem\d+|ml_kem\d+)", line)
            _emit(
                idx,
                api=m.group(1) if m else "MlKem",
                algorithm=m.group(1).upper().replace("MLKEM", "ML-KEM-").replace("ML_KEM", "ML-KEM-") if m else "ML-KEM",
                family="ML-KEM (FIPS 203)",
                purpose="key_encapsulation",
                library="mlkem / @noble/post-quantum",
                rule_ids=["RULE-PQC-MLKEM-001"],
                confidence="high",
            )
        if re.search(r"\bml_dsa(?:44|65|87)\b|\bMlDsa(?:44|65|87)\b", line):
            m = re.search(r"(ml_dsa\d+|MlDsa\d+)", line)
            _emit(
                idx,
                api=m.group(1) if m else "ml_dsa",
                algorithm=m.group(1).upper().replace("ML_DSA", "ML-DSA-").replace("MLDSA", "ML-DSA-") if m else "ML-DSA",
                family="ML-DSA (FIPS 204)",
                purpose="digital_signature",
                library="@noble/post-quantum",
                rule_ids=["RULE-PQC-MLDSA-001"],
                confidence="high",
            )
        if re.search(r"\bslh_dsa", line):
            _emit(
                idx,
                api="slh_dsa",
                algorithm="SLH-DSA",
                family="SLH-DSA (FIPS 205)",
                purpose="digital_signature",
                library="@noble/post-quantum",
                rule_ids=["RULE-PQC-SLHDSA-001"],
                confidence="high",
            )

    # Secret hygiene pass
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
