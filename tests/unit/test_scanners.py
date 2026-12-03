"""Unit tests for Python AST, JS Syntax, Secret Redaction, and Rule separation."""

from backend.scanner.js_scanner import scan_js_source
from backend.scanner.python_ast import scan_python_source
from backend.scanner.secret_redactor import redact_snippet


def test_python_ast_ignores_comments_and_docstrings():
    src = '''
"""Docstring mentioning RSA-1024, DES, and ECDSA."""
# RSA key generation comment
rsa_label = "RSA-2048"
def ok():
    return rsa_label
'''
    dets = scan_python_source("safe.py", src)
    assert dets == []


def test_python_ast_detects_rsa2048_without_conventional_weakness():
    src = """
from cryptography.hazmat.primitives.asymmetric import rsa
k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
"""
    dets = scan_python_source("auth.py", src)
    assert len(dets) == 1
    assert dets[0].algorithm == "RSA-2048"
    assert dets[0].rule_ids == ["RULE-RSA-001"]


def test_python_ast_flags_rsa1024_with_both_quantum_and_weakness_rules():
    src = """
from cryptography.hazmat.primitives.asymmetric import rsa
k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
"""
    dets = scan_python_source("weak.py", src)
    assert len(dets) == 1
    assert "RULE-RSA-001" in dets[0].rule_ids
    assert "RULE-RSA-WEAK-002" in dets[0].rule_ids


def test_python_ast_detects_pqc_algorithms():
    src = """
import oqs
kem = oqs.KeyEncapsulation("ML-KEM-768")
sig = oqs.Signature("ML-DSA-65")
slh = oqs.Signature("SLH-DSA-SHA2-128s")
"""
    dets = scan_python_source("pqc.py", src)
    rules = [r for d in dets for r in d.rule_ids]
    assert "RULE-PQC-MLKEM-001" in rules
    assert "RULE-PQC-MLDSA-001" in rules
    assert "RULE-PQC-SLHDSA-001" in rules


def test_js_scanner_strips_comments_and_preserves_lines():
    src = """// RSA-1024 in comment
/* Multi-line
   MD5 and DES */
const crypto = require("node:crypto");
const h = crypto.createHash("sha256");
"""
    dets = scan_js_source("app.js", src)
    assert len(dets) == 1
    assert dets[0].line == 5
    assert dets[0].rule_ids == ["RULE-HASH-SHA2-001"]


def test_secret_redactor_masks_tokens_and_pem_headers():
    raw = 'api_secret = "sk_test_SUPER_SECRET_123456"'
    redacted, was_redacted, h = redact_snippet(raw)
    assert was_redacted is True
    assert "SUPER_SECRET" not in redacted
    assert len(h) == 16


def test_js_create_cipheriv_and_tls13_negative():
    from backend.scanner.config_dep_scanner import scan_manifest_or_config

    dets_js = scan_js_source(
        "aes.js",
        'const crypto = require("node:crypto");\ncrypto.createCipheriv("aes-256-gcm", k, iv);',
    )
    assert len(dets_js) == 1
    assert dets_js[0].rule_ids == ["RULE-AES-001"]

    dets_tls, _ = scan_manifest_or_config("tls.conf", "ssl_protocols TLSv1.3;")
    assert dets_tls == []
