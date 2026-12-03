"""Regex-only baseline scanner used solely for Hypothesis H1 empirical comparison.

Demonstrates why naive keyword/regex scanning yields false positives on comments,
docstrings, and variable names compared with CryptoShield's AST/syntax-aware scanner.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

REGEX_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("RSA", re.compile(r"\bRSA\b", re.IGNORECASE)),
    ("ECC/ECDSA/ECDH", re.compile(r"\b(?:ECC|ECDSA|ECDH|Ed25519|Ed448)\b", re.IGNORECASE)),
    ("AES", re.compile(r"\bAES\b", re.IGNORECASE)),
    ("DES/3DES", re.compile(r"\b(?:DES|3DES|TripleDES|RC4)\b", re.IGNORECASE)),
    ("SHA-1/MD5", re.compile(r"\b(?:SHA1|SHA-1|MD5)\b", re.IGNORECASE)),
    ("SHA-256", re.compile(r"\bSHA-?256\b", re.IGNORECASE)),
    ("ML-KEM", re.compile(r"\b(?:ML-KEM|ML_KEM|MlKem|Kyber)\b", re.IGNORECASE)),
    ("ML-DSA", re.compile(r"\b(?:ML-DSA|ML_DSA|MlDsa|Dilithium)\b", re.IGNORECASE)),
    ("SLH-DSA", re.compile(r"\b(?:SLH-DSA|SLH_DSA|SPHINCS)\b", re.IGNORECASE)),
]


@dataclass(frozen=True)
class BaselineMatch:
    file_alias: str
    line: int
    algorithm_label: str
    matched_text: str


def scan_with_regex_baseline(file_alias: str, content: str) -> list[BaselineMatch]:
    """Run naive line-by-line regex matching without AST or comment filtering."""
    matches: list[BaselineMatch] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        for label, pattern in REGEX_PATTERNS:
            m = pattern.search(line)
            if m:
                matches.append(
                    BaselineMatch(
                        file_alias=file_alias,
                        line=idx,
                        algorithm_label=label,
                        matched_text=m.group(0),
                    )
                )
    return matches
