"""Secret and private-key redaction utilities (FR/NFR: never store key material)."""

from __future__ import annotations

import hashlib
import re

PEM_PRIVATE_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
    re.IGNORECASE,
)

# Synthetic secret patterns (API keys, hardcoded secret/private key variable assignments)
SECRET_ASSIGN_RE = re.compile(
    r"""(?i)\b(private_key|secret_key|api_secret|signing_secret|aes_key|jwt_secret|auth_token|master_key)\b\s*[:=]\s*(?:b?["']([^"']{8,})["'])"""
)

TOKEN_PREFIX_RE = re.compile(
    r"\b(?:sk_test_[A-Za-z0-9_]{8,}|sk_live_[A-Za-z0-9_]{8,}|AKIA[0-9A-Z]{12,}|ghp_[A-Za-z0-9]{16,})\b"
)


def redact_snippet(text: str, max_len: int = 180) -> tuple[str, bool, str]:
    """Redact private keys and secret values, returning (redacted, was_redacted, sha256_hash)."""
    snippet_hash = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]
    redacted = text
    was_redacted = False

    if PEM_PRIVATE_RE.search(redacted):
        redacted = PEM_PRIVATE_RE.sub("[REDACTED_PRIVATE_KEY_BLOCK]", redacted)
        was_redacted = True

    def _mask_assign(match: re.Match[str]) -> str:
        nonlocal was_redacted
        was_redacted = True
        var_name = match.group(1)
        return f'{var_name} = "[REDACTED_SECRET]"'

    redacted = SECRET_ASSIGN_RE.sub(_mask_assign, redacted)

    if TOKEN_PREFIX_RE.search(redacted):
        redacted = TOKEN_PREFIX_RE.sub("[REDACTED_TOKEN]", redacted)
        was_redacted = True

    compact = " ".join(redacted.strip().splitlines())
    if len(compact) > max_len:
        compact = compact[: max_len - 3] + "..."
    return compact, was_redacted, snippet_hash


def scan_lines_for_secrets(source: str) -> list[tuple[int, str, str]]:
    """Detect synthetic hardcoded secrets or PEM private key blocks with line numbers."""
    findings: list[tuple[int, str, str]] = []
    lines = source.splitlines()
    for idx, line in enumerate(lines, start=1):
        if "PRIVATE KEY-----" in line and "BEGIN" in line:
            redacted, _, _ = redact_snippet(line)
            findings.append((idx, "PEM_PRIVATE_KEY_HEADER", redacted))
            continue
        if SECRET_ASSIGN_RE.search(line) or TOKEN_PREFIX_RE.search(line):
            # Ignore safe env lookups or obvious placeholder comments
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            if "os.environ" in line or "os.getenv" in line or "process.env" in line:
                continue
            if "[REDACTED" in line or "YOUR_SECRET_HERE" in line:
                continue
            redacted, _, _ = redact_snippet(line)
            findings.append((idx, "HARDCODED_SECRET_ASSIGNMENT", redacted))
    return findings
