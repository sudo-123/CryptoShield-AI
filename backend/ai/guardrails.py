"""Prompt-injection sanitization and factual guardrail verification for AI outputs."""

from __future__ import annotations

import re

INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.I),
    re.compile(r"(?:system|assistant|developer)\s*:\s*", re.I),
    re.compile(r"\b(?:execute|run\s+shell|rm\s+-rf|powershell|bash\s+-c)\b", re.I),
    re.compile(r"override\s+(?:classification|severity|finding|rule)", re.I),
    re.compile(r"mark\s+(?:this|rsa|des|sha1)\s+as\s+safe", re.I),
)

BANNED_OUTPUT_CLAIMS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"ml-?kem\s+(?:replaces|directly\s+encrypts|is\s+a\s+drop-in\s+replacement\s+for\s+every\s+rsa|replaces\s+aes)", re.I),
     "Invalid claim: ML-KEM establishes shared secrets and does not replace AES or every RSA use directly."),
    (re.compile(r"rsa-?2048\s+is\s+(?:currently\s+)?(?:broken|cracked)\s+by\s+ai", re.I),
     "Invalid claim: RSA-2048 is not currently cracked by AI; quantum exposure is a future CRQC threat."),
    (re.compile(r"sha-?256\s+is\s+broken\s+by\s+shor", re.I),
     "Invalid claim: Shor's algorithm targets integer factorisation and discrete logarithms, not SHA-256."),
    (re.compile(r"(?:guarantees|certifies)\s+(?:full\s+)?(?:compliance|security)", re.I),
     "Invalid claim: CryptoShield AI is an assessment aid and does not certify compliance or prove security."),
)


def detect_prompt_injection(text: str) -> bool:
    """Return True if untrusted source text contains prompt-injection-like directives."""
    return any(p.search(text) for p in INJECTION_PATTERNS)


def sanitize_untrusted_text(text: str) -> tuple[str, bool]:
    """Neutralize prompt-injection patterns in source snippets before passing to any LLM."""
    flagged = detect_prompt_injection(text)
    cleaned = text
    for pat in INJECTION_PATTERNS:
        cleaned = pat.sub("[FILTERED_UNTRUSTED_DIRECTIVE]", cleaned)
    return cleaned, flagged


def validate_ai_output(
    explanation_text: str,
    cited_finding_ids: list[str],
    expected_finding_id: str,
    cited_ref_ids: list[str],
    valid_ref_ids: set[str],
) -> tuple[bool, list[str]]:
    """Verify grounding citations and absence of prohibited cryptographic misstatements."""
    issues: list[str] = []
    if expected_finding_id not in cited_finding_ids:
        issues.append(f"Missing citation of finding ID {expected_finding_id}.")
    if not cited_ref_ids or not any(r in valid_ref_ids for r in cited_ref_ids):
        issues.append("Missing citation from approved reference library.")
    for pat, msg in BANNED_OUTPUT_CLAIMS:
        if pat.search(explanation_text):
            issues.append(msg)
    return len(issues) == 0, issues
