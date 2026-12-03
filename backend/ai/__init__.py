"""Evidence-grounded AI assistance, guardrails, and PQC migration planner."""

from backend.ai.explainer import explain_findings
from backend.ai.guardrails import detect_prompt_injection, sanitize_untrusted_text, validate_ai_output
from backend.ai.migration_planner import build_migration_plan
from backend.ai.references import REFERENCE_LIBRARY, REFERENCE_SET_VERSION, get_references

__all__ = [
    "REFERENCE_LIBRARY",
    "REFERENCE_SET_VERSION",
    "build_migration_plan",
    "detect_prompt_injection",
    "explain_findings",
    "get_references",
    "sanitize_untrusted_text",
    "validate_ai_output",
]
