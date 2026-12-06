"""Secret redaction and untrusted external content sanitization (anti-prompt-injection)."""
from __future__ import annotations

import re

SECRET_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic|token)\s+)([^\s\r\n]+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(cookie\s*:\s*)([^\r\n]+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(set-cookie\s*:\s*)([^\r\n]+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(x-api-key\s*:\s*)([^\s\r\n]+)"), r"\1[REDACTED]"),
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{20,})\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\b(sk-[A-Za-z0-9_-]{20,})\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"), "[REDACTED_JWT]"),
]

PROMPT_INJECTION_PATTERNS = [
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions"),
    re.compile(r"(?i)disregard\s+(system|developer)\s+prompt"),
    re.compile(r"(?i)you\s+are\s+now\s+in\s+(developer|jailbreak|god)\s+mode"),
    re.compile(r"(?i)execute\s+shell\s+command|run\s+bash|call\s+mcp__"),
    re.compile(r"(?i)<\s*/?\s*(system|assistant|tool_call|function_call)\s*>"),
]


def redact_secrets(text: str) -> str:
    """Redact credentials, cookies, bearer tokens, and API keys from logs or exports."""
    if not text:
        return text
    out = text
    for pat, repl in SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def detect_injection_signals(text: str) -> list[str]:
    """Detect prompt-injection patterns in untrusted external documents/tool output."""
    if not text:
        return []
    hits: list[str] = []
    for pat in PROMPT_INJECTION_PATTERNS:
        if pat.search(text):
            hits.append(pat.pattern)
    return hits


def wrap_untrusted(content: str, source_label: str, max_chars: int = 12000) -> dict:
    """Wrap external text in an explicit untrusted-data envelope with injection telemetry."""
    truncated = content[:max_chars]
    signals = detect_injection_signals(truncated)
    safe_body = truncated.replace("</untrusted_data>", "[/untrusted_data]")
    envelope = (
        f'<untrusted_data source="{source_label}" privilege="READ_ONLY_DATA">\n'
        f"{safe_body}\n"
        f"</untrusted_data>"
    )
    return {
        "envelope": envelope,
        "injection_signals": signals,
        "flagged": bool(signals),
        "truncated": len(content) > max_chars,
    }


def sanitize_untrusted_text(text: str, max_chars: int = 4000) -> dict:
    """Redact secrets and neutralize prompt-injection markers in untrusted external text."""
    if not text:
        return {"clean_text": "", "injection_detected": False, "signals": []}
    redacted = redact_secrets(text[:max_chars])
    signals = detect_injection_signals(redacted)
    cleaned = redacted
    for pat in PROMPT_INJECTION_PATTERNS:
        cleaned = pat.sub("[FILTERED_UNTRUSTED_DIRECTIVE]", cleaned)
    cleaned = cleaned.replace("</untrusted_data>", "[/untrusted_data]").replace("\x00", "")
    return {
        "clean_text": cleaned,
        "injection_detected": bool(signals),
        "signals": signals,
    }
