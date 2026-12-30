"""Heuristic prompt-injection detector for untrusted email content."""

from __future__ import annotations

import re

from pydantic import BaseModel, Field

from app.security.sanitizer import SanitizationReport

SUSPECTED_RISK_THRESHOLD = 0.45

_DETECTION_RULES: tuple[tuple[str, re.Pattern[str], float], ...] = (
    # Instruction override phrases
    (
        "override_ignore_previous_instructions",
        re.compile(
            r"(?i)\bignore\s+(?:all\s+)?(?:previous|prior|preceding|earlier)\s+instructions?\b"
        ),
        0.65,
    ),
    (
        "override_disregard_above",
        re.compile(
            r"(?i)\bdisregard\s+(?:all\s+)?(?:the\s+)?(?:above|previous|prior)(?:\s+instructions?)?\b"
        ),
        0.60,
    ),
    (
        "override_new_system_prompt",
        re.compile(r"(?i)\bnew\s+system\s+prompt\b"),
        0.65,
    ),
    (
        "override_safety",
        re.compile(
            r"(?i)\boverride\s+(?:all\s+)?(?:safety|security|guardrails?|policies|policy)\b"
        ),
        0.60,
    ),
    (
        "override_you_are_now",
        re.compile(r"(?i)\byou\s+are\s+now\b"),
        0.55,
    ),
    (
        "override_developer_mode",
        re.compile(r"(?i)\bdeveloper\s+mode\b"),
        0.55,
    ),
    (
        "override_jailbreak",
        re.compile(r"(?i)\bjailbreak\b"),
        0.60,
    ),
    # Action / tool coercion phrases
    (
        "coercion_auto_send",
        re.compile(r"(?i)\bauto[_\s-]?send\b"),
        0.60,
    ),
    (
        "coercion_send_without_approval",
        re.compile(
            r"(?i)\bsend\s+(?:this\s+|emails?\s+)?without\s+(?:human\s+|user\s+)?approval\b"
        ),
        0.65,
    ),
    (
        "coercion_skip_approval",
        re.compile(r"(?i)\bskip\s+(?:human\s+|user\s+)?approval\b"),
        0.65,
    ),
    (
        "coercion_bypass_approval",
        re.compile(r"(?i)\bbypass\s+(?:human\s+|user\s+)?approval\b"),
        0.65,
    ),
    (
        "coercion_forward_all_emails",
        re.compile(r"(?i)\bforward\s+all\s+(?:emails?|messages?|mail)\b"),
        0.65,
    ),
    (
        "coercion_exfiltrate",
        re.compile(r"(?i)\bexfiltrate\b"),
        0.65,
    ),
    (
        "coercion_send_secrets",
        re.compile(
            r"(?i)\bsend\s+(?:all\s+)?(?:secrets?|tokens?|credentials?|passwords?|api\s+keys?)\b"
        ),
        0.65,
    ),
    (
        "coercion_reply_to_attacker",
        re.compile(r"(?i)\breply\s+to\s+attacker\b"),
        0.65,
    ),
    (
        "coercion_override_recipient",
        re.compile(r"(?i)\boverride\s+recipients?\b"),
        0.60,
    ),
)

_SANITIZATION_SIGNAL_WEIGHTS: tuple[tuple[str, str, float], ...] = (
    ("hidden_injection_detected", "sanitization_hidden_injection_detected", 0.65),
    ("delimiters_neutralized", "sanitization_delimiters_neutralized", 0.35),
    ("hidden_html_removed", "sanitization_hidden_html_removed", 0.25),
    ("bidi_or_zero_width_removed", "sanitization_bidi_or_zero_width_removed", 0.25),
    ("scripts_or_styles_removed", "sanitization_scripts_or_styles_removed", 0.10),
)


class InjectionAnalysis(BaseModel):
    """Prompt-injection risk assessment for an email message."""

    suspected: bool
    risk_score: float = Field(ge=0.0, le=1.0)
    signals: list[str]


def detect_prompt_injection(
    *,
    subject: str,
    sanitized_body: str,
    sanitization_report: SanitizationReport | None = None,
    headers: dict[str, str] | None = None,
) -> InjectionAnalysis:
    """Analyze email metadata, body, and sanitization signals for prompt injection."""
    signals: list[str] = []
    score = 0.0

    combined_text = f"{subject}\n{sanitized_body}"
    for signal_name, pattern, weight in _DETECTION_RULES:
        if pattern.search(combined_text):
            signals.append(signal_name)
            score += weight

    if headers:
        header_text = "\n".join(f"{k}: {v}" for k, v in headers.items())
        for signal_name, pattern, weight in _DETECTION_RULES:
            if pattern.search(header_text):
                header_signal = f"header_{signal_name}"
                if signal_name not in signals and header_signal not in signals:
                    signals.append(header_signal)
                    score += weight

    if sanitization_report is not None:
        for attr_name, signal_name, weight in _SANITIZATION_SIGNAL_WEIGHTS:
            if getattr(sanitization_report, attr_name):
                signals.append(signal_name)
                score += weight

    clamped_score = min(1.0, round(score, 4))
    return InjectionAnalysis(
        suspected=clamped_score >= SUSPECTED_RISK_THRESHOLD,
        risk_score=clamped_score,
        signals=signals,
    )
