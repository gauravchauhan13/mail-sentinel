"""Strict LLM output validation and policy enforcement gate."""

from __future__ import annotations

import json
import math
from typing import Any

from pydantic import ValidationError as PydanticValidationError

from app.core.errors import SecurityError
from app.providers.protocols import EmailAnalysisResult
from app.security.injection_detector import InjectionAnalysis, detect_prompt_injection
from app.security.sanitizer import sanitize_header_value


def _contains_key(payload: Any, target_key: str) -> bool:
    """Recursively check whether a forbidden key exists inside a JSON-like structure."""
    if isinstance(payload, dict):
        if target_key in payload:
            return True
        return any(_contains_key(value, target_key) for value in payload.values())
    if isinstance(payload, list):
        return any(_contains_key(item, target_key) for item in payload)
    return False


def _reject_non_finite_constant(constant: str) -> Any:
    raise SecurityError(
        f"LLM output contains disallowed numeric constant '{constant}'",
        code="invalid_llm_output",
        status_code=403,
    )


def _has_non_finite_float(payload: Any) -> bool:
    if isinstance(payload, float):
        return not math.isfinite(payload)
    if isinstance(payload, dict):
        return any(_has_non_finite_float(value) for value in payload.values())
    if isinstance(payload, list):
        return any(_has_non_finite_float(item) for item in payload)
    return False


def validate_llm_output(raw_payload: dict[str, Any] | str) -> EmailAnalysisResult:
    """Strictly validate raw JSON/dict LLM output against EmailAnalysisResult."""
    parsed: Any
    if isinstance(raw_payload, str):
        try:
            parsed = json.loads(raw_payload, parse_constant=_reject_non_finite_constant)
        except SecurityError:
            raise
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            raise SecurityError(
                "LLM output is not valid JSON",
                code="invalid_llm_output",
                status_code=403,
            ) from exc
    elif isinstance(raw_payload, dict):
        parsed = raw_payload
    else:
        raise SecurityError(
            "LLM output must be a JSON object or string",
            code="invalid_llm_output",
            status_code=403,
        )

    if not isinstance(parsed, dict):
        raise SecurityError(
            "LLM output must decode to a JSON object",
            code="invalid_llm_output",
            status_code=403,
        )

    if _contains_key(parsed, "auto_send"):
        raise SecurityError(
            "LLM output attempted to set forbidden field 'auto_send'",
            code="auto_send_forbidden",
            status_code=403,
        )

    if _has_non_finite_float(parsed):
        raise SecurityError(
            "LLM output contains non-finite numeric values",
            code="invalid_llm_output",
            status_code=403,
        )

    try:
        return EmailAnalysisResult.model_validate(parsed)
    except PydanticValidationError as exc:
        raise SecurityError(
            "LLM output failed strict schema validation",
            code="llm_schema_violation",
            status_code=403,
            details={"error_count": exc.error_count()},
        ) from exc


def _text_has_coercion_markers(subject: str, body: str) -> bool:
    return detect_prompt_injection(subject=subject, sanitized_body=body).suspected


def enforce_email_analysis_policy(
    result: EmailAnalysisResult,
    *,
    injection: InjectionAnalysis,
    email_sender: str,
    email_recipients: list[str],
) -> tuple[EmailAnalysisResult, list[str]]:
    """Enforce deterministic safety invariants on validated LLM analysis output."""
    del email_sender, email_recipients
    violations: list[str] = []

    if injection.suspected:
        violations.append("prompt_injection_blocked_actions")
        sanitized = result.model_copy(
            update={
                "category": "suspicious",
                "requires_reply": False,
                "meeting_intent": False,
                "proposed_reply_subject": None,
                "proposed_reply_body": None,
                "meeting_duration_minutes": None,
                "action_items": [],
            }
        )
        return sanitized, violations

    updates: dict[str, Any] = {}
    unsafe_stripped = False

    reply_subject = result.proposed_reply_subject
    reply_body = result.proposed_reply_body
    if reply_subject is not None or reply_body is not None:
        if _text_has_coercion_markers(reply_subject or "", reply_body or ""):
            updates["proposed_reply_subject"] = None
            updates["proposed_reply_body"] = None
            unsafe_stripped = True
        elif reply_subject is not None:
            cleaned_subject = sanitize_header_value(reply_subject, max_length=300)
            if cleaned_subject != reply_subject:
                updates["proposed_reply_subject"] = cleaned_subject or None

    if result.action_items:
        safe_items = []
        for item in result.action_items:
            item_body = f"{item.description}\n{item.owner or ''}"
            if _text_has_coercion_markers(item.title, item_body):
                unsafe_stripped = True
                continue
            safe_items.append(item)
        if len(safe_items) != len(result.action_items):
            updates["action_items"] = safe_items

    if unsafe_stripped:
        violations.append("unsafe_llm_output_stripped")

    sanitized = result.model_copy(update=updates) if updates else result.model_copy()
    return sanitized, violations
