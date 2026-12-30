"""End-to-end email analysis orchestration with isolation, policy gate, and persistence."""

from __future__ import annotations

import uuid
from datetime import UTC
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.crypto import TokenCipher, build_token_aad
from app.core.errors import NotFoundError, SecurityError
from app.db.models import AuditLog, Email, EmailClassification, OAuthAccount
from app.providers.llm_client import get_llm_provider
from app.providers.protocols import EmailAnalysisInput, EmailAnalysisResult, LLMProvider
from app.security.injection_detector import detect_prompt_injection
from app.security.policy_gate import enforce_email_analysis_policy, validate_llm_output
from app.security.prompt_isolation import build_isolated_email_prompt
from app.security.sanitizer import SanitizationReport, sanitize_email_content, sanitize_header_value
from app.services.audit import record_audit_event
from app.services.tasks import upsert_tasks_from_analysis

_SANITIZATION_FLAGS = (
    "hidden_html_removed",
    "hidden_injection_detected",
    "scripts_or_styles_removed",
    "bidi_or_zero_width_removed",
    "delimiters_neutralized",
    "truncated",
)


def _is_valid_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        return False
    return True


def _merge_ingestion_sanitization_flags(
    db: Session,
    email_id: str,
    report: SanitizationReport,
) -> SanitizationReport:
    """Merge sanitization telemetry recorded at ingestion time so flags survive re-sanitizing."""
    audit = (
        db.execute(
            select(AuditLog)
            .where(
                AuditLog.resource_type == "email",
                AuditLog.resource_id == email_id,
                AuditLog.action == "email_sanitized",
            )
            .order_by(AuditLog.created_at.desc())
        )
        .scalars()
        .first()
    )
    if audit is None or not isinstance(audit.metadata_json, dict):
        return report

    updates: dict[str, bool] = {}
    for flag in _SANITIZATION_FLAGS:
        if not getattr(report, flag) and bool(audit.metadata_json.get(flag)):
            updates[flag] = True
    return report.model_copy(update=updates) if updates else report


def _upsert_classification(
    db: Session,
    *,
    email_id: str,
    result: EmailAnalysisResult,
    injection_suspected: bool,
    injection_signals: list[str],
) -> EmailClassification:
    existing = db.execute(
        select(EmailClassification).where(EmailClassification.email_id == email_id)
    ).scalar_one_or_none()
    if existing is not None:
        existing.category = result.category
        existing.priority = result.priority
        existing.requires_reply = result.requires_reply
        existing.meeting_intent = result.meeting_intent
        existing.prompt_injection_suspected = injection_suspected
        existing.injection_signals_json = list(injection_signals)
        existing.confidence = result.confidence
        existing.rationale = result.rationale
        existing.model_version = result.model_version
        db.flush()
        return existing

    classification = EmailClassification(
        email_id=email_id,
        category=result.category,
        priority=result.priority,
        requires_reply=result.requires_reply,
        meeting_intent=result.meeting_intent,
        prompt_injection_suspected=injection_suspected,
        injection_signals_json=list(injection_signals),
        confidence=result.confidence,
        rationale=result.rationale,
        model_version=result.model_version,
    )
    try:
        with db.begin_nested():
            db.add(classification)
            db.flush()
        return classification
    except IntegrityError:
        raced = db.execute(
            select(EmailClassification).where(EmailClassification.email_id == email_id)
        ).scalar_one()
        raced.category = result.category
        raced.priority = result.priority
        raced.requires_reply = result.requires_reply
        raced.meeting_intent = result.meeting_intent
        raced.prompt_injection_suspected = injection_suspected
        raced.injection_signals_json = list(injection_signals)
        raced.confidence = result.confidence
        raced.rationale = result.rationale
        raced.model_version = result.model_version
        db.flush()
        return raced


def analyze_email_record(
    db: Session,
    *,
    email_id: str,
    settings: Settings,
    llm_provider: LLMProvider | None = None,
    actor_id: str = "worker",
) -> dict[str, Any]:
    """Sanitize, isolate, classify, policy-gate, and persist analysis results for an Email."""
    if not _is_valid_uuid(email_id):
        raise NotFoundError("Email not found", code="email_not_found")
    email = db.get(Email, email_id)
    if email is None:
        raise NotFoundError("Email not found", code="email_not_found")

    actor_type = "worker" if actor_id == "worker" else "user"

    sanitization_report = sanitize_email_content(email.body_sanitized)
    sanitization_report = _merge_ingestion_sanitization_flags(db, email.id, sanitization_report)

    raw_recipients = email.recipients_json.get("to", [])
    recipients = (
        [
            sanitize_header_value(item, max_length=320)
            for item in raw_recipients
            if isinstance(item, str)
        ]
        if isinstance(raw_recipients, list)
        else []
    )
    headers = (
        {
            str(key): value
            for key, value in email.raw_headers_subset_json.items()
            if isinstance(value, str)
        }
        if isinstance(email.raw_headers_subset_json, dict)
        else {}
    )

    safe_sender = sanitize_header_value(email.sender, max_length=320)
    safe_subject = sanitize_header_value(email.subject, max_length=1000)

    injection = detect_prompt_injection(
        subject=safe_subject,
        sanitized_body=sanitization_report.sanitized_text,
        sanitization_report=sanitization_report,
        headers=headers or None,
    )

    received_utc = (
        email.received_at.replace(tzinfo=UTC)
        if email.received_at.tzinfo is None
        else email.received_at.astimezone(UTC)
    )
    isolated = build_isolated_email_prompt(
        sender=safe_sender,
        recipients=recipients,
        subject=safe_subject,
        sanitized_body=sanitization_report.sanitized_text,
        received_at_iso=received_utc.isoformat(),
    )

    analysis_input = EmailAnalysisInput(
        email_id=email.id,
        sender=safe_sender,
        recipients=recipients,
        subject=safe_subject,
        sanitized_body=sanitization_report.sanitized_text,
        isolated_prompt_block=isolated.user_content,
        received_at=received_utc,
    )

    if settings.google_sign_in:
        account = db.get(OAuthAccount, email.account_id)
        if not account or not account.google_subject or not account.gemini_key_enc:
            raise SecurityError(
                "Save your Gemini API key in Settings before analyzing.",
                code="personal_key_missing",
                status_code=403,
            )
        key = TokenCipher.from_settings(settings).decrypt(
            account.gemini_key_enc, aad=build_token_aad(account.id, "gemini", "api_key")
        )
        settings = settings.model_copy(update={"gemini_api_key": key})
        llm_provider = None
    provider = llm_provider if llm_provider is not None else get_llm_provider(settings)
    try:
        raw_result = provider.analyze_email(analysis_input)
        validated_result = (
            validate_llm_output(raw_result.model_dump())
            if isinstance(raw_result, EmailAnalysisResult)
            else validate_llm_output(raw_result)
        )
    except SecurityError as exc:
        record_audit_event(
            db,
            actor_type=actor_type,
            actor_id=actor_id,
            action="llm_policy_violation",
            resource_type="email",
            resource_id=email.id,
            metadata={
                "code": exc.code,
                "error": exc.message,
                "prompt_injection_suspected": injection.suspected,
            },
        )
        db.commit()
        raise

    sanitized_result, policy_violations = enforce_email_analysis_policy(
        validated_result,
        injection=injection,
        email_sender=safe_sender,
        email_recipients=recipients,
    )

    classification = _upsert_classification(
        db,
        email_id=email.id,
        result=sanitized_result,
        injection_suspected=injection.suspected,
        injection_signals=injection.signals,
    )
    classification.proposed_reply_subject = (
        None if injection.suspected else sanitized_result.proposed_reply_subject
    )
    classification.proposed_reply_body = (
        None if injection.suspected else sanitized_result.proposed_reply_body
    )
    tasks = upsert_tasks_from_analysis(
        db,
        account_id=email.account_id,
        source_email_id=email.id,
        items=sanitized_result.action_items,
    )

    task_ids = [task.id for task in tasks]
    if injection.suspected:
        record_audit_event(
            db,
            actor_type=actor_type,
            actor_id=actor_id,
            action="prompt_injection_detected",
            resource_type="email",
            resource_id=email.id,
            metadata={
                "risk_score": injection.risk_score,
                "signals": list(injection.signals),
                "policy_violations": list(policy_violations),
            },
        )

    if policy_violations:
        record_audit_event(
            db,
            actor_type=actor_type,
            actor_id=actor_id,
            action="llm_policy_violation",
            resource_type="email",
            resource_id=email.id,
            metadata={
                "violations": list(policy_violations),
                "prompt_injection_suspected": injection.suspected,
            },
        )

    audit_summary: dict[str, Any] = {
        "email_id": email.id,
        "classification_id": classification.id,
        "category": sanitized_result.category,
        "priority": sanitized_result.priority,
        "requires_reply": sanitized_result.requires_reply,
        "meeting_intent": sanitized_result.meeting_intent,
        "meeting_duration_minutes": sanitized_result.meeting_duration_minutes,
        "prompt_injection_suspected": injection.suspected,
        "injection_signals": list(injection.signals),
        "risk_score": injection.risk_score,
        "policy_violations": list(policy_violations),
        "task_count": len(tasks),
        "task_ids": task_ids,
        "confidence": sanitized_result.confidence,
        "model_version": sanitized_result.model_version,
        "has_proposed_reply": sanitized_result.proposed_reply_body is not None,
    }
    record_audit_event(
        db,
        actor_type=actor_type,
        actor_id=actor_id,
        action="email_analyzed",
        resource_type="email",
        resource_id=email.id,
        metadata=audit_summary,
    )
    db.commit()

    return {
        **audit_summary,
        "proposed_reply_subject": sanitized_result.proposed_reply_subject,
        "proposed_reply_body": sanitized_result.proposed_reply_body,
        "rationale": sanitized_result.rationale,
    }
