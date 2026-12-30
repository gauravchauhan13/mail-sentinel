"""Typed provider DTOs and runtime-checkable protocol interfaces."""

from datetime import datetime
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field


class OAuthTokens(BaseModel):
    """OAuth credentials and identity returned by a mail/calendar provider."""

    google_subject: str | None = None

    access_token: str
    refresh_token: str | None = None
    expires_at: datetime | None = None
    scopes: list[str] = Field(default_factory=list)
    email_address: str


class ProviderMessage(BaseModel):
    """Normalized inbound email message fetched from a mail provider."""

    provider_message_id: str
    thread_id: str
    sender: str
    recipients: list[str]
    subject: str
    body_raw: str
    snippet: str = ""
    received_at: datetime
    headers_subset: dict[str, str] = Field(default_factory=dict)


class ProviderEmailList(BaseModel):
    """Incremental sync batch returned by a mail provider."""

    messages: list[ProviderMessage]
    next_history_id: str
    failed_message_ids: list[str] = Field(default_factory=list)


class ProviderExecutionResult(BaseModel):
    """Outcome of an external side-effect executed via a provider."""

    external_ref_id: str
    status: str = "executed"
    details: dict[str, Any] = Field(default_factory=dict)


class FreeBusyInterval(BaseModel):
    """Busy time window returned by a calendar provider."""

    start: datetime
    end: datetime


class EmailAnalysisInput(BaseModel):
    """Sanitized and prompt-isolated payload passed to an LLM provider."""

    email_id: str
    sender: str
    recipients: list[str]
    subject: str
    sanitized_body: str
    isolated_prompt_block: str
    received_at: datetime


class ExtractedActionItem(BaseModel):
    """Structured action item extracted from an email."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=240)
    description: str = Field(default="", max_length=1000)
    owner: str | None = Field(default=None, max_length=320)
    due_at: datetime | None = None
    priority: Literal["low", "medium", "high", "urgent"] = "medium"


class EmailAnalysisResult(BaseModel):
    """Validated structured classification and action proposal from an LLM provider."""

    model_config = ConfigDict(extra="forbid")

    category: Literal[
        "action_required",
        "meeting_request",
        "fyi",
        "newsletter",
        "urgent",
        "suspicious",
    ]
    priority: Literal["low", "medium", "high", "urgent"]
    requires_reply: bool
    meeting_intent: bool
    proposed_reply_subject: str | None = Field(default=None, max_length=300)
    proposed_reply_body: str | None = Field(default=None, max_length=4000)
    meeting_duration_minutes: int | None = Field(default=None, ge=15, le=240)
    action_items: list[ExtractedActionItem] = Field(default_factory=list, max_length=10)
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str = Field(default="", max_length=1000)
    model_version: str = Field(default="mock-deterministic-v1", max_length=128)


@runtime_checkable
class MailProvider(Protocol):
    """Protocol for incremental mail sync, draft creation, and message sending."""

    def list_incremental(
        self,
        *,
        access_token: str,
        history_id: str | None,
        max_results: int = 25,
    ) -> ProviderEmailList: ...

    def get_message(
        self,
        *,
        access_token: str,
        provider_message_id: str,
    ) -> ProviderMessage: ...

    def create_draft(
        self,
        *,
        access_token: str,
        to: list[str],
        subject: str,
        body: str,
        thread_id: str | None = None,
        idempotency_key: str,
    ) -> ProviderExecutionResult: ...

    def send_message(
        self,
        *,
        access_token: str,
        to: list[str],
        subject: str,
        body: str,
        thread_id: str | None = None,
        idempotency_key: str,
    ) -> ProviderExecutionResult: ...


@runtime_checkable
class CalendarProvider(Protocol):
    """Protocol for calendar availability lookup and event creation."""

    def get_free_busy(
        self,
        *,
        access_token: str,
        time_min: datetime,
        time_max: datetime,
        calendar_id: str = "primary",
    ) -> list[FreeBusyInterval]: ...

    def create_event(
        self,
        *,
        access_token: str,
        summary: str,
        start: datetime,
        end: datetime,
        attendees: list[str],
        description: str = "",
        idempotency_key: str,
        calendar_id: str = "primary",
    ) -> ProviderExecutionResult: ...


@runtime_checkable
class LLMProvider(Protocol):
    """Protocol for structured email triage and action extraction."""

    def analyze_email(self, data: EmailAnalysisInput) -> EmailAnalysisResult: ...
