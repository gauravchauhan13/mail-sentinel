"""Owner-only Gemini credential management. Never serialize the submitted key."""

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.auth import SessionData, get_current_user, require_csrf
from app.core.config import Settings, get_settings
from app.core.crypto import TokenCipher, build_token_aad
from app.core.errors import AppError, ProviderError, SecurityError, ValidationError
from app.db.models import OAuthAccount
from app.db.workspace import get_db
from app.providers.llm_client import get_llm_provider
from app.providers.protocols import EmailAnalysisInput
from app.services.audit import record_audit_event

router = APIRouter(prefix="/me", tags=["settings"])


def owner(
    user: Annotated[SessionData, Depends(get_current_user)], db: Annotated[Session, Depends(get_db)]
) -> OAuthAccount:
    account = db.get(OAuthAccount, user.account_id) if user.account_id else None
    if not account or not account.google_subject:
        raise SecurityError("Google sign-in required", code="google_required")
    return account


Account = Annotated[OAuthAccount, Depends(owner)]
Database = Annotated[Session, Depends(get_db)]


@router.get("/gemini-key")
def key_status(account: Account) -> dict[str, bool]:
    return {"configured": bool(account.gemini_key_enc)}


def persist(db: Session, account: OAuthAccount, value: str | None) -> dict[str, bool]:
    account.gemini_key_enc = value
    record_audit_event(
        db,
        actor_type="user",
        actor_id=account.id,
        resource_type="oauth_account",
        resource_id=account.id,
        action="gemini.saved" if value else "gemini.removed",
    )
    db.commit()
    return key_status(account)


async def read_key(request: Request) -> str:
    value = bytearray()
    async for chunk in request.stream():
        if len(value) + len(chunk) > 1024:
            raise ValidationError("Invalid key", code="invalid_key")
        value.extend(chunk)
    return value.decode("utf-8", errors="replace").strip()


@router.put("/gemini-key", dependencies=[Depends(require_csrf)])
def save_key(
    raw: Annotated[str, Depends(read_key)],
    account: Account,
    db: Database,
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, bool]:
    # Plain request body prevents validation errors echoing the submitted secret.
    if (
        not isinstance(raw, str)
        or not 20 <= len(raw) <= 256
        or not raw.isascii()
        or not raw.isprintable()
        or " " in raw
    ):
        raise ValidationError("Enter a valid Gemini API key", code="invalid_key")
    try:
        provider = get_llm_provider(settings.model_copy(update={"gemini_api_key": raw}))
        provider.analyze_email(
            EmailAnalysisInput(
                email_id="check",
                sender="test@example.org",
                recipients=[],
                subject="Monthly news",
                sanitized_body="News",
                isolated_prompt_block="<untrusted_email_test>Monthly newsletter. No action required.</untrusted_email_test>",
                received_at=datetime.now(UTC),
            )
        )
    except ProviderError as exc:
        message = (
            exc.message if exc.code == "llm_http_error" else "Gemini did not respond. Try again."
        )
        raise ValidationError(message, code="key_check_failed") from None
    except (AppError, ValueError, TypeError):
        raise ValidationError(
            "Gemini returned an invalid classification. Try again.", code="key_check_failed"
        ) from None
    encrypted = TokenCipher.from_settings(settings).encrypt(
        raw, aad=build_token_aad(account.id, "gemini", "api_key")
    )
    return persist(db, account, encrypted)


@router.delete("/gemini-key", dependencies=[Depends(require_csrf)])
def remove_key(account: Account, db: Database) -> dict[str, bool]:
    return persist(db, account, None)
