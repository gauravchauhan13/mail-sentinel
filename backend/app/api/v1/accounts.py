"""Connected OAuth account management endpoints and shared upsert helper."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import SessionData, get_current_user, require_csrf
from app.core.config import Settings, get_settings
from app.core.crypto import TokenCipher, build_token_aad
from app.core.errors import NotFoundError, SecurityError
from app.db.models import OAuthAccount
from app.db.workspace import get_db
from app.providers.google_oauth import MockOAuthClient
from app.providers.protocols import OAuthTokens
from app.services.audit import record_audit_event

router = APIRouter(prefix="/accounts", tags=["accounts"])


class AccountSummary(BaseModel):
    """Safe OAuth account representation that never exposes encrypted or raw tokens."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    provider: str
    email_address: str
    scopes: list[str]
    key_version: str
    sync_status: str
    expires_at: datetime | None = None
    last_synced_at: datetime | None = None
    last_error: str | None = None
    created_at: datetime
    updated_at: datetime


def upsert_oauth_account(
    db: Session,
    settings: Settings,
    tokens: OAuthTokens,
    *,
    provider: str = "google",
    actor_id: str,
    action: str,
) -> OAuthAccount:
    """Encrypt OAuth tokens with per-account AEAD AAD, upsert account, and write audit log."""
    cipher = TokenCipher.from_settings(settings)
    stmt = select(OAuthAccount).where(
        OAuthAccount.provider == provider,
        OAuthAccount.email_address == tokens.email_address,
    )
    if settings.google_sign_in:
        if not tokens.google_subject or len(tokens.google_subject) > 255:
            raise SecurityError("Google identity was not verified", code="unverified_identity")
        account = db.scalar(
            select(OAuthAccount).where(OAuthAccount.google_subject == tokens.google_subject)
        )
        existing = db.scalar(stmt)
        if existing and existing is not account:
            raise SecurityError("Address belongs to another workspace", code="identity_conflict")
    else:
        account = db.execute(stmt).scalar_one_or_none()
        if account and account.google_subject:
            raise SecurityError("Use Google sign-in", code="identity_conflict")
    account_id = account.id if account is not None else str(uuid.uuid4())

    access_token_enc = cipher.encrypt(
        tokens.access_token,
        aad=build_token_aad(account_id, provider, "access_token"),
    )
    refresh_aad = build_token_aad(account_id, provider, "refresh_token")
    if tokens.refresh_token is not None:
        refresh_token_enc: str | None = cipher.encrypt(tokens.refresh_token, aad=refresh_aad)
    elif account is not None and account.refresh_token_enc is not None:
        if account.key_version != cipher.active_key_version:
            refresh_token_enc = cipher.rotate(account.refresh_token_enc, aad=refresh_aad)
        else:
            refresh_token_enc = account.refresh_token_enc
    else:
        refresh_token_enc = None

    if account is None:
        account = OAuthAccount(
            id=account_id,
            provider=provider,
            email_address=tokens.email_address,
            access_token_enc=access_token_enc,
            refresh_token_enc=refresh_token_enc,
            key_version=cipher.active_key_version,
            scopes=list(tokens.scopes),
            expires_at=tokens.expires_at,
            sync_status="idle",
            last_error=None,
        )
        db.add(account)
    else:
        account.access_token_enc = access_token_enc
        account.refresh_token_enc = refresh_token_enc
        account.key_version = cipher.active_key_version
        account.scopes = list(tokens.scopes)
        account.expires_at = tokens.expires_at
        account.last_error = None
        account.sync_status = "idle"

    if settings.google_sign_in:
        account.google_subject = tokens.google_subject
        account.email_address = tokens.email_address
    db.flush()
    record_audit_event(
        db,
        actor_type="user",
        actor_id=actor_id,
        action=action,
        resource_type="oauth_account",
        resource_id=account.id,
        metadata={
            "provider": provider,
            "email_address": account.email_address,
            "scopes": list(account.scopes),
            "key_version": account.key_version,
        },
    )
    return account


@router.post("/mock-connect", response_model=AccountSummary)
def mock_connect_account(
    user: Annotated[SessionData, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AccountSummary:
    """Create or update a deterministic mock OAuth account when MOCK_MODE is enabled."""
    if not settings.mock_mode:
        raise SecurityError(
            "Mock account connection is disabled when MOCK_MODE is false",
            code="mock_mode_disabled",
            status_code=403,
        )

    tokens = MockOAuthClient().exchange_code(
        code="mock-connect",
        redirect_uri=settings.google_redirect_uri,
        code_verifier="mock-verifier",
    )
    account = upsert_oauth_account(
        db,
        settings,
        tokens,
        provider="google",
        actor_id=user.username,
        action="oauth_account.mock_connected",
    )
    db.commit()
    db.refresh(account)
    return AccountSummary.model_validate(account)


@router.get("", response_model=list[AccountSummary])
def list_accounts(
    user: Annotated[SessionData, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> list[AccountSummary]:
    """Return safe summaries for all connected OAuth accounts."""
    del user
    stmt = select(OAuthAccount).order_by(OAuthAccount.created_at.desc())
    accounts = db.execute(stmt).scalars().all()
    return [AccountSummary.model_validate(account) for account in accounts]


@router.delete("/{account_id}")
def delete_account(
    account_id: str,
    user: Annotated[SessionData, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    """Delete a connected OAuth account and record an append-only audit event."""
    account = db.get(OAuthAccount, account_id)
    if account is None:
        raise NotFoundError("OAuth account not found", code="account_not_found")

    record_audit_event(
        db,
        actor_type="user",
        actor_id=user.username,
        action="oauth_account.deleted",
        resource_type="oauth_account",
        resource_id=account.id,
        metadata={
            "provider": account.provider,
            "email_address": account.email_address,
        },
    )
    db.delete(account)
    db.commit()
    return {"status": "deleted", "id": account_id}
