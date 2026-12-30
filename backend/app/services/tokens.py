"""Refresh Google credentials in an independent, row-locked transaction."""

from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.crypto import TokenCipher, build_token_aad
from app.core.errors import NotFoundError, ProviderError
from app.db.models import OAuthAccount
from app.providers.factory import get_oauth_client

RECONNECT = "google_reconnect_required"


def _reconnect() -> ProviderError:
    return ProviderError(
        "Reconnect your Google account", code=RECONNECT, status_code=409, transient=False
    )


def access_token_for(db: Session, account: OAuthAccount, settings: Settings) -> str:
    cipher = TokenCipher.from_settings(settings)
    deadline = datetime.now(UTC) + timedelta(minutes=2)
    aad = build_token_aad(account.id, account.provider, "access_token")
    if account.sync_status == "reconnect_required":
        raise _reconnect()
    if (account.expires_at and account.expires_at > deadline) or (
        account.expires_at is None and settings.mock_mode
    ):
        return cipher.decrypt(account.access_token_enc, aad=aad)

    # PostgreSQL serializes refreshes across the API, MCP and worker processes.
    # Never commit the caller's business transaction to persist token rotation.
    with Session(db.get_bind(), expire_on_commit=False) as tx:
        current = tx.get(OAuthAccount, account.id, with_for_update=True)
        if current is None:
            raise NotFoundError("OAuth account not found", code="account_not_found")
        if current.sync_status == "reconnect_required":
            raise _reconnect()
        if current.expires_at and current.expires_at > deadline:
            return cipher.decrypt(current.access_token_enc, aad=aad)
        refresh_aad = build_token_aad(current.id, current.provider, "refresh_token")
        try:
            if not current.refresh_token_enc:
                raise _reconnect()
            refresh = cipher.decrypt(current.refresh_token_enc, aad=refresh_aad)
            tokens = get_oauth_client(settings).refresh_access_token(
                refresh_token=refresh, email_address=current.email_address
            )
        except ProviderError as exc:
            if exc.code == RECONNECT:
                current.sync_status = "reconnect_required"
                current.last_error = RECONNECT
                tx.commit()
                db.expire(account)
            raise
        if not tokens.access_token.strip() or tokens.expires_at is None:
            raise ProviderError("Invalid token refresh response", code="invalid_refresh_response")
        current.access_token_enc = cipher.encrypt(tokens.access_token, aad=aad)
        current.refresh_token_enc = cipher.encrypt(tokens.refresh_token or refresh, aad=refresh_aad)
        current.key_version = cipher.active_key_version
        current.expires_at = tokens.expires_at
        tx.commit()
        db.expire(account)
        return tokens.access_token
