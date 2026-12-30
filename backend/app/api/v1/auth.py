"""Authentication and Google OAuth (PKCE + single-use state) endpoints."""

from __future__ import annotations

import secrets
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.v1.accounts import AccountSummary, upsert_oauth_account
from app.core.auth import (
    SESSION_MAX_AGE_SECONDS,
    SessionData,
    clear_session_cookie,
    consume_oauth_state,
    create_oauth_state,
    create_session_data,
    generate_pkce_pair,
    get_current_user,
    require_csrf,
    set_session_cookie,
    validate_redirect_uri,
    verify_admin_credentials,
)
from app.core.config import Settings, get_settings
from app.core.errors import AppError, AuthenticationError, ProviderError, ValidationError
from app.core.redis_client import get_redis_client
from app.db.session import get_db
from app.providers.factory import get_oauth_client
from app.providers.google_oauth import READ_ONLY_SCOPES
from app.services.audit import record_audit_event

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    """Admin username/password login payload."""

    username: str
    password: str


class SessionResponse(BaseModel):
    """Safe current-session metadata including the CSRF token for mutations."""

    username: str
    role: str
    csrf_token: str


class GoogleOAuthStartResponse(BaseModel):
    """Response payload containing authorization URL, state token, and mock flag."""

    authorization_url: str
    state: str
    mock_mode: bool


@router.post("/login", response_model=SessionResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> SessionResponse:
    """Authenticate the admin user and issue a signed HttpOnly session cookie."""
    if settings.google_sign_in:
        raise AuthenticationError("Use Google sign-in", code="google_only")
    peer = request.client.host if request.client else "unknown"
    key = f"auth:login:{peer}"
    redis = get_redis_client(settings)
    with redis.pipeline(transaction=True) as pipe:
        pipe.incr(key)
        pipe.expire(key, 60, nx=True)
        attempts, _ = pipe.execute()
    if attempts > 10:
        raise AppError(
            "Login rate limit reached. Try again in one minute.",
            code="login_rate_limited",
            status_code=429,
        )
    if not verify_admin_credentials(payload.username, payload.password, settings):
        raise AuthenticationError(
            "Invalid username or password",
            code="invalid_credentials",
        )

    redis.delete(key)
    session = create_session_data(username=settings.admin_username, role="admin")
    set_session_cookie(response, session, settings)
    record_audit_event(
        db,
        actor_type="user",
        actor_id=session.username,
        action="auth.login",
        resource_type="session",
        resource_id=session.session_id,
        metadata={"role": session.role},
    )
    db.commit()
    return SessionResponse(
        username=session.username,
        role=session.role,
        csrf_token=session.csrf_token,
    )


@router.post("/logout")
def logout(
    response: Response,
    user: Annotated[SessionData, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, str]:
    """Clear the authenticated session cookie."""
    get_redis_client(settings).set(
        f"session:revoked:{user.session_id}", "1", ex=SESSION_MAX_AGE_SECONDS
    )
    clear_session_cookie(response, settings)
    record_audit_event(
        db,
        actor_type="user",
        actor_id=user.username,
        action="auth.logout",
        resource_type="session",
        resource_id=user.session_id,
    )
    db.commit()
    return {"status": "logged_out"}


@router.get("/me", response_model=SessionResponse)
def me(user: Annotated[SessionData, Depends(get_current_user)]) -> SessionResponse:
    """Return the currently authenticated session profile and CSRF token."""
    return SessionResponse(
        username=user.username,
        role=user.role,
        csrf_token=user.csrf_token,
    )


@router.get("/google/start", response_model=GoogleOAuthStartResponse)
def google_oauth_start(
    user: Annotated[SessionData, Depends(get_current_user)],
    settings: Annotated[Settings, Depends(get_settings)],
    redirect_uri: str | None = Query(default=None),
) -> GoogleOAuthStartResponse:
    """Start Google OAuth 2.0 flow with PKCE S256 and single-use Redis state."""
    if settings.google_sign_in:
        raise AuthenticationError("Use Google sign-in", code="google_only")
    if (
        (settings.environment == "prod" or settings.google_read_only)
        and redirect_uri
        and redirect_uri != settings.google_redirect_uri
    ):
        raise ValidationError("Unexpected OAuth callback", code="invalid_redirect_uri")
    target_redirect_uri = validate_redirect_uri(
        redirect_uri or settings.google_redirect_uri,
        settings,
    )
    code_verifier, code_challenge = generate_pkce_pair()
    redis_client = get_redis_client(settings)
    state = create_oauth_state(
        redis_client,
        session_id=user.session_id,
        redirect_uri=target_redirect_uri,
        code_verifier=code_verifier,
    )
    authorization_url = get_oauth_client(settings).build_authorization_url(
        redirect_uri=target_redirect_uri,
        state=state,
        code_challenge=code_challenge,
        scopes=READ_ONLY_SCOPES if settings.google_read_only else None,
    )
    return GoogleOAuthStartResponse(
        authorization_url=authorization_url,
        state=state,
        mock_mode=settings.mock_mode,
    )


@router.get("/method")
def method(settings: Annotated[Settings, Depends(get_settings)]) -> dict[str, bool]:
    return {"google": settings.google_sign_in}


@router.get("/google/sign-in")
def sign_in(settings: Annotated[Settings, Depends(get_settings)]) -> RedirectResponse:
    if not settings.google_sign_in or settings.mock_mode:
        raise AuthenticationError("Google login is disabled", code="google_disabled")
    redirect = validate_redirect_uri(settings.google_redirect_uri, settings)
    browser = secrets.token_urlsafe(32)
    verifier, challenge = generate_pkce_pair()
    state = create_oauth_state(
        get_redis_client(settings),
        session_id=browser,
        redirect_uri=redirect,
        code_verifier=verifier,
    )
    url = get_oauth_client(settings).build_authorization_url(
        redirect_uri=redirect,
        state=state,
        code_challenge=challenge,
        scopes=[*READ_ONLY_SCOPES, "openid"],
    )
    response = RedirectResponse(url, status_code=303, headers={"Cache-Control": "no-store"})
    response.set_cookie(
        "mail_login",
        browser,
        httponly=True,
        secure=settings.environment == "prod",
        samesite="lax",
        max_age=600,
        path="/api/v1/auth/google",
    )
    return response


@router.get("/google/callback", response_model=AccountSummary)
def google_oauth_callback(
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
) -> AccountSummary | RedirectResponse:
    """Validate single-use OAuth state, exchange PKCE code, and store encrypted tokens."""
    user = None if settings.google_sign_in else get_current_user(request, settings)
    binding = user.session_id if user else request.cookies.get("mail_login")
    if not binding:
        raise AuthenticationError("Start Google login again", code="login_expired")
    redis_client = get_redis_client(settings)
    oauth_state = consume_oauth_state(
        redis_client,
        state=state or "",
        session_id=binding,
    )

    if error:
        raise ProviderError(
            f"OAuth authorization failed: {error}",
            code="oauth_provider_error",
            status_code=400,
            transient=False,
        )
    if not code or not code.strip():
        raise ValidationError(
            "Missing OAuth authorization code",
            code="missing_oauth_code",
        )

    tokens = get_oauth_client(settings).exchange_code(
        code=code,
        redirect_uri=oauth_state["redirect_uri"],
        code_verifier=oauth_state["code_verifier"],
    )
    if settings.google_read_only and (
        not set(READ_ONLY_SCOPES).issubset(tokens.scopes)
        or set(tokens.scopes).difference(READ_ONLY_SCOPES, {"openid", "email"})
    ):
        raise ValidationError(
            "Use a dedicated test project and grant only the requested read permissions.",
            code="unexpected_google_scopes",
        )
    account = upsert_oauth_account(
        db,
        settings,
        tokens,
        provider="google",
        actor_id=user.username if user else "google-login",
        action="oauth_account.connected",
    )
    db.commit()
    db.refresh(account)
    if settings.google_sign_in:
        session = create_session_data(username=account.email_address, role="google")
        session.account_id = account.id
        dest = "/" if account.gemini_key_enc else "/settings"
        response = RedirectResponse(
            settings.frontend_url.rstrip("/") + dest,
            status_code=303,
            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
        )
        response.delete_cookie("mail_login", path="/api/v1/auth/google")
        set_session_cookie(response, session, settings)
        return response
    return AccountSummary.model_validate(account)
