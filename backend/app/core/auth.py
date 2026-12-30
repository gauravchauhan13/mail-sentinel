"""Session cookies, CSRF protection, credential verification, and OAuth PKCE/state."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import uuid
from typing import Annotated, Any
from urllib.parse import urlsplit

import redis
from fastapi import Depends, Request, Response
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from pydantic import BaseModel
from pydantic import ValidationError as PydanticValidationError

from app.core.config import Settings, get_settings
from app.core.errors import AuthenticationError, SecurityError
from app.core.redis_client import get_redis_client

SESSION_COOKIE_NAME = "mail_assistant_session"
SESSION_MAX_AGE_SECONDS = 86400
_SESSION_SALT = "mail-assistant-session-v1"
_DEV_TEST_SESSION_SECRET = "dev-test-only-mail-assistant-session-secret-not-for-prod"
_OAUTH_STATE_PREFIX = "oauth:state:"


class SessionData(BaseModel):
    """Authenticated user session stored in a signed HttpOnly cookie."""

    account_id: str | None = None
    session_id: str
    username: str
    role: str
    csrf_token: str


def _resolve_session_secret(settings: Settings) -> str:
    secret = settings.session_secret.strip()
    if secret:
        return secret
    if settings.mock_mode or settings.environment == "test":
        return _DEV_TEST_SESSION_SECRET
    raise SecurityError(
        "SESSION_SECRET must be configured outside mock/test mode",
        code="missing_session_secret",
        status_code=500,
    )


def _get_serializer(settings: Settings) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(_resolve_session_secret(settings), salt=_SESSION_SALT)


def create_session_data(username: str, role: str = "admin") -> SessionData:
    """Create a fresh session payload with unique session and CSRF identifiers."""
    return SessionData(
        session_id=str(uuid.uuid4()),
        username=username,
        role=role,
        csrf_token=secrets.token_urlsafe(32),
    )


def serialize_session(session: SessionData, settings: Settings) -> str:
    """Sign and serialize a SessionData instance for cookie storage."""
    return _get_serializer(settings).dumps(session.model_dump())


def deserialize_session(
    token: str,
    settings: Settings,
    *,
    max_age: int = SESSION_MAX_AGE_SECONDS,
) -> SessionData:
    """Verify signature/age and deserialize a session cookie value."""
    serializer = _get_serializer(settings)
    try:
        raw_payload = serializer.loads(token, max_age=max_age)
        return SessionData.model_validate(raw_payload)
    except (BadSignature, SignatureExpired, PydanticValidationError, TypeError, ValueError) as exc:
        raise AuthenticationError(
            "Invalid or expired session",
            code="invalid_session",
        ) from exc


def set_session_cookie(response: Response, session: SessionData, settings: Settings) -> None:
    """Attach the signed HttpOnly session cookie to an HTTP response."""
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=serialize_session(session, settings),
        httponly=True,
        samesite="lax",
        secure=(settings.environment == "prod"),
        max_age=SESSION_MAX_AGE_SECONDS,
        path="/",
    )


def clear_session_cookie(response: Response, settings: Settings) -> None:
    """Remove the session cookie from an HTTP response."""
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        httponly=True,
        samesite="lax",
        secure=(settings.environment == "prod"),
        path="/",
    )


def verify_admin_credentials(username: str, password: str, settings: Settings) -> bool:
    """Verify admin credentials using constant-time comparisons."""
    username_ok = hmac.compare_digest(
        username.encode("utf-8"),
        settings.admin_username.encode("utf-8"),
    )
    password_ok = hmac.compare_digest(
        password.encode("utf-8"),
        settings.admin_password.encode("utf-8"),
    )
    return username_ok & password_ok


def get_current_user(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> SessionData:
    """FastAPI dependency returning the authenticated session or raising 401."""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        raise AuthenticationError(
            "Authentication required",
            code="authentication_required",
        )
    user = deserialize_session(token, settings)
    if settings.google_sign_in != bool(user.account_id) or (
        settings.google_sign_in and user.role != "google"
    ):
        raise AuthenticationError("Sign in again", code="invalid_session")
    if get_redis_client(settings).exists(f"session:revoked:{user.session_id}"):
        raise AuthenticationError("Session ended", code="session_revoked")
    return user


def require_csrf(
    request: Request,
    user: Annotated[SessionData, Depends(get_current_user)],
) -> SessionData:
    """FastAPI dependency enforcing X-CSRF-Token header verification."""
    provided = request.headers.get("X-CSRF-Token", "")
    if not provided or not hmac.compare_digest(
        provided.encode("utf-8"),
        user.csrf_token.encode("utf-8"),
    ):
        raise SecurityError(
            "Missing or invalid CSRF token",
            code="csrf_invalid",
            status_code=403,
        )
    return user


def generate_pkce_pair() -> tuple[str, str]:
    """Generate a cryptographic PKCE code_verifier and S256 code_challenge pair."""
    code_verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return code_verifier, code_challenge


def _extract_origin(url: str) -> str:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SecurityError(
            "Redirect URI must use http or https scheme",
            code="invalid_redirect_uri",
            status_code=403,
        )
    if parsed.username is not None or parsed.password is not None:
        raise SecurityError(
            "Redirect URI must not contain user credentials",
            code="invalid_redirect_uri",
            status_code=403,
        )
    if not parsed.hostname:
        raise SecurityError(
            "Redirect URI must contain a valid host",
            code="invalid_redirect_uri",
            status_code=403,
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise SecurityError(
            "Redirect URI contains an invalid port",
            code="invalid_redirect_uri",
            status_code=403,
        ) from exc

    hostname = parsed.hostname.lower()
    host_display = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 80 if scheme == "http" else 443
    if port is None or port == default_port:
        return f"{scheme}://{host_display}"
    return f"{scheme}://{host_display}:{port}"


def validate_redirect_uri(redirect_uri: str, settings: Settings) -> str:
    """Validate that a redirect URI's origin is explicitly allowlisted."""
    if not redirect_uri or any(ch.isspace() for ch in redirect_uri):
        raise SecurityError(
            "Invalid redirect URI",
            code="invalid_redirect_uri",
            status_code=403,
        )
    parsed = urlsplit(redirect_uri)
    if parsed.fragment:
        raise SecurityError(
            "Redirect URI must not include a URL fragment",
            code="invalid_redirect_uri",
            status_code=403,
        )

    origin = _extract_origin(redirect_uri)
    allowed_origins: set[str] = set()
    for candidate in settings.allowed_redirect_origins:
        try:
            allowed_origins.add(_extract_origin(candidate))
        except SecurityError:
            continue

    if origin not in allowed_origins:
        raise SecurityError(
            "Redirect URI origin is not allowed",
            code="invalid_redirect_uri",
            status_code=403,
        )
    return redirect_uri


def _oauth_state_key(state: str) -> str:
    digest = hashlib.sha256(state.encode("utf-8")).hexdigest()
    return f"{_OAUTH_STATE_PREFIX}{digest}"


def create_oauth_state(
    redis_client: Any,
    *,
    session_id: str,
    redirect_uri: str,
    code_verifier: str,
    ttl_seconds: int = 600,
) -> str:
    """Create and persist a single-use OAuth state token hashed with SHA-256."""
    state = secrets.token_urlsafe(32)
    payload = json.dumps(
        {
            "session_id": session_id,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        }
    )
    redis_client.set(_oauth_state_key(state), payload, ex=ttl_seconds)
    return state


def _atomic_getdel(redis_client: Any, key: str) -> str | bytes | None:
    getdel = getattr(redis_client, "getdel", None)
    if callable(getdel):
        try:
            result: str | bytes | None = getdel(key)
            return result
        except redis.exceptions.ResponseError as exc:
            if "unknown command" not in str(exc).lower():
                raise

    with redis_client.pipeline() as pipe:
        while True:
            try:
                pipe.watch(key)
                value: str | bytes | None = pipe.get(key)
                pipe.multi()
                pipe.delete(key)
                pipe.execute()
                return value
            except redis.exceptions.WatchError:
                continue


def consume_oauth_state(
    redis_client: Any,
    *,
    state: str,
    session_id: str,
) -> dict[str, str]:
    """Atomically fetch and delete OAuth state, verifying session ownership."""
    if not state or not isinstance(state, str):
        raise SecurityError(
            "Missing OAuth state",
            code="invalid_oauth_state",
            status_code=403,
        )

    raw = _atomic_getdel(redis_client, _oauth_state_key(state))
    if raw is None:
        raise SecurityError(
            "OAuth state is invalid, expired, or already used",
            code="invalid_oauth_state",
            status_code=403,
        )

    try:
        decoded = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        record = json.loads(decoded)
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError) as exc:
        raise SecurityError(
            "Corrupted OAuth state record",
            code="invalid_oauth_state",
            status_code=403,
        ) from exc

    if not isinstance(record, dict):
        raise SecurityError(
            "Corrupted OAuth state record",
            code="invalid_oauth_state",
            status_code=403,
        )

    stored_session_id = record.get("session_id")
    redirect_uri = record.get("redirect_uri")
    code_verifier = record.get("code_verifier")
    if (
        not isinstance(stored_session_id, str)
        or not isinstance(redirect_uri, str)
        or not isinstance(code_verifier, str)
    ):
        raise SecurityError(
            "Incomplete OAuth state record",
            code="invalid_oauth_state",
            status_code=403,
        )

    if not hmac.compare_digest(stored_session_id.encode("utf-8"), session_id.encode("utf-8")):
        raise SecurityError(
            "OAuth state does not match the active session",
            code="oauth_state_mismatch",
            status_code=403,
        )

    return {
        "session_id": stored_session_id,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
    }
