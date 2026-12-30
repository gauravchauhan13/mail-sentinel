"""Google OAuth 2.0 client (PKCE) and offline mock implementation."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlencode

import httpx

from app.core.errors import ProviderError
from app.providers.protocols import OAuthTokens

GOOGLE_OAUTH_SCOPES: list[str] = [
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.compose",
    "https://www.googleapis.com/auth/calendar.readonly",
    "https://www.googleapis.com/auth/calendar.events",
    "https://www.googleapis.com/auth/userinfo.email",
]

READ_ONLY_SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/calendar.readonly",
    "https://www.googleapis.com/auth/userinfo.email",
]

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v2/userinfo"
MOCK_AUTH_URL = "https://accounts.mockmail.local/o/oauth2/v2/auth"
MOCK_EMAIL_ADDRESS = "alex.morgan@mockmail.local"


@runtime_checkable
class OAuthClient(Protocol):
    """Protocol for OAuth authorization URL creation, code exchange, and token refresh."""

    def build_authorization_url(
        self,
        *,
        redirect_uri: str,
        state: str,
        code_challenge: str,
        scopes: list[str] | None = None,
    ) -> str: ...

    def exchange_code(
        self,
        *,
        code: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> OAuthTokens: ...

    def refresh_access_token(
        self,
        *,
        refresh_token: str,
        email_address: str = "",
    ) -> OAuthTokens: ...


@contextmanager
def managed_http_client(
    http_client: httpx.Client | None,
    *,
    timeout: float = 15.0,
) -> Iterator[httpx.Client]:
    """Yield an injected httpx.Client or create and close a temporary one."""
    if http_client is not None:
        yield http_client
        return
    with httpx.Client(timeout=timeout) as client:
        yield client


def raise_for_google_response(
    response: httpx.Response,
    *,
    provider_name: str,
    operation: str,
) -> None:
    """Map non-2xx Google API responses into structured ProviderError instances."""
    if response.is_success:
        return
    status = response.status_code
    transient = status == 429 or status >= 500
    raise ProviderError(
        f"{provider_name} {operation} failed with status {status}",
        code=f"{provider_name.lower().replace(' ', '_')}_http_error",
        status_code=status,
        details={"operation": operation, "upstream_status": status},
        transient=transient,
    )


def map_google_transport_error(
    exc: httpx.HTTPError,
    *,
    provider_name: str,
    operation: str,
) -> ProviderError:
    """Map httpx transport/timeout exceptions into transient ProviderError instances."""
    return ProviderError(
        f"{provider_name} {operation} transport error",
        code=f"{provider_name.lower().replace(' ', '_')}_transport_error",
        status_code=502,
        details={"operation": operation, "error_type": type(exc).__name__},
        transient=True,
    )


def _compute_expires_at(expires_in: Any) -> datetime | None:
    if isinstance(expires_in, (int, float)) and expires_in > 0:
        return datetime.now(UTC) + timedelta(seconds=int(expires_in))
    return None


def _parse_scopes(raw_scope: Any) -> list[str]:
    if isinstance(raw_scope, str) and raw_scope.strip():
        return raw_scope.split()
    return list(GOOGLE_OAUTH_SCOPES)


class GoogleOAuthClient:
    """Real Google OAuth 2.0 client using PKCE (S256) and minimal mail/calendar scopes."""

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        timeout: float = 15.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._client_id = client_id
        self._client_secret = client_secret
        self._timeout = timeout
        self._http_client = http_client

    def build_authorization_url(
        self,
        *,
        redirect_uri: str,
        state: str,
        code_challenge: str,
        scopes: list[str] | None = None,
    ) -> str:
        """Build a Google OAuth 2.0 authorization URL with PKCE S256 parameters."""
        params = {
            "client_id": self._client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(scopes or GOOGLE_OAUTH_SCOPES),
            "access_type": "offline",
            "prompt": "consent",
            "include_granted_scopes": "false"
            if scopes
            and set(READ_ONLY_SCOPES).issubset(scopes)
            and not set(scopes).difference(READ_ONLY_SCOPES, {"openid"})
            else "true",
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        return f"{GOOGLE_AUTH_URL}?{urlencode(params)}"

    def _fetch_identity(self, client: httpx.Client, access_token: str) -> tuple[str, str | None]:
        try:
            response = client.get(
                GOOGLE_USERINFO_URL,
                headers={"Authorization": f"Bearer {access_token}"},
            )
        except httpx.HTTPError as exc:
            raise map_google_transport_error(
                exc,
                provider_name="Google OAuth",
                operation="userinfo",
            ) from exc
        raise_for_google_response(response, provider_name="Google OAuth", operation="userinfo")
        payload = response.json()
        email = payload.get("email")
        if not isinstance(email, str) or not email.strip():
            raise ProviderError(
                "Google OAuth userinfo response missing email address",
                code="google_oauth_missing_email",
                status_code=502,
                transient=False,
            )
        subject = payload.get("id")
        verified = payload.get("verified_email") is True
        return email.strip(), subject if verified and isinstance(subject, str) else None

    def _parse_token_response(
        self,
        response: httpx.Response,
        *,
        operation: str,
    ) -> dict[str, Any]:
        raise_for_google_response(response, provider_name="Google OAuth", operation=operation)
        data = response.json()
        if not isinstance(data, dict) or not isinstance(data.get("access_token"), str):
            raise ProviderError(
                f"Google OAuth {operation} returned invalid token payload",
                code="google_oauth_invalid_payload",
                status_code=502,
                transient=False,
            )
        return data

    def exchange_code(
        self,
        *,
        code: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> OAuthTokens:
        """Exchange an authorization code and PKCE verifier for OAuth tokens."""
        form = {
            "client_id": self._client_id,
            "client_secret": self._client_secret,
            "code": code,
            "code_verifier": code_verifier,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        }
        with managed_http_client(self._http_client, timeout=self._timeout) as client:
            try:
                response = client.post(GOOGLE_TOKEN_URL, data=form)
            except httpx.HTTPError as exc:
                raise map_google_transport_error(
                    exc,
                    provider_name="Google OAuth",
                    operation="exchange_code",
                ) from exc
            data = self._parse_token_response(response, operation="exchange_code")
            access_token = data["access_token"]
            email_address, subject = self._fetch_identity(client, access_token)

        refresh_raw = data.get("refresh_token")
        return OAuthTokens(
            access_token=access_token,
            refresh_token=refresh_raw if isinstance(refresh_raw, str) else None,
            expires_at=_compute_expires_at(data.get("expires_in")),
            scopes=_parse_scopes(data.get("scope")),
            google_subject=subject,
            email_address=email_address,
        )

    def refresh_access_token(
        self,
        *,
        refresh_token: str,
        email_address: str = "",
    ) -> OAuthTokens:
        """Refresh an expired Google OAuth access token using a refresh token."""
        form = {
            "client_id": self._client_id,
            "client_secret": self._client_secret,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        }
        with managed_http_client(self._http_client, timeout=self._timeout) as client:
            try:
                response = client.post(GOOGLE_TOKEN_URL, data=form)
            except httpx.HTTPError as exc:
                raise map_google_transport_error(
                    exc,
                    provider_name="Google OAuth",
                    operation="refresh_token",
                ) from exc
            if response.status_code == 400:
                try:
                    error = response.json()
                except ValueError:
                    error = None
                if isinstance(error, dict) and error.get("error") == "invalid_grant":
                    raise ProviderError(
                        "Reconnect your Google account",
                        code="google_reconnect_required",
                        status_code=409,
                        transient=False,
                    )
            data = self._parse_token_response(response, operation="refresh_token")
            access_token = data["access_token"]
            resolved_email = email_address.strip() or self._fetch_identity(client, access_token)[0]

        rotated_refresh = data.get("refresh_token")
        return OAuthTokens(
            access_token=access_token,
            refresh_token=rotated_refresh if isinstance(rotated_refresh, str) else refresh_token,
            expires_at=_compute_expires_at(data.get("expires_in")),
            scopes=_parse_scopes(data.get("scope")),
            email_address=resolved_email,
        )


class MockOAuthClient:
    """Deterministic offline OAuth client with zero network calls."""

    def build_authorization_url(
        self,
        *,
        redirect_uri: str,
        state: str,
        code_challenge: str,
        scopes: list[str] | None = None,
    ) -> str:
        """Return a mock authorization URL preserving PKCE S256 and state parameters."""
        params = {
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(scopes or GOOGLE_OAUTH_SCOPES),
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "mock": "true",
        }
        return f"{MOCK_AUTH_URL}?{urlencode(params)}"

    def exchange_code(
        self,
        *,
        code: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> OAuthTokens:
        """Return deterministic offline mock OAuth tokens without network access."""
        digest = hashlib.sha256(f"{code}|{redirect_uri}".encode()).hexdigest()[:12]
        return OAuthTokens(
            access_token=f"mock-access-token-{digest}",
            refresh_token=f"mock-refresh-token-{digest}",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
            scopes=list(GOOGLE_OAUTH_SCOPES),
            email_address=MOCK_EMAIL_ADDRESS,
        )

    def refresh_access_token(
        self,
        *,
        refresh_token: str,
        email_address: str = "",
    ) -> OAuthTokens:
        """Return deterministic refreshed mock OAuth tokens without network access."""
        digest = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()[:12]
        return OAuthTokens(
            access_token=f"mock-access-token-refreshed-{digest}",
            refresh_token=refresh_token,
            expires_at=datetime.now(UTC) + timedelta(hours=1),
            scopes=list(GOOGLE_OAUTH_SCOPES),
            email_address=email_address.strip() or MOCK_EMAIL_ADDRESS,
        )
