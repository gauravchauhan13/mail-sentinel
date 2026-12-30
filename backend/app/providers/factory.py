"""Factory functions selecting mock or Google providers from runtime settings."""

from __future__ import annotations

from app.core.config import Settings, get_settings
from app.providers.calendar_client import GoogleCalendarClient
from app.providers.gmail_client import GmailApiClient
from app.providers.google_oauth import GoogleOAuthClient, MockOAuthClient, OAuthClient
from app.providers.mock_provider import MockCalendarProvider, MockMailProvider
from app.providers.protocols import CalendarProvider, MailProvider


def get_oauth_client(settings: Settings | None = None) -> OAuthClient:
    """Return MockOAuthClient in mock mode, else GoogleOAuthClient."""
    resolved = settings if settings is not None else get_settings()
    if resolved.mock_mode:
        return MockOAuthClient()
    return GoogleOAuthClient(
        client_id=resolved.google_client_id,
        client_secret=resolved.google_client_secret,
    )


def get_mail_provider(settings: Settings | None = None) -> MailProvider:
    """Return MockMailProvider in mock mode, else GmailApiClient."""
    resolved = settings if settings is not None else get_settings()
    if resolved.mock_mode:
        return MockMailProvider()
    return GmailApiClient()


def get_calendar_provider(settings: Settings | None = None) -> CalendarProvider:
    """Return MockCalendarProvider in mock mode, else GoogleCalendarClient."""
    resolved = settings if settings is not None else get_settings()
    if resolved.mock_mode:
        return MockCalendarProvider()
    return GoogleCalendarClient()
