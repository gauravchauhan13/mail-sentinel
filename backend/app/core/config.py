"""Application configuration via environment variables."""

from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed runtime settings loaded from environment variables and `.env`."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Autonomous Email AI Assistant"
    environment: Literal["dev", "test", "prod"] = "dev"
    mock_mode: bool = True
    enable_mail_writes: bool = False
    enable_calendar_writes: bool = False
    pause_mail_writes: bool = False
    pause_calendar_writes: bool = False

    @property
    def analysis_enabled(self) -> bool:
        return self.environment != "prod" or self.llm_provider != "mock"

    def writes_allowed(self, action: str) -> bool:
        if self.google_read_only:
            return False
        if action == "create_calendar_event":
            return not self.pause_calendar_writes and (
                self.mock_mode or self.enable_calendar_writes
            )
        return not self.pause_mail_writes and (self.mock_mode or self.enable_mail_writes)

    database_url: str = "sqlite:///./mail_assistant.db"
    redis_url: str = "redis://localhost:6379/0"
    use_fake_redis: bool = False

    token_encryption_keys: str = ""
    token_active_key_version: str = "v1"
    session_secret: str = ""

    admin_username: str = "admin"
    admin_password: str = "admin-dev-password"

    google_client_id: str = ""
    google_read_only: bool = False
    google_sign_in: bool = False
    google_client_secret: str = ""
    google_redirect_uri: str = "http://localhost:8000/api/v1/auth/google/callback"
    allowed_redirect_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:3000", "http://localhost:8000"]
    )
    frontend_url: str = "http://localhost:3000"

    llm_provider: Literal["mock", "gemini", "openai_compatible"] = "mock"
    gemini_api_key: str = Field(default="", repr=False)
    llm_api_key: str = ""
    llm_base_url: str = ""
    llm_model: str = ""

    working_hours_start: int = 9
    working_hours_end: int = 17
    default_timezone: str = "UTC"
    meeting_buffer_minutes: int = 15
    eval_max_attempts: int = 3

    def validate_startup_secrets(self) -> None:
        """Ensure required secrets and OAuth settings are present outside mock/test modes."""
        if not self.mock_mode and self.environment != "test":
            if not self.token_encryption_keys.strip():
                raise ValueError(
                    "TOKEN_ENCRYPTION_KEYS must be set when MOCK_MODE=false and ENVIRONMENT!=test."
                )
            if not self.session_secret.strip() or len(self.session_secret) < 16:
                raise ValueError(
                    "SESSION_SECRET must be at least 16 characters when MOCK_MODE=false and ENVIRONMENT!=test."
                )
            if not self.google_client_id.strip() or not self.google_client_secret.strip():
                raise ValueError(
                    "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET must be set when MOCK_MODE=false and ENVIRONMENT!=test."
                )

        if self.google_sign_in and (
            self.mock_mode
            or not self.google_read_only
            or self.llm_provider != "gemini"
            or self.gemini_api_key
        ):
            raise ValueError(
                "Google sign-in requires real read-only Google, LLM_PROVIDER=gemini and no shared GEMINI_API_KEY"
            )
        if (
            not self.google_sign_in
            and not self.mock_mode
            and self.llm_provider == "gemini"
            and not self.gemini_api_key.strip()
        ):
            raise ValueError("Configure GEMINI_API_KEY for Gemini 3.1 Flash-Lite")
        if self.environment != "prod":
            return
        from app.core.crypto import TokenCipher

        if self.mock_mode or self.use_fake_redis:
            raise ValueError("Production requires MOCK_MODE=false and USE_FAKE_REDIS=false")
        TokenCipher.from_settings(self)
        if len(self.session_secret.strip()) < 32:
            raise ValueError("Production SESSION_SECRET requires at least 32 characters")
        if not self.google_sign_in and (
            not self.admin_username.strip()
            or len(self.admin_password.strip()) < 16
            or self.admin_password.strip() == "admin-dev-password"
        ):
            raise ValueError(
                "Set a unique ADMIN_PASSWORD of at least 16 characters and ADMIN_USERNAME"
            )
        database = urlsplit(self.database_url)
        if (
            database.scheme != "postgresql+psycopg"
            or not database.hostname
            or database.password == "mail_assistant"
        ):
            raise ValueError(
                "Production requires a PostgreSQL DATABASE_URL without default credentials"
            )
        redis = urlsplit(self.redis_url)
        if redis.scheme not in {"redis", "rediss"} or not redis.hostname:
            raise ValueError("Invalid REDIS_URL")
        origins = set(self.allowed_redirect_origins)
        for origin in origins:
            parsed = urlsplit(origin)
            if (
                parsed.scheme != "https"
                or not parsed.hostname
                or parsed.username is not None
                or "*" in origin
                or origin != f"https://{parsed.netloc}"
                or any(c.isspace() for c in origin)
            ):
                raise ValueError("ALLOWED_REDIRECT_ORIGINS must contain exact HTTPS origins")
        callback = urlsplit(self.google_redirect_uri)
        if (
            self.frontend_url not in origins
            or f"{callback.scheme}://{callback.netloc}" not in origins
            or callback.path != "/api/v1/auth/google/callback"
            or callback.query
            or callback.fragment
        ):
            raise ValueError(
                "Allowlist FRONTEND_URL and GOOGLE_REDIRECT_URI with the exact callback path"
            )
        if self.llm_provider == "openai_compatible" and (
            not self.llm_api_key.strip()
            or not self.llm_model.strip()
            or not self.llm_base_url.startswith("https://")
        ):
            raise ValueError("Configure LLM_API_KEY, LLM_MODEL and HTTPS LLM_BASE_URL")


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()


def clear_settings_cache() -> None:
    """Clear the cached settings instance so env changes take effect."""
    get_settings.cache_clear()
