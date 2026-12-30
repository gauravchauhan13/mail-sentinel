"""Application domain error hierarchy."""

from typing import Any


class AppError(Exception):
    """Base error for structured domain and HTTP error handling."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "app_error",
        status_code: int = 400,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details = details or {}


class SecurityError(AppError):
    """Raised on security policy or authorization violations."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "security_error",
        status_code: int = 403,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, code=code, status_code=status_code, details=details)


class CryptoError(SecurityError):
    """Raised when token encryption, decryption, or key configuration fails."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "crypto_error",
        status_code: int = 500,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, code=code, status_code=status_code, details=details)


class AuthenticationError(AppError):
    """Raised when authentication fails or credentials/session are invalid."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "authentication_error",
        status_code: int = 401,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, code=code, status_code=status_code, details=details)


class ValidationError(AppError):
    """Raised on domain or payload validation errors."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "validation_error",
        status_code: int = 422,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, code=code, status_code=status_code, details=details)


class NotFoundError(AppError):
    """Raised when a requested resource does not exist."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "not_found",
        status_code: int = 404,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, code=code, status_code=status_code, details=details)


class ConflictError(AppError):
    """Raised on resource state or uniqueness conflicts."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "conflict",
        status_code: int = 409,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, code=code, status_code=status_code, details=details)


class ProviderError(AppError):
    """Raised when an external provider (Google, LLM, etc.) request fails."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "provider_error",
        status_code: int = 502,
        details: dict[str, Any] | None = None,
        transient: bool = True,
    ) -> None:
        super().__init__(message, code=code, status_code=status_code, details=details)
        self.transient = transient
