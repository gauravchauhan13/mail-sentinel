"""Validate deployment settings before migrations touch persistent data."""

from app.core.config import get_settings

if __name__ == "__main__":
    get_settings().validate_startup_secrets()
