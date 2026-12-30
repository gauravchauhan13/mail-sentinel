"""AEAD encryption (AES-256-GCM) for OAuth tokens and sensitive secrets."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
from collections.abc import Mapping
from typing import TYPE_CHECKING

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.errors import CryptoError

if TYPE_CHECKING:
    from app.core.config import Settings

ENVELOPE_VERSION = "v1"
NONCE_LENGTH = 12
KEY_LENGTH = 32
GCM_TAG_LENGTH = 16
MOCK_KEY_VERSION = "v1-mock"
_MOCK_KEY_MATERIAL = hashlib.sha256(b"mock-only-dev-key").digest()


def _b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _b64decode_strict(encoded: str, *, label: str) -> bytes:
    if not encoded or any(ch.isspace() for ch in encoded):
        raise CryptoError(f"Invalid base64 encoding for {label}")
    padded = encoded + ("=" * (-len(encoded) % 4))
    try:
        return base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error, UnicodeEncodeError) as exc:
        raise CryptoError(f"Invalid base64 encoding for {label}") from exc


def _parse_key_bytes(b64_key: str, *, kid: str) -> bytes:
    key = _b64decode_strict(b64_key, label=f"key '{kid}'")
    if len(key) != KEY_LENGTH:
        raise CryptoError(f"Encryption key '{kid}' must decode to exactly {KEY_LENGTH} bytes")
    return key


def parse_encryption_keys(raw_keys: str) -> dict[str, bytes]:
    """Parse TOKEN_ENCRYPTION_KEYS into a mapping of key id -> 32-byte key.

    Supported formats:
    - Comma-separated versioned entries: ``v1:<urlsafe_b64_32byte>,v2:<urlsafe_b64_32byte>``
    - Single raw urlsafe base64 32-byte key (mapped to ``v1``)
    """
    entries = [entry.strip() for entry in raw_keys.split(",") if entry.strip()]
    if not entries:
        raise CryptoError("TOKEN_ENCRYPTION_KEYS must contain at least one key")

    parsed: dict[str, bytes] = {}
    if len(entries) == 1 and ":" not in entries[0]:
        parsed["v1"] = _parse_key_bytes(entries[0], kid="v1")
        return parsed

    for entry in entries:
        if ":" not in entry:
            raise CryptoError(
                "Multi-key TOKEN_ENCRYPTION_KEYS entries must use 'kid:base64_key' format"
            )
        kid, b64_key = entry.split(":", 1)
        kid = kid.strip()
        b64_key = b64_key.strip()
        if not kid or any(ch.isspace() for ch in kid):
            raise CryptoError("Encryption key id must be non-empty and contain no whitespace")
        if kid in parsed:
            raise CryptoError(f"Duplicate encryption key id '{kid}'")
        parsed[kid] = _parse_key_bytes(b64_key, kid=kid)

    return parsed


def build_token_aad(account_id: str, provider: str, field: str) -> bytes:
    """Build deterministic AEAD associated data binding a ciphertext to its context."""
    return f"{account_id}|{provider}|{field}".encode()


class TokenCipher:
    """AES-256-GCM token encryption with versioned key rotation support."""

    def __init__(self, keys: Mapping[str, bytes], active_key_version: str) -> None:
        if not keys:
            raise CryptoError("At least one encryption key is required")
        if not active_key_version or active_key_version not in keys:
            raise CryptoError(
                f"Active key version '{active_key_version}' is not present in key ring"
            )

        ciphers: dict[str, AESGCM] = {}
        for kid, key in keys.items():
            if not kid or ":" in kid or any(ch.isspace() for ch in kid):
                raise CryptoError(f"Invalid encryption key id '{kid}'")
            if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_LENGTH:
                raise CryptoError(f"Encryption key '{kid}' must be exactly {KEY_LENGTH} bytes")
            ciphers[kid] = AESGCM(bytes(key))

        self._ciphers = ciphers
        self._active_key_version = active_key_version

    @property
    def active_key_version(self) -> str:
        """Return the key version used for new encryptions."""
        return self._active_key_version

    @classmethod
    def from_settings(cls, settings: Settings) -> TokenCipher:
        """Construct a TokenCipher from application settings."""
        raw_keys = settings.token_encryption_keys.strip()
        if raw_keys:
            keys = parse_encryption_keys(raw_keys)
            return cls(keys, active_key_version=settings.token_active_key_version)

        if settings.mock_mode or settings.environment == "test":
            return cls(
                {MOCK_KEY_VERSION: _MOCK_KEY_MATERIAL},
                active_key_version=MOCK_KEY_VERSION,
            )

        raise CryptoError("TOKEN_ENCRYPTION_KEYS required")

    def encrypt(self, plaintext: str, *, aad: bytes) -> str:
        """Encrypt a UTF-8 string into an authenticated envelope."""
        if not isinstance(plaintext, str):
            raise CryptoError("Plaintext must be a string")
        if not isinstance(aad, bytes):
            raise CryptoError("AAD must be bytes")

        nonce = os.urandom(NONCE_LENGTH)
        cipher = self._ciphers[self._active_key_version]
        ciphertext = cipher.encrypt(nonce, plaintext.encode("utf-8"), aad)
        return (
            f"{ENVELOPE_VERSION}:{self._active_key_version}:"
            f"{_b64encode(nonce)}:{_b64encode(ciphertext)}"
        )

    def decrypt(self, token_envelope: str, *, aad: bytes) -> str:
        """Decrypt and verify an authenticated token envelope."""
        if not isinstance(token_envelope, str):
            raise CryptoError("Token envelope must be a string")
        if not isinstance(aad, bytes):
            raise CryptoError("AAD must be bytes")

        parts = token_envelope.split(":")
        if len(parts) != 4:
            raise CryptoError("Malformed token envelope")

        version, kid, nonce_b64, ciphertext_b64 = parts
        if version != ENVELOPE_VERSION:
            raise CryptoError(f"Unsupported token envelope version '{version}'")

        cipher = self._ciphers.get(kid)
        if cipher is None:
            raise CryptoError(f"Unknown encryption key version '{kid}'")

        nonce = _b64decode_strict(nonce_b64, label="nonce")
        if len(nonce) != NONCE_LENGTH:
            raise CryptoError("Invalid nonce length in token envelope")

        ciphertext = _b64decode_strict(ciphertext_b64, label="ciphertext")
        if len(ciphertext) < GCM_TAG_LENGTH:
            raise CryptoError("Invalid ciphertext length in token envelope")

        try:
            plaintext_bytes = cipher.decrypt(nonce, ciphertext, aad)
        except (InvalidTag, ValueError, TypeError) as exc:
            raise CryptoError("Failed to decrypt token envelope") from exc

        try:
            return plaintext_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CryptoError("Decrypted token payload is not valid UTF-8") from exc

    def rotate(self, token_envelope: str, *, aad: bytes) -> str:
        """Decrypt using the envelope's key id and re-encrypt with the active key id."""
        plaintext = self.decrypt(token_envelope, aad=aad)
        return self.encrypt(plaintext, aad=aad)
