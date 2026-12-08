"""Fernet-based credential vault encryption service."""

from __future__ import annotations

from cryptography.fernet import Fernet, InvalidToken

from src.config import get_settings


class VaultError(Exception):
    """Base exception for credential vault errors."""


class VaultConfigError(VaultError):
    """Raised when VAULT_MASTER_KEY is missing or not a valid Fernet key."""


class VaultDecryptionError(VaultError):
    """Raised when encrypted credential data cannot be decrypted."""


def generate_fernet_key() -> str:
    """Generate a URL-safe base64-encoded 32-byte Fernet master key."""
    return Fernet.generate_key().decode("ascii")


class CryptoService:
    """Symmetric authenticated encryption service backed by Fernet (AES-128-CBC + HMAC-SHA256)."""

    def __init__(self, master_key: str) -> None:
        normalized = (master_key or "").strip()
        if not normalized:
            raise VaultConfigError(
                "VAULT_MASTER_KEY is not configured. Generate one with generate_fernet_key()."
            )

        try:
            self._fernet = Fernet(normalized.encode("ascii"))
        except (ValueError, TypeError, UnicodeEncodeError) as exc:
            raise VaultConfigError(
                "VAULT_MASTER_KEY must be a valid 32-byte URL-safe base64 Fernet key."
            ) from exc

    def encrypt(self, plaintext: str) -> str:
        """Encrypt a plaintext string and return a UTF-8 Fernet token."""
        if not isinstance(plaintext, str):
            raise TypeError("Plaintext credential must be a string.")
        token = self._fernet.encrypt(plaintext.encode("utf-8"))
        return token.decode("ascii")

    def decrypt(self, ciphertext: str) -> str:
        """Decrypt a Fernet token back into its UTF-8 plaintext string."""
        if not isinstance(ciphertext, str) or not ciphertext.strip():
            raise VaultDecryptionError("Encrypted credential payload is empty or invalid.")

        try:
            plaintext_bytes = self._fernet.decrypt(ciphertext.strip().encode("ascii"))
        except (InvalidToken, ValueError, TypeError, UnicodeEncodeError) as exc:
            raise VaultDecryptionError(
                "Failed to decrypt credential with the configured VAULT_MASTER_KEY."
            ) from exc

        return plaintext_bytes.decode("utf-8")


def get_crypto_service() -> CryptoService:
    """Instantiate CryptoService from VAULT_MASTER_KEY or VAULT_MASTER_KEY_FILE."""
    try:
        master_key = get_settings().resolve_vault_master_key()
    except OSError as exc:
        raise VaultConfigError(f"Unable to read VAULT_MASTER_KEY_FILE: {exc}") from exc
    return CryptoService(master_key)
