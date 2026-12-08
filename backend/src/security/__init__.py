"""Security utilities: credential vault encryption, XML masking, and audit logging."""

from src.security.crypto import (
    CryptoService,
    VaultConfigError,
    VaultDecryptionError,
    VaultError,
    generate_fernet_key,
    get_crypto_service,
)
from src.security.masking import (
    MaskedFormatter,
    SecretMaskingFilter,
    configure_logging,
    is_sensitive_key,
    mask_log_message,
    mask_xml_secrets,
    record_audit_log,
    redact_query_string,
    redact_sensitive_data,
)
from src.security.middleware import (
    AuditLoggingMiddleware,
    sanitize_validation_errors,
)

__all__ = [
    "AuditLoggingMiddleware",
    "CryptoService",
    "MaskedFormatter",
    "SecretMaskingFilter",
    "VaultConfigError",
    "VaultDecryptionError",
    "VaultError",
    "configure_logging",
    "generate_fernet_key",
    "get_crypto_service",
    "is_sensitive_key",
    "mask_log_message",
    "mask_xml_secrets",
    "record_audit_log",
    "redact_query_string",
    "redact_sensitive_data",
    "sanitize_validation_errors",
]
