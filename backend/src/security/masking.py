"""Secret masking helpers for Sophos XML payloads, logs, and audit persistence."""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, urlencode

from sqlalchemy.ext.asyncio import AsyncSession

from src.models import AuditLog

if TYPE_CHECKING:
    from src.models import Operator

_XML_SECRET_TAGS = (
    "Password|PasswordHash|SharedSecret|PreSharedKey|Secret|Passphrase|APIPassword"
)

_XML_TAG_SECRET_RE = re.compile(
    rf"(<(?:\w+:)?({_XML_SECRET_TAGS})\b[^>]*?(?<!/)>)(.*?)(</(?:\w+:)?\2\s*>)",
    re.IGNORECASE | re.DOTALL,
)

_URLENCODED_XML_SECRET_RE = re.compile(
    rf"(%3C(?:\w+%3A)?({_XML_SECRET_TAGS})%3E)(.*?)(%3C%2F(?:\w+%3A)?\2%3E)",
    re.IGNORECASE | re.DOTALL,
)

_XML_ATTR_SECRET_RE = re.compile(
    r"""(\b(?:password|passwordhash|secret|sharedsecret|presharedkey|passphrase)\s*=\s*)(["'])(.*?)\2""",
    re.IGNORECASE | re.DOTALL,
)

_BEARER_TOKEN_RE = re.compile(
    r"\b(Bearer\s+)[A-Za-z0-9._~+/=-]{4,}",
    re.IGNORECASE,
)

_COOKIE_SECRET_RE = re.compile(
    r"\b(sophos_session=)([^;\s]+)",
    re.IGNORECASE,
)

_JSON_SECRET_RE = re.compile(
    r"""(["']?(?:password|password_hash|passphrase|secret|token|access_token|jwt_secret_key|vault_master_key|master_key|api_key|apikey|encrypted_password)["']?\s*:\s*)(["'])(?:\\.|(?!\2).)*\2""",
    re.IGNORECASE,
)

_KV_SECRET_RE = re.compile(
    r"""(\b(?:password|password_hash|passphrase|secret|token|access_token|jwt_secret_key|vault_master_key|master_key|api_key|apikey|authorization|cookie)\s*=\s*)([^\s&;,"']+)""",
    re.IGNORECASE,
)

_SENSITIVE_KEY_TOKENS = (
    "password",
    "token",
    "secret",
    "passphrase",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "private_key",
    "master_key",
)


def mask_xml_secrets(xml_text: str) -> str:
    """Redact XML password/secret elements and attributes before logging or error storage."""
    if not xml_text:
        return xml_text

    masked = _XML_TAG_SECRET_RE.sub(r"\1***\4", xml_text)
    masked = _URLENCODED_XML_SECRET_RE.sub(r"\1***\4", masked)
    masked = _XML_ATTR_SECRET_RE.sub(r"\1\2***\2", masked)
    return masked


def mask_log_message(message: str) -> str:
    """Redact XML secrets, bearer tokens, session cookies, and password pairs in text logs."""
    if not message:
        return message

    masked = mask_xml_secrets(message)
    masked = _BEARER_TOKEN_RE.sub(r"\1***", masked)
    masked = _COOKIE_SECRET_RE.sub(r"\1***", masked)
    masked = _JSON_SECRET_RE.sub(r"\1\2***\2", masked)
    masked = _KV_SECRET_RE.sub(r"\1***", masked)
    return masked


def is_sensitive_key(key: str) -> bool:
    """Return True when a field/header/parameter name likely carries a secret."""
    lowered = key.lower()
    return any(token in lowered for token in _SENSITIVE_KEY_TOKENS)


def redact_query_string(query_string: str) -> str:
    """Redact sensitive query parameter values before logging URLs."""
    if not query_string:
        return ""
    pairs = parse_qsl(query_string, keep_blank_values=True)
    if not pairs:
        return mask_log_message(query_string)
    sanitized_pairs = [
        (k, "***" if is_sensitive_key(k) else mask_log_message(v))
        for k, v in pairs
    ]
    return urlencode(sanitized_pairs)


def redact_sensitive_data(value: Any) -> Any:
    """Recursively redact sensitive dictionary keys and XML/token secrets inside nested data."""
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if is_sensitive_key(key_str):
                sanitized[key_str] = "***"
            else:
                sanitized[key_str] = redact_sensitive_data(item)
        return sanitized

    if isinstance(value, list):
        return [redact_sensitive_data(item) for item in value]

    if isinstance(value, tuple):
        return [redact_sensitive_data(item) for item in value]

    if isinstance(value, str):
        return mask_log_message(value)

    if isinstance(value, BaseException):
        return mask_log_message(str(value))

    return value


class SecretMaskingFilter(logging.Filter):
    """Logging filter that redacts secrets in formatted log messages, args, and tracebacks."""

    def filter(self, record: logging.LogRecord) -> bool:
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: "***" if is_sensitive_key(str(k)) else redact_sensitive_data(v)
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(redact_sensitive_data(arg) for arg in record.args)

        try:
            formatted = record.getMessage()
        except Exception:
            formatted = str(record.msg)

        record.msg = mask_log_message(formatted)
        record.args = None

        if record.exc_text:
            record.exc_text = mask_log_message(record.exc_text)

        return True


class MaskedFormatter(logging.Formatter):
    """Formatter applying a final secret-masking pass over the rendered log line."""

    def format(self, record: logging.LogRecord) -> str:
        rendered = super().format(record)
        return mask_log_message(rendered)


def configure_logging(level: str = "INFO") -> None:
    """Configure masked structured logging for application and Uvicorn loggers idempotently."""
    numeric_level = getattr(logging, (level or "INFO").upper(), logging.INFO)
    app_logger = logging.getLogger("sophos_manager")
    app_logger.setLevel(numeric_level)

    if not any(
        getattr(handler, "_sophos_masked_handler", False)
        for handler in app_logger.handlers
    ):
        handler = logging.StreamHandler()
        handler.setFormatter(
            MaskedFormatter(
                fmt="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S",
            )
        )
        handler.addFilter(SecretMaskingFilter())
        handler._sophos_masked_handler = True  # type: ignore[attr-defined]
        app_logger.addHandler(handler)
        app_logger.propagate = False

    for external_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        ext_logger = logging.getLogger(external_name)
        if not any(isinstance(flt, SecretMaskingFilter) for flt in ext_logger.filters):
            ext_logger.addFilter(SecretMaskingFilter())


async def record_audit_log(
    db: AsyncSession,
    *,
    operator: Operator | str | None,
    action: str,
    target_type: str,
    target_id: str | int | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Create and flush an AuditLog entry with all sensitive fields redacted."""
    if operator is None:
        operator_id: int | None = None
        operator_username = "system"
    elif isinstance(operator, str):
        operator_id = None
        operator_username = (operator.strip() or "system")[:100]
    else:
        operator_id = operator.id
        operator_username = operator.username[:100]

    sanitized_details: dict[str, Any] | None = None
    if details is not None:
        redacted = redact_sensitive_data(details)
        sanitized_details = (
            redacted if isinstance(redacted, dict) else {"value": redacted}
        )

    entry = AuditLog(
        operator_id=operator_id,
        operator_username=operator_username,
        action=action[:100],
        target_type=target_type[:64],
        target_id=str(target_id)[:120] if target_id is not None else None,
        details_json=sanitized_details,
    )
    db.add(entry)
    await db.flush()
    return entry
