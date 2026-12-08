"""ASGI audit logging middleware and validation error sanitizer."""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Sequence
from typing import Any
from uuid import uuid4

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from src.security.masking import (
    is_sensitive_key,
    mask_log_message,
    redact_query_string,
    redact_sensitive_data,
)

audit_logger = logging.getLogger("sophos_manager.http_audit")

_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _extract_header(scope: Scope, target_name: bytes) -> str | None:
    for raw_name, raw_value in scope.get("headers", ()):
        if raw_name.lower() == target_name:
            return raw_value.decode("latin-1").strip()
    return None


def _resolve_request_id(scope: Scope) -> str:
    incoming = _extract_header(scope, b"x-request-id")
    if incoming and _SAFE_REQUEST_ID_RE.match(incoming):
        return incoming
    return uuid4().hex[:16]


def sanitize_validation_errors(errors: Sequence[Any]) -> list[dict[str, Any]]:
    """Strip or redact sensitive values from FastAPI RequestValidationError payloads."""
    sanitized_errors: list[dict[str, Any]] = []
    for err in errors:
        if not isinstance(err, dict):
            sanitized_errors.append({"msg": mask_log_message(str(err))})
            continue

        item = dict(err)
        loc = item.get("loc", ())
        has_sensitive_loc = any(is_sensitive_key(str(segment)) for segment in loc)

        if "msg" in item and isinstance(item["msg"], str):
            item["msg"] = mask_log_message(item["msg"])

        if "input" in item:
            item["input"] = "***" if has_sensitive_loc else redact_sensitive_data(item["input"])

        if "ctx" in item:
            item["ctx"] = redact_sensitive_data(item["ctx"])

        sanitized_errors.append(item)

    return sanitized_errors


class AuditLoggingMiddleware:
    """Pure ASGI middleware logging masked HTTP requests and injecting security headers.

    Avoids Starlette BaseHTTPMiddleware request/response buffering so SSE streams
    pass through unmodified while keeping headers, queries, and errors redacted.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        start_ns = time.perf_counter_ns()
        request_id = _resolve_request_id(scope)
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        raw_query = (scope.get("query_string") or b"").decode("latin-1")
        safe_query = redact_query_string(raw_query)
        target = f"{path}?{safe_query}" if safe_query else path
        client = scope.get("client")
        client_ip = client[0] if isinstance(client, tuple) and client else "-"

        status_code = 500

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                headers = MutableHeaders(scope=message)
                headers.setdefault("x-request-id", request_id)
                headers.setdefault("x-content-type-options", "nosniff")
                headers.setdefault("x-frame-options", "DENY")
                headers.setdefault("referrer-policy", "strict-origin-when-cross-origin")
                if path.startswith("/api/auth"):
                    headers.setdefault("cache-control", "no-store")
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception as exc:
            duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000
            audit_logger.error(
                "http_error request_id=%s method=%s target=%s "
                "duration_ms=%.2f client_ip=%s error=%s",
                request_id,
                method,
                target,
                duration_ms,
                client_ip,
                mask_log_message(f"{exc.__class__.__name__}: {exc}"),
            )
            raise

        duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000
        audit_logger.info(
            "http_request request_id=%s method=%s target=%s "
            "status=%d duration_ms=%.2f client_ip=%s",
            request_id,
            method,
            target,
            status_code,
            duration_ms,
            client_ip,
        )
