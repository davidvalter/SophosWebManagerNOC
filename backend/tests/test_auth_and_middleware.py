"""Unit tests for authentication routes, RBAC, startup seeding, and HTTP audit middleware."""

from __future__ import annotations

import logging

import pytest
from httpx import AsyncClient
from src.auth.service import ensure_initial_operator, hash_password
from src.config import Settings
from src.models import Operator

from tests.conftest import InMemoryAsyncSession


async def test_health_endpoint_sets_security_headers(client: AsyncClient) -> None:
    response = await client.get("/api/health", headers={"X-Request-ID": "req-health-1"})
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "sophos-web-manager"}
    assert response.headers["x-request-id"] == "req-health-1"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"


async def test_login_me_and_logout_flow(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    seeded_admin: Operator,
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.INFO, logger="sophos_manager.http_audit"):
        login_res = await client.post(
            "/api/auth/login?token=leak-check",
            json={"username": "admin", "password": "AdminSecret!123"},
        )

    assert login_res.status_code == 200
    assert login_res.headers.get("cache-control") == "no-store"
    body = login_res.json()
    assert body["token_type"] == "bearer"
    assert body["operator"]["username"] == "admin"
    assert body["operator"]["role"] == "admin"
    assert "password_hash" not in body["operator"]
    assert "sophos_session" in login_res.cookies
    assert "AdminSecret!123" not in caplog.text
    assert "leak-check" not in caplog.text

    token = body["access_token"]
    me_bearer = await client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert me_bearer.status_code == 200
    assert me_bearer.json()["username"] == "admin"

    me_cookie = await client.get("/api/auth/me")
    assert me_cookie.status_code == 200
    assert me_cookie.json()["username"] == "admin"

    logout_res = await client.post("/api/auth/logout")
    assert logout_res.status_code == 200
    assert [log.action for log in fake_db.audit_logs] == ["auth.login", "auth.logout"]


async def test_login_rejects_bad_password_and_inactive_operator(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    seeded_admin: Operator,
) -> None:
    bad_res = await client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "WrongPassword!"},
    )
    assert bad_res.status_code == 401
    assert fake_db.audit_logs[-1].action == "auth.login_failed"

    seeded_admin.is_active = False
    inactive_res = await client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "AdminSecret!123"},
    )
    assert inactive_res.status_code == 401


async def test_create_operator_enforces_rbac_and_sanitizes_422_errors(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    seeded_admin: Operator,
) -> None:
    non_admin = Operator(
        username="viewer1",
        password_hash=hash_password("ViewerPass!123"),
        role="viewer",
        is_active=True,
    )
    fake_db.add(non_admin)

    viewer_login = await client.post(
        "/api/auth/login",
        json={"username": "viewer1", "password": "ViewerPass!123"},
    )
    viewer_token = viewer_login.json()["access_token"]

    forbidden = await client.post(
        "/api/auth/operators",
        headers={"Authorization": f"Bearer {viewer_token}"},
        json={
            "username": "noc.op1",
            "password": "ValidOperatorPass!123",
            "role": "operator",
        },
    )
    assert forbidden.status_code == 403

    admin_login = await client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "AdminSecret!123"},
    )
    admin_token = admin_login.json()["access_token"]

    # Validation error must NOT echo the raw submitted password in detail[*].input
    invalid_res = await client.post(
        "/api/auth/operators",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"username": "noc.op1", "password": "TinyPass1", "role": "operator"},
    )
    assert invalid_res.status_code == 422
    assert "TinyPass1" not in invalid_res.text
    assert any(err.get("input") == "***" for err in invalid_res.json()["detail"])

    created = await client.post(
        "/api/auth/operators",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "username": "noc.op1",
            "password": "ValidOperatorPass!123",
            "role": "operator",
        },
    )
    assert created.status_code == 201
    assert created.json()["username"] == "noc.op1"
    stored = next(op for op in fake_db.operators if op.username == "noc.op1")
    assert stored.password_hash != "ValidOperatorPass!123"
    assert stored.password_hash.startswith("$2")


async def test_ensure_initial_operator_is_idempotent(
    fake_db: InMemoryAsyncSession,
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ADMIN_USERNAME", "noc-admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "BootstrapAdmin!123")
    cfg = Settings()

    created = await ensure_initial_operator(fake_db, settings=cfg)  # type: ignore[arg-type]
    assert created is not None
    assert created.username == "noc-admin"
    assert created.role == "admin"
    assert created.password_hash != "BootstrapAdmin!123"

    second = await ensure_initial_operator(fake_db, settings=cfg)  # type: ignore[arg-type]
    assert second is None
    assert len(fake_db.operators) == 1
