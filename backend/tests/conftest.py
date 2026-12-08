"""Shared pytest fixtures and an in-memory AsyncSession double for offline unit tests."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.sql.elements import BinaryExpression, BooleanClauseList, UnaryExpression
from src.auth.service import hash_password
from src.config import Settings, get_settings
from src.database import get_db
from src.jobs.runner import JobRunner, get_job_runner
from src.main import create_app
from src.models import (
    AuditLog,
    EntitySnapshot,
    Firewall,
    FirewallCredential,
    Job,
    JobItem,
    Operator,
)


class _ScalarResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def all(self) -> list[Any]:
        return list(self._rows)

    def first(self) -> Any:
        return self._rows[0] if self._rows else None


class InMemoryAsyncSession:
    """In-memory SQLAlchemy AsyncSession double supporting Phase 1 and Phase 2 queries offline."""

    def __init__(self) -> None:
        self.operators: list[Operator] = []
        self.firewalls: list[Firewall] = []
        self.credentials: list[FirewallCredential] = []
        self.jobs: list[Job] = []
        self.job_items: list[JobItem] = []
        self.snapshots: list[EntitySnapshot] = []
        self.audit_logs: list[AuditLog] = []
        self._next_ids: dict[type[Any], int] = {
            Operator: 1,
            Firewall: 1,
            FirewallCredential: 1,
            Job: 1,
            JobItem: 1,
            EntitySnapshot: 1,
            AuditLog: 1,
        }
        self.committed = False
        self.rolled_back = False

    def _table_for_model(self, model: type[Any]) -> list[Any]:
        mapping: dict[type[Any], list[Any]] = {
            Operator: self.operators,
            Firewall: self.firewalls,
            FirewallCredential: self.credentials,
            Job: self.jobs,
            JobItem: self.job_items,
            EntitySnapshot: self.snapshots,
            AuditLog: self.audit_logs,
        }
        if model not in mapping:
            raise NotImplementedError(f"Unsupported model in InMemoryAsyncSession: {model}")
        return mapping[model]

    def _assign_id_and_timestamps(self, instance: Any) -> None:
        now = datetime.now(UTC)
        model_cls = type(instance)
        if getattr(instance, "id", None) is None:
            instance.id = self._next_ids[model_cls]
            self._next_ids[model_cls] += 1
        if hasattr(instance, "created_at") and getattr(instance, "created_at", None) is None:
            instance.created_at = now
        if hasattr(instance, "updated_at") and getattr(instance, "updated_at", None) is None:
            instance.updated_at = now

    def add(self, instance: Any) -> None:
        self._assign_id_and_timestamps(instance)
        table = self._table_for_model(type(instance))
        if instance not in table:
            table.append(instance)

        if isinstance(instance, Firewall) and instance.credential is not None:
            cred = instance.credential
            cred.firewall_id = instance.id
            cred.firewall = instance
            self.add(cred)
        elif isinstance(instance, FirewallCredential):
            fw = next((item for item in self.firewalls if item.id == instance.firewall_id), None)
            if fw is not None:
                fw.credential = instance
                instance.firewall = fw
        elif isinstance(instance, JobItem):
            job = next((item for item in self.jobs if item.id == instance.job_id), None)
            if job is not None and instance not in job.items:
                job.items.append(instance)
            fw = next((item for item in self.firewalls if item.id == instance.firewall_id), None)
            if fw is not None:
                instance.firewall = fw
            if instance.snapshot_id is not None:
                snap = next(
                    (item for item in self.snapshots if item.id == instance.snapshot_id),
                    None,
                )
                if snap is not None and instance not in snap.job_items:
                    snap.job_items.append(instance)
        elif isinstance(instance, EntitySnapshot):
            fw = next((item for item in self.firewalls if item.id == instance.firewall_id), None)
            if fw is not None:
                instance.firewall = fw

    async def delete(self, instance: Any) -> None:
        if isinstance(instance, Firewall):
            if instance.credential in self.credentials:
                self.credentials.remove(instance.credential)
            if instance in self.firewalls:
                self.firewalls.remove(instance)
        else:
            table = self._table_for_model(type(instance))
            if instance in table:
                table.remove(instance)

    async def flush(self) -> None:
        for fw in self.firewalls:
            if fw.credential is not None and fw.credential not in self.credentials:
                fw.credential.firewall_id = fw.id
                self.add(fw.credential)
        for job in self.jobs:
            job.operator = next((op for op in self.operators if op.id == job.operator_id), None)
        for snap in self.snapshots:
            snap.job_items = [item for item in self.job_items if item.snapshot_id == snap.id]

    async def commit(self) -> None:
        await self.flush()
        self.committed = True

    async def rollback(self) -> None:
        self.rolled_back = True

    async def refresh(self, instance: Any) -> None:
        return None

    def _sync_relationships(self) -> None:
        for fw in self.firewalls:
            fw.credential = next(
                (cred for cred in self.credentials if cred.firewall_id == fw.id),
                None,
            )
        for job in self.jobs:
            job.operator = next((op for op in self.operators if op.id == job.operator_id), None)
            job.items = [item for item in self.job_items if item.job_id == job.id]
        for snap in self.snapshots:
            snap.firewall = next(
                (fw for fw in self.firewalls if fw.id == snap.firewall_id),
                None,
            )  # type: ignore[assignment]
            snap.job_items = [item for item in self.job_items if item.snapshot_id == snap.id]

    @staticmethod
    def _extract_predicates(whereclause: Any) -> list[BinaryExpression[Any]]:
        if whereclause is None:
            return []
        if isinstance(whereclause, BooleanClauseList):
            result: list[BinaryExpression[Any]] = []
            for clause in whereclause.clauses:
                result.extend(InMemoryAsyncSession._extract_predicates(clause))
            return result
        if isinstance(whereclause, BinaryExpression):
            return [whereclause]
        return []

    @staticmethod
    def _matches_predicate(row: Any, pred: BinaryExpression[Any]) -> bool:
        col_name = getattr(pred.left, "key", None)
        if col_name is None:
            return True
        actual = getattr(row, col_name, None)
        op_name = getattr(pred.operator, "__name__", "")
        right = pred.right
        expected = getattr(right, "value", None)
        if expected is None and hasattr(right, "element"):
            expected = getattr(right.element, "value", None)

        if op_name in ("in_op", "in"):
            if isinstance(expected, Sequence) and not isinstance(expected, (str, bytes)):
                return actual in expected
            return False
        if op_name == "ne":
            return actual != expected
        return actual == expected

    def _query_rows(self, stmt: Any) -> tuple[list[Any], Any, Any]:
        self._sync_relationships()
        desc = stmt.column_descriptions[0]
        entity = desc.get("entity")
        expr = desc.get("expr")
        target_model = entity or getattr(expr, "class_", None)
        rows = list(self._table_for_model(target_model))

        for pred in self._extract_predicates(stmt.whereclause):
            rows = [row for row in rows if self._matches_predicate(row, pred)]

        order_clauses = getattr(stmt, "_order_by_clauses", ())
        for clause in reversed(order_clauses):
            descending = False
            col_expr = clause
            if isinstance(clause, UnaryExpression):
                col_expr = clause.element
                descending = "desc" in str(clause.modifier).lower()
            col_name = getattr(col_expr, "key", None)
            if col_name:
                rows.sort(
                    key=lambda r: (getattr(r, col_name) is None, getattr(r, col_name)),
                    reverse=descending,
                )

        offset_val = getattr(stmt, "_offset_clause", None)
        if offset_val is not None and getattr(offset_val, "value", None) is not None:
            rows = rows[int(offset_val.value) :]

        limit_val = getattr(stmt, "_limit_clause", None)
        if limit_val is not None and getattr(limit_val, "value", None) is not None:
            rows = rows[: int(limit_val.value)]

        return rows, entity, expr

    async def scalars(self, stmt: Any) -> _ScalarResult:
        rows, entity, expr = self._query_rows(stmt)
        if entity is None and hasattr(expr, "key"):
            rows = [getattr(row, expr.key) for row in rows]
        return _ScalarResult(rows)

    async def scalar(self, stmt: Any) -> Any:
        rows, entity, expr = self._query_rows(stmt)
        if not rows:
            return None
        first = rows[0]
        if entity is None and hasattr(expr, "key"):
            return getattr(first, expr.key)
        return first


class InMemorySessionFactory:
    """Async context manager factory returning a shared `InMemoryAsyncSession`."""

    def __init__(self, session: InMemoryAsyncSession) -> None:
        self._session = session

    def __call__(self) -> InMemorySessionFactory:
        return self

    async def __aenter__(self) -> InMemoryAsyncSession:
        return self._session

    async def __aexit__(self, *_args: Any) -> None:
        return None


@pytest.fixture
def fake_db() -> InMemoryAsyncSession:
    """Provide an isolated in-memory AsyncSession double."""
    return InMemoryAsyncSession()


@pytest.fixture
def test_settings(monkeypatch: pytest.MonkeyPatch) -> Settings:
    """Provide deterministic test settings without reading local .env files."""
    monkeypatch.setenv("JWT_SECRET_KEY", "test-only-jwt-secret-key-at-least-32-bytes")
    monkeypatch.setenv("JWT_ALGORITHM", "HS256")
    monkeypatch.setenv("JWT_EXPIRE_MINUTES", "60")
    monkeypatch.setenv(
        "VAULT_MASTER_KEY",
        "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
    )
    monkeypatch.setenv("VAULT_MASTER_KEY_FILE", "")
    monkeypatch.setenv("CORS_ORIGINS", "http://localhost:3000")
    monkeypatch.setenv("LOG_LEVEL", "INFO")
    get_settings.cache_clear()
    settings = get_settings()
    yield settings
    get_settings.cache_clear()


@pytest.fixture
def seeded_admin(fake_db: InMemoryAsyncSession) -> Operator:
    """Insert an active admin operator into the in-memory session."""
    admin = Operator(
        username="admin",
        password_hash=hash_password("AdminSecret!123"),
        role="admin",
        is_active=True,
    )
    fake_db.add(admin)
    return admin


@pytest.fixture
async def client(
    fake_db: InMemoryAsyncSession,
    test_settings: Settings,
) -> AsyncClient:
    """Create an ASGI AsyncClient wired to the FastAPI app with overridden DB."""
    app = create_app(settings=test_settings, run_startup_seed=False)

    async def _override_get_db() -> Any:
        yield fake_db

    test_runner = JobRunner(session_factory=InMemorySessionFactory(fake_db))  # type: ignore[arg-type]

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_job_runner] = lambda: test_runner

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as async_client:
        yield async_client
