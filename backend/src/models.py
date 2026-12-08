"""SQLAlchemy 2.0 ORM models for Sophos Web Manager (MySQL 8 / MariaDB 10.11)."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
    text,
    true,
)
from sqlalchemy.dialects.mysql import LONGTEXT
from sqlalchemy.orm import Mapped, mapped_column, relationship

from src.database import Base

MYSQL_TABLE_ARGS: dict[str, str] = {
    "mysql_engine": "InnoDB",
    "mysql_charset": "utf8mb4",
    "mysql_collate": "utf8mb4_unicode_ci",
}

XML_LONG_TEXT = Text().with_variant(LONGTEXT, "mysql", "mariadb")


def utcnow() -> datetime:
    """Return timezone-aware UTC timestamp for Python-side defaults."""
    return datetime.now(timezone.utc)


class ConnectivityStatus(StrEnum):
    """Firewall probe connectivity states."""

    UNKNOWN = "UNKNOWN"
    ONLINE = "ONLINE"
    OFFLINE = "OFFLINE"
    AUTH_FAIL = "AUTH_FAIL"
    API_OFF = "API_OFF"
    IP_BLOCKED = "IP_BLOCKED"
    API_ERROR = "API_ERROR"


class JobStatus(StrEnum):
    """Batch job lifecycle states."""

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    PARTIAL_SUCCESS = "PARTIAL_SUCCESS"
    FAILED = "FAILED"


class JobItemStatus(StrEnum):
    """Per-firewall job execution states."""

    PENDING = "PENDING"
    DRY_RUN_OK = "DRY_RUN_OK"
    SUCCESS = "SUCCESS"
    SKIPPED_OFFLINE = "SKIPPED_OFFLINE"
    NO_CHANGES = "NO_CHANGES"
    FAILED = "FAILED"
    ROLLED_BACK = "ROLLED_BACK"


class Operator(Base):
    """Authenticated web manager operator (RBAC-ready)."""

    __tablename__ = "operators"
    __table_args__ = (MYSQL_TABLE_ARGS,)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="admin",
        server_default="admin",
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=true(),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=func.now(),
        onupdate=func.now(),
    )

    jobs: Mapped[list[Job]] = relationship(
        back_populates="operator",
        passive_deletes=True,
    )
    audit_logs: Mapped[list[AuditLog]] = relationship(
        back_populates="operator",
        passive_deletes=True,
    )


class Firewall(Base):
    """Managed Sophos XG/XGS firewall inventory entry."""

    __tablename__ = "firewalls"
    __table_args__ = (MYSQL_TABLE_ARGS,)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    group_name: Mapped[Optional[str]] = mapped_column(
        String(80),
        nullable=True,
        index=True,
    )
    candidate_ips: Mapped[list[str]] = mapped_column(
        JSON,
        nullable=False,
        default=list,
    )
    active_ip: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    api_port: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=7777,
        server_default=text("7777"),
    )
    sfos_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    api_version: Mapped[Optional[str]] = mapped_column(
        String(32),
        nullable=True,
        index=True,
    )
    connectivity_status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=ConnectivityStatus.UNKNOWN.value,
        server_default=ConnectivityStatus.UNKNOWN.value,
        index=True,
    )
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=func.now(),
        onupdate=func.now(),
    )

    credential: Mapped[Optional[FirewallCredential]] = relationship(
        back_populates="firewall",
        uselist=False,
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    job_items: Mapped[list[JobItem]] = relationship(
        back_populates="firewall",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    snapshots: Mapped[list[EntitySnapshot]] = relationship(
        back_populates="firewall",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class FirewallCredential(Base):
    """Fernet-encrypted per-firewall API credentials."""

    __tablename__ = "firewall_credentials"
    __table_args__ = (MYSQL_TABLE_ARGS,)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    firewall_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("firewalls.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    encrypted_username: Mapped[str] = mapped_column(Text, nullable=False)
    encrypted_password: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=func.now(),
        onupdate=func.now(),
    )

    firewall: Mapped[Firewall] = relationship(back_populates="credential")


class Job(Base):
    """Batch operation job across one or more firewalls."""

    __tablename__ = "jobs"
    __table_args__ = (MYSQL_TABLE_ARGS,)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    operator_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("operators.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    module: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    operation: Mapped[str] = mapped_column(String(64), nullable=False)
    dry_run: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=true(),
    )
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=JobStatus.PENDING.value,
        server_default=JobStatus.PENDING.value,
        index=True,
    )
    payload_json: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
        default=dict,
    )
    total_hosts: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    completed_hosts: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    failed_hosts: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=func.now(),
        index=True,
    )
    finished_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    operator: Mapped[Optional[Operator]] = relationship(back_populates="jobs")
    items: Mapped[list[JobItem]] = relationship(
        back_populates="job",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class EntitySnapshot(Base):
    """Pre/post-change XML snapshot for rollback and diff inspection."""

    __tablename__ = "entity_snapshots"
    __table_args__ = (MYSQL_TABLE_ARGS,)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    firewall_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("firewalls.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    module: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    entity_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    before_xml: Mapped[str] = mapped_column(XML_LONG_TEXT, nullable=False)
    after_xml: Mapped[Optional[str]] = mapped_column(XML_LONG_TEXT, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=func.now(),
        index=True,
    )

    firewall: Mapped[Firewall] = relationship(back_populates="snapshots")
    job_items: Mapped[list[JobItem]] = relationship(
        back_populates="snapshot",
        passive_deletes=True,
    )


class JobItem(Base):
    """Per-firewall execution result belonging to a batch Job."""

    __tablename__ = "job_items"
    __table_args__ = (
        Index("ix_job_items_job_id_status", "job_id", "status"),
        MYSQL_TABLE_ARGS,
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("jobs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    firewall_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("firewalls.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    firewall_name: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=JobItemStatus.PENDING.value,
        server_default=JobItemStatus.PENDING.value,
        index=True,
    )
    api_version_used: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    response_code: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    diff_summary: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    snapshot_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("entity_snapshots.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=func.now(),
    )
    finished_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    job: Mapped[Job] = relationship(back_populates="items")
    firewall: Mapped[Firewall] = relationship(back_populates="job_items")
    snapshot: Mapped[Optional[EntitySnapshot]] = relationship(
        back_populates="job_items"
    )


class AuditLog(Base):
    """Immutable operator and system audit trail."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_target_type_target_id", "target_type", "target_id"),
        MYSQL_TABLE_ARGS,
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    operator_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("operators.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    operator_username: Mapped[str] = mapped_column(String(100), nullable=False)
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    details_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=func.now(),
        index=True,
    )

    operator: Mapped[Optional[Operator]] = relationship(back_populates="audit_logs")
