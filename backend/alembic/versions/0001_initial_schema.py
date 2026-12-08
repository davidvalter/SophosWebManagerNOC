"""Initial MySQL schema for Sophos Web Manager.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-11-30 18:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision: str = "0001_initial_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

XML_LONG_TEXT = sa.Text().with_variant(mysql.LONGTEXT(), "mysql", "mariadb")


def upgrade() -> None:
    """Create initial tables, foreign keys, and indexes."""
    op.create_table(
        "operators",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("username", sa.String(length=100), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column(
            "role",
            sa.String(length=32),
            server_default="admin",
            nullable=False,
        ),
        sa.Column(
            "is_active",
            sa.Boolean(),
            server_default=sa.true(),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_operators"),
        sa.UniqueConstraint("username", name="uq_operators_username"),
        mysql_charset="utf8mb4",
        mysql_collate="utf8mb4_unicode_ci",
        mysql_engine="InnoDB",
    )

    op.create_table(
        "firewalls",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("group_name", sa.String(length=80), nullable=True),
        sa.Column("candidate_ips", sa.JSON(), nullable=False),
        sa.Column("active_ip", sa.String(length=255), nullable=True),
        sa.Column(
            "api_port",
            sa.Integer(),
            server_default=sa.text("7777"),
            nullable=False,
        ),
        sa.Column("sfos_version", sa.String(length=64), nullable=True),
        sa.Column("api_version", sa.String(length=32), nullable=True),
        sa.Column(
            "connectivity_status",
            sa.String(length=32),
            server_default="UNKNOWN",
            nullable=False,
        ),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_firewalls"),
        sa.UniqueConstraint("name", name="uq_firewalls_name"),
        mysql_charset="utf8mb4",
        mysql_collate="utf8mb4_unicode_ci",
        mysql_engine="InnoDB",
    )
    op.create_index(
        "ix_firewalls_group_name", "firewalls", ["group_name"], unique=False
    )
    op.create_index(
        "ix_firewalls_api_version", "firewalls", ["api_version"], unique=False
    )
    op.create_index(
        "ix_firewalls_connectivity_status",
        "firewalls",
        ["connectivity_status"],
        unique=False,
    )

    op.create_table(
        "firewall_credentials",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("firewall_id", sa.Integer(), nullable=False),
        sa.Column("encrypted_username", sa.Text(), nullable=False),
        sa.Column("encrypted_password", sa.Text(), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["firewall_id"],
            ["firewalls.id"],
            name="fk_firewall_credentials_firewall_id_firewalls",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_firewall_credentials"),
        sa.UniqueConstraint(
            "firewall_id", name="uq_firewall_credentials_firewall_id"
        ),
        mysql_charset="utf8mb4",
        mysql_collate="utf8mb4_unicode_ci",
        mysql_engine="InnoDB",
    )

    op.create_table(
        "jobs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("operator_id", sa.Integer(), nullable=True),
        sa.Column("module", sa.String(length=64), nullable=False),
        sa.Column("operation", sa.String(length=64), nullable=False),
        sa.Column(
            "dry_run",
            sa.Boolean(),
            server_default=sa.true(),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.String(length=32),
            server_default="PENDING",
            nullable=False,
        ),
        sa.Column("payload_json", sa.JSON(), nullable=False),
        sa.Column(
            "total_hosts",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "completed_hosts",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "failed_hosts",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["operator_id"],
            ["operators.id"],
            name="fk_jobs_operator_id_operators",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_jobs"),
        mysql_charset="utf8mb4",
        mysql_collate="utf8mb4_unicode_ci",
        mysql_engine="InnoDB",
    )
    op.create_index("ix_jobs_operator_id", "jobs", ["operator_id"], unique=False)
    op.create_index("ix_jobs_module", "jobs", ["module"], unique=False)
    op.create_index("ix_jobs_status", "jobs", ["status"], unique=False)
    op.create_index("ix_jobs_created_at", "jobs", ["created_at"], unique=False)

    op.create_table(
        "entity_snapshots",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("firewall_id", sa.Integer(), nullable=False),
        sa.Column("module", sa.String(length=64), nullable=False),
        sa.Column("entity_name", sa.String(length=255), nullable=True),
        sa.Column("before_xml", XML_LONG_TEXT, nullable=False),
        sa.Column("after_xml", XML_LONG_TEXT, nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["firewall_id"],
            ["firewalls.id"],
            name="fk_entity_snapshots_firewall_id_firewalls",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_entity_snapshots"),
        mysql_charset="utf8mb4",
        mysql_collate="utf8mb4_unicode_ci",
        mysql_engine="InnoDB",
    )
    op.create_index(
        "ix_entity_snapshots_firewall_id",
        "entity_snapshots",
        ["firewall_id"],
        unique=False,
    )
    op.create_index(
        "ix_entity_snapshots_module",
        "entity_snapshots",
        ["module"],
        unique=False,
    )
    op.create_index(
        "ix_entity_snapshots_created_at",
        "entity_snapshots",
        ["created_at"],
        unique=False,
    )

    op.create_table(
        "job_items",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("job_id", sa.Integer(), nullable=False),
        sa.Column("firewall_id", sa.Integer(), nullable=False),
        sa.Column("firewall_name", sa.String(length=120), nullable=False),
        sa.Column(
            "status",
            sa.String(length=32),
            server_default="PENDING",
            nullable=False,
        ),
        sa.Column("api_version_used", sa.String(length=32), nullable=True),
        sa.Column("response_code", sa.String(length=32), nullable=True),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column("diff_summary", sa.JSON(), nullable=True),
        sa.Column("snapshot_id", sa.Integer(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["firewall_id"],
            ["firewalls.id"],
            name="fk_job_items_firewall_id_firewalls",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["job_id"],
            ["jobs.id"],
            name="fk_job_items_job_id_jobs",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["snapshot_id"],
            ["entity_snapshots.id"],
            name="fk_job_items_snapshot_id_entity_snapshots",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_job_items"),
        mysql_charset="utf8mb4",
        mysql_collate="utf8mb4_unicode_ci",
        mysql_engine="InnoDB",
    )
    op.create_index("ix_job_items_job_id", "job_items", ["job_id"], unique=False)
    op.create_index(
        "ix_job_items_firewall_id", "job_items", ["firewall_id"], unique=False
    )
    op.create_index("ix_job_items_status", "job_items", ["status"], unique=False)
    op.create_index(
        "ix_job_items_snapshot_id", "job_items", ["snapshot_id"], unique=False
    )
    op.create_index(
        "ix_job_items_job_id_status",
        "job_items",
        ["job_id", "status"],
        unique=False,
    )

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("operator_id", sa.Integer(), nullable=True),
        sa.Column("operator_username", sa.String(length=100), nullable=False),
        sa.Column("action", sa.String(length=100), nullable=False),
        sa.Column("target_type", sa.String(length=64), nullable=False),
        sa.Column("target_id", sa.String(length=120), nullable=True),
        sa.Column("details_json", sa.JSON(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["operator_id"],
            ["operators.id"],
            name="fk_audit_logs_operator_id_operators",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_audit_logs"),
        mysql_charset="utf8mb4",
        mysql_collate="utf8mb4_unicode_ci",
        mysql_engine="InnoDB",
    )
    op.create_index(
        "ix_audit_logs_operator_id", "audit_logs", ["operator_id"], unique=False
    )
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"], unique=False)
    op.create_index(
        "ix_audit_logs_created_at", "audit_logs", ["created_at"], unique=False
    )
    op.create_index(
        "ix_audit_logs_target_type_target_id",
        "audit_logs",
        ["target_type", "target_id"],
        unique=False,
    )


def downgrade() -> None:
    """Drop all tables and indexes in reverse dependency order."""
    op.drop_index("ix_audit_logs_target_type_target_id", table_name="audit_logs")
    op.drop_index("ix_audit_logs_created_at", table_name="audit_logs")
    op.drop_index("ix_audit_logs_action", table_name="audit_logs")
    op.drop_index("ix_audit_logs_operator_id", table_name="audit_logs")
    op.drop_table("audit_logs")

    op.drop_index("ix_job_items_job_id_status", table_name="job_items")
    op.drop_index("ix_job_items_snapshot_id", table_name="job_items")
    op.drop_index("ix_job_items_status", table_name="job_items")
    op.drop_index("ix_job_items_firewall_id", table_name="job_items")
    op.drop_index("ix_job_items_job_id", table_name="job_items")
    op.drop_table("job_items")

    op.drop_index("ix_entity_snapshots_created_at", table_name="entity_snapshots")
    op.drop_index("ix_entity_snapshots_module", table_name="entity_snapshots")
    op.drop_index("ix_entity_snapshots_firewall_id", table_name="entity_snapshots")
    op.drop_table("entity_snapshots")

    op.drop_index("ix_jobs_created_at", table_name="jobs")
    op.drop_index("ix_jobs_status", table_name="jobs")
    op.drop_index("ix_jobs_module", table_name="jobs")
    op.drop_index("ix_jobs_operator_id", table_name="jobs")
    op.drop_table("jobs")

    op.drop_table("firewall_credentials")

    op.drop_index("ix_firewalls_connectivity_status", table_name="firewalls")
    op.drop_index("ix_firewalls_api_version", table_name="firewalls")
    op.drop_index("ix_firewalls_group_name", table_name="firewalls")
    op.drop_table("firewalls")

    op.drop_table("operators")
