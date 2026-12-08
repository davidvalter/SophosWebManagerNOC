"""Alembic migration environment supporting async MySQL and sync fallback."""

from __future__ import annotations

import asyncio
import sys
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import create_engine, pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import create_async_engine

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from src import models as _models  # noqa: E402, F401
from src.config import get_settings  # noqa: E402
from src.database import Base  # noqa: E402

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata

ASYNC_DRIVER_MARKERS = ("+asyncmy", "+aiomysql", "+asyncpg", "+aiosqlite")


def resolve_database_url() -> str:
    """Resolve database URL from Alembic config override or application Settings."""
    configured_url = (config.get_main_option("sqlalchemy.url") or "").strip()
    if configured_url:
        return configured_url
    return get_settings().DATABASE_URL


def is_async_url(url: str) -> bool:
    """Return True when the SQLAlchemy URL targets an async DBAPI driver."""
    scheme = url.split("://", 1)[0]
    return any(marker in scheme for marker in ASYNC_DRIVER_MARKERS)


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode without a live database connection."""
    url = resolve_database_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    """Configure Alembic context and execute migrations on a sync Connection."""
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        compare_server_default=True,
    )

    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations(database_url: str) -> None:
    """Execute migrations using an async SQLAlchemy engine."""
    connectable = create_async_engine(database_url, poolclass=pool.NullPool)
    try:
        async with connectable.connect() as connection:
            await connection.run_sync(do_run_migrations)
    finally:
        await connectable.dispose()


def run_sync_migrations(database_url: str) -> None:
    """Fallback synchronous migration runner for sync DBAPI URLs."""
    connectable = create_engine(database_url, poolclass=pool.NullPool)
    try:
        with connectable.connect() as connection:
            do_run_migrations(connection)
    finally:
        connectable.dispose()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode using async or sync engine."""
    database_url = resolve_database_url()
    if is_async_url(database_url):
        asyncio.run(run_async_migrations(database_url))
    else:
        run_sync_migrations(database_url)


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
