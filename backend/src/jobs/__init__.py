"""Batch job orchestration, dry-run diff, XML snapshots, SSE streaming, and rollback."""

from src.jobs.broadcaster import JobEventBroadcaster, job_broadcaster
from src.jobs.handlers import (
    MODULE_ENTITY_TAGS,
    DefaultXMLJobHandler,
    HostOperationError,
    ModuleJobHandler,
    ModuleOperationRegistry,
    PreparedMutation,
    UnsupportedOperationError,
    module_handler_registry,
)
from src.jobs.router import router, snapshots_router
from src.jobs.runner import JobRunner, get_job_runner
from src.jobs.schemas import (
    CreateJobRequest,
    CreateJobResponse,
    JobItemOut,
    JobOut,
    RollbackResponse,
    serialize_job_item_status,
    serialize_job_status,
)

__all__ = [
    "CreateJobRequest",
    "CreateJobResponse",
    "DefaultXMLJobHandler",
    "HostOperationError",
    "JobEventBroadcaster",
    "JobItemOut",
    "JobOut",
    "JobRunner",
    "MODULE_ENTITY_TAGS",
    "ModuleJobHandler",
    "ModuleOperationRegistry",
    "PreparedMutation",
    "RollbackResponse",
    "UnsupportedOperationError",
    "get_job_runner",
    "job_broadcaster",
    "module_handler_registry",
    "router",
    "serialize_job_item_status",
    "serialize_job_status",
    "snapshots_router",
]
