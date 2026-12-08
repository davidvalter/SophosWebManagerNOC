"""Sophos SFOS XML API utilities, client, and version adapters."""

from src.sophos.adapters import (
    DEFAULT_FALLBACK_API_VERSION,
    PROBE_CANDIDATE_API_VERSIONS,
    SFOSVersionAdapter,
    VersionAdapterRegistry,
    adapter_registry,
)
from src.sophos.client import (
    ProbeResult,
    SophosResponse,
    SophosXMLClient,
)
from src.sophos.xml_utils import (
    READONLY_USER_TAGS,
    ApiStatusResult,
    XMLParseError,
    compute_xml_diff,
    escape_xml_text,
    extract_api_status,
    mask_xml_secrets,
    parse_xml,
    serialize_xml,
    strip_readonly_user_fields,
    strip_transaction_id,
)

__all__ = [
    "ApiStatusResult",
    "DEFAULT_FALLBACK_API_VERSION",
    "PROBE_CANDIDATE_API_VERSIONS",
    "ProbeResult",
    "READONLY_USER_TAGS",
    "SFOSVersionAdapter",
    "SophosResponse",
    "SophosXMLClient",
    "VersionAdapterRegistry",
    "XMLParseError",
    "adapter_registry",
    "compute_xml_diff",
    "escape_xml_text",
    "extract_api_status",
    "mask_xml_secrets",
    "parse_xml",
    "serialize_xml",
    "strip_readonly_user_fields",
    "strip_transaction_id",
]
