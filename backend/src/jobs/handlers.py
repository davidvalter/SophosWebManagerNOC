"""Extensible module operation registry for Sophos dry-run/set/rollback execution."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol
from xml.etree import ElementTree as ET

from src.models import ConnectivityStatus
from src.sophos.adapters import DEFAULT_FALLBACK_API_VERSION, adapter_registry
from src.sophos.client import SophosResponse, SophosXMLClient
from src.sophos.xml_utils import (
    XMLParseError,
    escape_xml_text,
    parse_xml,
    serialize_xml,
)

MODULE_ENTITY_TAGS: dict[str, str] = {
    "access-profiles": "AdministrationProfile",
    "access_profiles": "AdministrationProfile",
    "users": "User",
    "hosts": "IPHost",
    "firewall-rules": "FirewallRule",
    "firewall_rules": "FirewallRule",
}


class JobHandlerError(Exception):
    """Base error raised while preparing or executing a job operation."""


class UnsupportedOperationError(JobHandlerError):
    """Raised when a module/operation lacks required payload or registered handler."""


class PayloadCompatibilityError(JobHandlerError):
    """Raised when payload contains fields unsupported by target firewall APIVersion."""


class HostOperationError(JobHandlerError):
    """Raised when a firewall returns an API/connectivity failure during `<Get>`."""

    def __init__(
        self,
        *,
        connectivity_status: ConnectivityStatus,
        response_code: str | None,
        message: str,
    ) -> None:
        super().__init__(message)
        self.connectivity_status = connectivity_status
        self.response_code = response_code
        self.message = message


@dataclass(frozen=True, slots=True)
class PreparedMutation:
    """Computed before/after XML pair ready for dry-run diff or `<Set>` application."""

    entity_name: str | None
    before_xml: str
    after_xml: str
    set_operation: str
    api_version_used: str
    response_code: str | None
    message: str | None = None


class ModuleJobHandler(Protocol):
    """Protocol implemented by module-specific Sophos XML handlers (Phase 2 & Phase 3)."""

    def validate_for_firewall(
        self,
        *,
        module: str,
        operation: str,
        payload: dict[str, Any],
        api_version: str | None,
        sfos_version: str | None,
        firewall_name: str,
    ) -> None:
        """Validate payload shape and version compatibility before queuing a job."""

    async def prepare(
        self,
        *,
        client: SophosXMLClient,
        host: str,
        port: int,
        username: str,
        password: str,
        api_version: str,
        sfos_version: str | None,
        module: str,
        operation: str,
        payload: dict[str, Any],
    ) -> PreparedMutation:
        """Fetch current entity state (`<Get>`) and compute target XML."""

    async def apply(
        self,
        *,
        client: SophosXMLClient,
        host: str,
        port: int,
        username: str,
        password: str,
        api_version: str,
        sfos_version: str | None,
        module: str,
        mutation: PreparedMutation,
    ) -> SophosResponse:
        """Apply the prepared XML mutation onto the firewall."""


def _find_matching_entity(
    root: ET.Element | None,
    entity_tag: str,
    entity_name: str | None,
) -> ET.Element | None:
    if root is None:
        return None
    candidates = root.findall(f".//{entity_tag}")
    if not candidates:
        return None
    if not entity_name:
        return candidates[0]

    target_lower = entity_name.strip().lower()
    for elem in candidates:
        for tag_name in ("Name", "Username"):
            child = elem.find(tag_name)
            if child is not None and child.text:
                candidate_text = child.text.strip().lower()
                local_part = candidate_text.split("@", 1)[0]
                if candidate_text == target_lower or local_part == target_lower:
                    return elem
    return None


def _extract_entity_name(element: ET.Element | None, fallback: str | None) -> str | None:
    if element is not None:
        for tag_name in ("Name", "Username"):
            child = element.find(tag_name)
            if child is not None and child.text and child.text.strip():
                return child.text.strip()
    return fallback


class DefaultXMLJobHandler:
    """Generic XML `<Get>` -> diff -> `<Set>` / `<Remove>` handler for Sophos entities."""

    def validate_for_firewall(
        self,
        *,
        module: str,
        operation: str,
        payload: dict[str, Any],
        api_version: str | None,
        sfos_version: str | None,
        firewall_name: str,
    ) -> None:
        """Reject payload fields unsupported by known firewall SFOS/API versions."""
        if not api_version and not sfos_version:
            return
        adapter = adapter_registry.get_adapter(
            api_version=api_version,
            sfos_version=sfos_version,
        )
        unsupported = adapter.unsupported_fields(module, payload)
        if unsupported:
            fields_str = ", ".join(unsupported)
            raise PayloadCompatibilityError(
                f"Firewall '{firewall_name}' ({adapter.family}) nao suporta "
                f"campo(s): {fields_str}."
            )

    async def prepare(
        self,
        *,
        client: SophosXMLClient,
        host: str,
        port: int,
        username: str,
        password: str,
        api_version: str,
        sfos_version: str | None,
        module: str,
        operation: str,
        payload: dict[str, Any],
    ) -> PreparedMutation:
        raw_tag = str(payload.get("entity_tag") or MODULE_ENTITY_TAGS.get(module, "")).strip()
        if not raw_tag:
            raise UnsupportedOperationError(
                f"Modulo '{module}' sem entity_tag configurado para operacao '{operation}'."
            )

        entity_name_raw = payload.get("entity_name") or payload.get("name")
        entity_name = str(entity_name_raw).strip() if entity_name_raw else None
        filter_key = str(payload.get("filter_key") or "Name").strip()

        filter_xml = ""
        if entity_name and not payload.get("fetch_all"):
            safe_key = escape_xml_text(filter_key)
            safe_val = escape_xml_text(entity_name)
            filter_xml = f'<Filter key="{safe_key}" criteria="=" value="{safe_val}"/>'

        get_resp = await client.get_entities(
            host=host,
            port=port,
            username=username,
            password=password,
            entity_tag=raw_tag,
            api_version=api_version,
            filter_xml=filter_xml,
        )
        if not get_resp.ok:
            raise HostOperationError(
                connectivity_status=get_resp.connectivity_status,
                response_code=get_resp.response_code,
                message=get_resp.message or "Falha ao consultar entidade via <Get>.",
            )

        effective_api_version = (
            get_resp.api_version_echo or api_version or DEFAULT_FALLBACK_API_VERSION
        )
        matched_elem = _find_matching_entity(get_resp.root, raw_tag, entity_name)

        adapter = adapter_registry.get_adapter(
            api_version=effective_api_version,
            sfos_version=sfos_version,
        )
        before_xml = ""
        if matched_elem is not None:
            parsed_before = parse_xml(serialize_xml(matched_elem))
            cleaned_before = adapter.sanitize_element(raw_tag, parsed_before)
            before_xml = serialize_xml(cleaned_before)

        resolved_name = _extract_entity_name(matched_elem, entity_name)

        op_lower = operation.strip().lower()
        if op_lower == "get":
            return PreparedMutation(
                entity_name=resolved_name,
                before_xml=before_xml,
                after_xml=before_xml,
                set_operation="get",
                api_version_used=effective_api_version,
                response_code=get_resp.response_code,
                message=get_resp.message,
            )

        if op_lower == "delete":
            return PreparedMutation(
                entity_name=resolved_name,
                before_xml=before_xml,
                after_xml="",
                set_operation="remove",
                api_version_used=effective_api_version,
                response_code=get_resp.response_code,
                message=get_resp.message,
            )

        raw_after_xml = payload.get("after_xml") or payload.get("entity_xml")
        if not isinstance(raw_after_xml, str) or not raw_after_xml.strip():
            raise UnsupportedOperationError(
                f"Operacao '{module}.{operation}' requer payload XML estruturado (`entity_xml`)."
            )

        try:
            after_elem = parse_xml(raw_after_xml)
        except XMLParseError as exc:
            raise UnsupportedOperationError(f"XML de destino invalido: {exc}") from exc

        cleaned_after = adapter.sanitize_element(raw_tag, after_elem)
        after_xml = serialize_xml(cleaned_after)
        resolved_name = _extract_entity_name(cleaned_after, resolved_name)

        if op_lower in ("create", "add"):
            set_op = "update" if before_xml else "add"
        elif op_lower in ("update", "assign_profile", "toggle"):
            set_op = "update" if before_xml else "add"
        else:
            set_op = str(payload.get("set_operation") or ("update" if before_xml else "add"))

        return PreparedMutation(
            entity_name=resolved_name,
            before_xml=before_xml,
            after_xml=after_xml,
            set_operation=set_op,
            api_version_used=effective_api_version,
            response_code=get_resp.response_code,
            message=get_resp.message,
        )

    async def apply(
        self,
        *,
        client: SophosXMLClient,
        host: str,
        port: int,
        username: str,
        password: str,
        api_version: str,
        sfos_version: str | None,
        module: str,
        mutation: PreparedMutation,
    ) -> SophosResponse:
        if mutation.set_operation == "remove":
            if not mutation.before_xml:
                raise UnsupportedOperationError("Entidade nao existe no firewall para remocao.")
            return await client.remove_entity(
                host=host,
                port=port,
                username=username,
                password=password,
                entity_xml=mutation.before_xml,
                api_version=api_version,
            )

        if mutation.after_xml.lstrip().startswith("<SophosEntityBatch"):
            batch_root = parse_xml(mutation.after_xml)
            last_resp: SophosResponse | None = None
            for child in list(batch_root):
                resp = await client.set_entity(
                    host=host,
                    port=port,
                    username=username,
                    password=password,
                    module=module,
                    entity_xml=serialize_xml(child),
                    operation=mutation.set_operation,
                    api_version=api_version,
                    sfos_version=sfos_version,
                )
                last_resp = resp
                if not resp.ok:
                    return resp
            if last_resp is not None:
                return last_resp

        return await client.set_entity(
            host=host,
            port=port,
            username=username,
            password=password,
            module=module,
            entity_xml=mutation.after_xml,
            operation=mutation.set_operation,
            api_version=api_version,
            sfos_version=sfos_version,
        )


class ModuleOperationRegistry:
    """Registry mapping `(module, operation)` or `module` to a `ModuleJobHandler`."""

    def __init__(self) -> None:
        self._default = DefaultXMLJobHandler()
        self._handlers: dict[tuple[str, str], ModuleJobHandler] = {}
        self._module_handlers: dict[str, ModuleJobHandler] = {}

    def register(
        self,
        module: str,
        handler: ModuleJobHandler,
        *,
        operation: str | None = None,
    ) -> None:
        """Register a handler for a specific `(module, operation)` or whole module."""
        mod = module.strip().lower()
        if operation is not None:
            self._handlers[(mod, operation.strip().lower())] = handler
        else:
            self._module_handlers[mod] = handler

    def resolve(self, module: str, operation: str) -> ModuleJobHandler:
        """Return the most specific handler registered or fall back to DefaultXMLJobHandler."""
        mod = module.strip().lower()
        op = operation.strip().lower()
        return self._handlers.get((mod, op)) or self._module_handlers.get(mod) or self._default


module_handler_registry = ModuleOperationRegistry()
