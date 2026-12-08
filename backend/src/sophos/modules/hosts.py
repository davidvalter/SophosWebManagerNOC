"""Module (c): Sophos `IPHost`, `FQDNHost`, and `IPHostGroup` parsing and management."""

from __future__ import annotations

from typing import Any
from xml.etree import ElementTree as ET

from src.jobs.handlers import (
    DefaultXMLJobHandler,
    HostOperationError,
    PreparedMutation,
    UnsupportedOperationError,
)
from src.sophos.adapters import DEFAULT_FALLBACK_API_VERSION, adapter_registry
from src.sophos.client import SophosXMLClient
from src.sophos.xml_utils import escape_xml_text, parse_xml, serialize_xml

HOST_KINDS = ("IPHost", "FQDNHost", "IPHostGroup")
ALLOWED_IP_HOST_TYPES = frozenset({"IP", "Network", "IPRange", "IPList"})


def _text(elem: ET.Element, tag: str, default: str = "") -> str:
    child = elem.find(tag)
    if child is not None and child.text is not None:
        return child.text.strip()
    return default


def parse_hosts_by_kind(root: ET.Element | None, kind: str) -> list[dict[str, Any]]:
    """Parse `IPHost`, `FQDNHost`, or `IPHostGroup` elements from `<Get>` XML."""
    if root is None:
        return []

    entities: list[dict[str, Any]] = []
    for elem in root.findall(f".//{kind}"):
        name = _text(elem, "Name")
        if not name:
            continue

        if kind == "IPHost":
            raw_list = _text(elem, "ListOfIPAddresses")
            ip_list = [item.strip() for item in raw_list.split(",") if item.strip()]
            entities.append(
                {
                    "kind": "IPHost",
                    "name": name,
                    "ip_family": _text(elem, "IPFamily", "IPv4"),
                    "host_type": _text(elem, "HostType"),
                    "ip_address": _text(elem, "IPAddress") or None,
                    "subnet": _text(elem, "Subnet") or None,
                    "start_ip": _text(elem, "StartIPAddress") or None,
                    "end_ip": _text(elem, "EndIPAddress") or None,
                    "list_of_ip_addresses": ip_list,
                }
            )
        elif kind == "FQDNHost":
            groups = [
                (g.text or "").strip()
                for g in elem.findall("./FQDNHostGroupList/FQDNHostGroup")
                if (g.text or "").strip()
            ]
            entities.append(
                {
                    "kind": "FQDNHost",
                    "name": name,
                    "fqdn": _text(elem, "FQDN"),
                    "fqdn_host_groups": groups,
                }
            )
        elif kind == "IPHostGroup":
            members = [
                (m.text or "").strip()
                for m in elem.findall("./HostList/Host")
                if (m.text or "").strip()
            ]
            entities.append(
                {
                    "kind": "IPHostGroup",
                    "name": name,
                    "ip_family": _text(elem, "IPFamily", "IPv4"),
                    "description": _text(elem, "Description"),
                    "members": members,
                }
            )
    return entities


def _resolve_kind(payload: dict[str, Any]) -> str:
    raw = str(payload.get("kind") or payload.get("entity_tag") or "IPHost").strip()
    mapping = {
        "iphost": "IPHost",
        "fqdnhost": "FQDNHost",
        "iphostgroup": "IPHostGroup",
    }
    resolved = mapping.get(raw.lower())
    if resolved is None:
        raise UnsupportedOperationError(
            f"Tipo de host invalido '{raw}'. Use IPHost, FQDNHost ou IPHostGroup."
        )
    return resolved


def _set_or_create_text(parent: ET.Element, tag: str, value: str) -> None:
    child = parent.find(tag)
    if child is None:
        child = ET.SubElement(parent, tag)
    child.text = value


def _build_host_xml(
    kind: str,
    name: str,
    payload: dict[str, Any],
    existing_elem: ET.Element | None,
) -> ET.Element:
    elem = (
        parse_xml(serialize_xml(existing_elem))
        if existing_elem is not None
        else ET.Element(kind)
    )
    _set_or_create_text(elem, "Name", name)

    if kind == "IPHost":
        ip_family = str(payload.get("ip_family") or _text(elem, "IPFamily") or "IPv4").strip()
        host_type = str(payload.get("host_type") or _text(elem, "HostType") or "IP").strip()
        if host_type not in ALLOWED_IP_HOST_TYPES:
            raise UnsupportedOperationError(f"HostType invalido para IPHost: '{host_type}'.")

        _set_or_create_text(elem, "IPFamily", ip_family)
        _set_or_create_text(elem, "HostType", host_type)

        if host_type == "IP" and payload.get("ip_address"):
            _set_or_create_text(elem, "IPAddress", str(payload["ip_address"]).strip())
        elif host_type == "Network":
            if payload.get("ip_address"):
                _set_or_create_text(elem, "IPAddress", str(payload["ip_address"]).strip())
            if payload.get("subnet"):
                _set_or_create_text(elem, "Subnet", str(payload["subnet"]).strip())
        elif host_type == "IPRange":
            if payload.get("start_ip"):
                _set_or_create_text(elem, "StartIPAddress", str(payload["start_ip"]).strip())
            if payload.get("end_ip"):
                _set_or_create_text(elem, "EndIPAddress", str(payload["end_ip"]).strip())
        elif host_type == "IPList" and payload.get("list_of_ip_addresses") is not None:
            raw_list = payload["list_of_ip_addresses"]
            joined = (
                ",".join(str(x).strip() for x in raw_list if str(x).strip())
                if isinstance(raw_list, list)
                else str(raw_list).strip()
            )
            _set_or_create_text(elem, "ListOfIPAddresses", joined)

    elif kind == "FQDNHost":
        if payload.get("fqdn"):
            _set_or_create_text(elem, "FQDN", str(payload["fqdn"]).strip())

    elif kind == "IPHostGroup":
        ip_family = str(payload.get("ip_family") or _text(elem, "IPFamily") or "IPv4").strip()
        _set_or_create_text(elem, "IPFamily", ip_family)
        if payload.get("description") is not None:
            _set_or_create_text(elem, "Description", str(payload["description"]).strip())
        if payload.get("members") is not None:
            host_list = elem.find("HostList")
            if host_list is not None:
                elem.remove(host_list)
            host_list = ET.SubElement(elem, "HostList")
            for member in payload["members"]:
                cleaned = str(member).strip()
                if cleaned:
                    ET.SubElement(host_list, "Host").text = cleaned

    return elem


class HostsHandler(DefaultXMLJobHandler):
    """Handler for `hosts` (`IPHost`, `FQDNHost`, `IPHostGroup`) with dependency checks."""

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
        super().validate_for_firewall(
            module=module,
            operation=operation,
            payload=payload,
            api_version=api_version,
            sfos_version=sfos_version,
            firewall_name=firewall_name,
        )

        op = operation.strip().lower()
        if op == "get":
            return

        kind = _resolve_kind(payload)
        if payload.get("entity_xml") or payload.get("after_xml"):
            return

        name = str(payload.get("name") or payload.get("entity_name") or "").strip()
        if not name:
            raise UnsupportedOperationError(f"Informe 'name' para operacao '{op}' em {kind}.")

        if op == "delete":
            return

        if kind == "IPHost":
            host_type = str(payload.get("host_type") or "IP").strip()
            if host_type not in ALLOWED_IP_HOST_TYPES:
                raise UnsupportedOperationError(f"HostType invalido: '{host_type}'.")
            if op == "create":
                if host_type in ("IP", "Network") and not payload.get("ip_address"):
                    raise UnsupportedOperationError("IPHost requer 'ip_address'.")
                if host_type == "Network" and not payload.get("subnet"):
                    raise UnsupportedOperationError("IPHost Network requer 'subnet'.")
                if host_type == "IPRange" and (
                    not payload.get("start_ip") or not payload.get("end_ip")
                ):
                    raise UnsupportedOperationError("IPHost IPRange requer 'start_ip' e 'end_ip'.")
                if host_type == "IPList" and not payload.get("list_of_ip_addresses"):
                    raise UnsupportedOperationError("IPHost IPList requer 'list_of_ip_addresses'.")

        elif kind == "FQDNHost" and op == "create" and not payload.get("fqdn"):
            raise UnsupportedOperationError("FQDNHost requer 'fqdn'.")

        elif kind == "IPHostGroup":
            members = payload.get("members")
            if op == "create" and (not isinstance(members, list) or not members):
                raise UnsupportedOperationError("IPHostGroup requer lista nao vazia em 'members'.")

    async def _fetch_existing_host_names(
        self,
        *,
        client: SophosXMLClient,
        host: str,
        port: int,
        username: str,
        password: str,
        api_version: str,
    ) -> set[str]:
        existing_names: set[str] = set()
        for tag in ("IPHost", "FQDNHost"):
            resp = await client.get_entities(
                host=host,
                port=port,
                username=username,
                password=password,
                entity_tag=tag,
                api_version=api_version,
            )
            if not resp.ok:
                raise HostOperationError(
                    connectivity_status=resp.connectivity_status,
                    response_code=resp.response_code,
                    message=resp.message or f"Falha ao validar dependencias de {tag}.",
                )
            for parsed in parse_hosts_by_kind(resp.root, tag):
                existing_names.add(parsed["name"])
        return existing_names

    async def _assert_not_referenced_by_group(
        self,
        *,
        client: SophosXMLClient,
        host: str,
        port: int,
        username: str,
        password: str,
        api_version: str,
        target_name: str,
    ) -> None:
        resp = await client.get_entities(
            host=host,
            port=port,
            username=username,
            password=password,
            entity_tag="IPHostGroup",
            api_version=api_version,
        )
        if not resp.ok:
            raise HostOperationError(
                connectivity_status=resp.connectivity_status,
                response_code=resp.response_code,
                message=resp.message or "Falha ao validar grupos antes de remover host.",
            )
        referencing_groups = [
            grp["name"]
            for grp in parse_hosts_by_kind(resp.root, "IPHostGroup")
            if target_name in grp["members"]
        ]
        if referencing_groups:
            raise UnsupportedOperationError(
                f"Host '{target_name}' ainda pertence ao(s) grupo(s): "
                f"{', '.join(referencing_groups)}."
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
        if payload.get("entity_xml") or payload.get("after_xml"):
            return await super().prepare(
                client=client,
                host=host,
                port=port,
                username=username,
                password=password,
                api_version=api_version,
                sfos_version=sfos_version,
                module=module,
                operation=operation,
                payload=payload,
            )

        kind = _resolve_kind(payload)
        name = str(payload.get("name") or payload.get("entity_name") or "").strip()
        op = operation.strip().lower()

        filter_xml = f'<Filter key="Name" criteria="=" value="{escape_xml_text(name)}"/>'
        get_resp = await client.get_entities(
            host=host,
            port=port,
            username=username,
            password=password,
            entity_tag=kind,
            api_version=api_version,
            filter_xml=filter_xml,
        )
        if not get_resp.ok:
            raise HostOperationError(
                connectivity_status=get_resp.connectivity_status,
                response_code=get_resp.response_code,
                message=get_resp.message or f"Falha ao consultar {kind}.",
            )

        effective_ver = (
            get_resp.api_version_echo or api_version or DEFAULT_FALLBACK_API_VERSION
        )
        adapter = adapter_registry.get_adapter(
            api_version=effective_ver,
            sfos_version=sfos_version,
        )

        matched_elem: ET.Element | None = None
        if get_resp.root is not None:
            for item in get_resp.root.findall(f".//{kind}"):
                if _text(item, "Name") == name:
                    matched_elem = item
                    break

        before_xml = ""
        if matched_elem is not None:
            before_elem = adapter.sanitize_element(kind, parse_xml(serialize_xml(matched_elem)))
            before_xml = serialize_xml(before_elem)

        if op == "delete":
            if before_xml and kind in ("IPHost", "FQDNHost"):
                await self._assert_not_referenced_by_group(
                    client=client,
                    host=host,
                    port=port,
                    username=username,
                    password=password,
                    api_version=effective_ver,
                    target_name=name,
                )
            return PreparedMutation(
                entity_name=name,
                before_xml=before_xml,
                after_xml="",
                set_operation="remove",
                api_version_used=effective_ver,
                response_code=get_resp.response_code,
                message=get_resp.message,
            )

        if kind == "IPHostGroup" and payload.get("members"):
            known_hosts = await self._fetch_existing_host_names(
                client=client,
                host=host,
                port=port,
                username=username,
                password=password,
                api_version=effective_ver,
            )
            missing = [
                str(m).strip()
                for m in payload["members"]
                if str(m).strip() and str(m).strip() not in known_hosts
            ]
            if missing:
                raise UnsupportedOperationError(
                    f"Membro(s) ausente(s) no firewall para IPHostGroup '{name}': "
                    f"{', '.join(missing)}."
                )

        existing_clean = parse_xml(before_xml) if before_xml else None
        after_elem = _build_host_xml(kind, name, payload, existing_clean)
        after_xml = serialize_xml(adapter.sanitize_element(kind, after_elem))

        return PreparedMutation(
            entity_name=name,
            before_xml=before_xml,
            after_xml=after_xml,
            set_operation="update" if before_xml else "add",
            api_version_used=effective_ver,
            response_code=get_resp.response_code,
            message=get_resp.message,
        )
