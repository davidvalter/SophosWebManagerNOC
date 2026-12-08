"""Module (d): Sophos `FirewallRule` parsing, version validation, and dependency checks."""

from __future__ import annotations

from typing import Any
from xml.etree import ElementTree as ET

from src.jobs.handlers import (
    DefaultXMLJobHandler,
    HostOperationError,
    PayloadCompatibilityError,
    PreparedMutation,
    UnsupportedOperationError,
)
from src.sophos.adapters import (
    DEFAULT_FALLBACK_API_VERSION,
    SFOSVersionAdapter,
    adapter_registry,
)
from src.sophos.client import SophosXMLClient
from src.sophos.xml_utils import escape_xml_text, parse_xml, serialize_xml

ALLOWED_RULE_STATUS = frozenset({"Enable", "Disable"})
ALLOWED_RULE_ACTIONS = frozenset({"Accept", "Drop", "Reject"})
ALLOWED_POLICY_TYPES = frozenset({"Network", "User", "HTTPBased"})


def _text(elem: ET.Element | None, tag: str, default: str = "") -> str:
    if elem is None:
        return default
    child = elem.find(tag)
    if child is not None and child.text is not None:
        return child.text.strip()
    return default


def _extract_list(parent: ET.Element | None, container_tag: str, item_tag: str) -> list[str]:
    if parent is None:
        return []
    return [
        (node.text or "").strip()
        for node in parent.findall(f"./{container_tag}/{item_tag}")
        if (node.text or "").strip()
    ]


def _resolve_policy_block(rule_elem: ET.Element) -> tuple[str, ET.Element | None]:
    for policy_tag, label in (
        ("NetworkPolicy", "Network"),
        ("UserPolicy", "User"),
        ("HTTPBasedPolicy", "HTTPBased"),
    ):
        found = rule_elem.find(policy_tag)
        if found is not None:
            return label, found
    return _text(rule_elem, "PolicyType", "Network"), None


def parse_firewall_rules(root: ET.Element | None) -> list[dict[str, Any]]:
    """Parse `<FirewallRule>` entities from a Sophos `<Get>` response."""
    if root is None:
        return []

    rules: list[dict[str, Any]] = []
    for elem in root.findall(".//FirewallRule"):
        name = _text(elem, "Name")
        if not name:
            continue

        policy_type, policy_elem = _resolve_policy_block(elem)
        pos_elem = elem.find("Position")
        position = _text(elem, "Position")
        after_rule = _text(pos_elem, "After/Name") or _text(elem, "After")
        if not position and pos_elem is not None:
            if pos_elem.find("After") is not None:
                position = "After"
            elif pos_elem.find("Before") is not None:
                position = "Before"

        rules.append(
            {
                "name": name,
                "description": _text(elem, "Description"),
                "status": _text(elem, "Status", "Enable"),
                "ip_family": _text(elem, "IPFamily", "IPv4"),
                "position": position or "Top",
                "after_rule": after_rule or None,
                "policy_type": policy_type,
                "action": _text(policy_elem, "Action") or _text(elem, "Action") or "Accept",
                "log_traffic": _text(policy_elem, "LogTraffic") or "Disable",
                "source_zones": _extract_list(policy_elem, "SourceZones", "Zone"),
                "destination_zones": _extract_list(policy_elem, "DestinationZones", "Zone"),
                "source_networks": _extract_list(policy_elem, "SourceNetworks", "Network"),
                "destination_networks": _extract_list(
                    policy_elem, "DestinationNetworks", "Network"
                ),
                "services": _extract_list(policy_elem, "Services", "Service"),
                "web_filter": _text(policy_elem, "WebFilter") or None,
                "intrusion_prevention": _text(policy_elem, "IntrusionPrevention") or None,
                "application_control": _text(policy_elem, "ApplicationControl") or None,
                "zero_day_protection": _text(policy_elem, "ZeroDayProtection") or None,
                "tls_inspection": _text(policy_elem, "TLSInspection") or None,
                "sdwan_profile": _text(policy_elem, "SDWANProfile") or None,
                "match_identity": _text(policy_elem, "MatchIdentity") or None,
            }
        )
    return rules


def _set_list_items(
    parent: ET.Element,
    container_tag: str,
    item_tag: str,
    values: list[str],
) -> None:
    existing = parent.find(container_tag)
    if existing is not None:
        parent.remove(existing)
    container = ET.SubElement(parent, container_tag)
    for item in values:
        cleaned = str(item).strip()
        if cleaned:
            ET.SubElement(container, item_tag).text = cleaned


def _set_text(parent: ET.Element, tag: str, value: str) -> None:
    child = parent.find(tag)
    if child is None:
        child = ET.SubElement(parent, tag)
    child.text = value


def _check_xml_version_tags(raw_xml: str, adapter: SFOSVersionAdapter, firewall_name: str) -> None:
    unsupported: list[str] = []
    if not adapter.supports_rule_zero_day and "ZeroDayProtection" in raw_xml:
        unsupported.append("ZeroDayProtection")
    if not adapter.supports_rule_tls_inspection and (
        "TLSInspection" in raw_xml or "DecryptHTTPS" in raw_xml
    ):
        unsupported.append("TLSInspection")
    if not adapter.supports_rule_sdwan and "SDWANProfile" in raw_xml:
        unsupported.append("SDWANProfile")
    if unsupported:
        raise PayloadCompatibilityError(
            f"Firewall '{firewall_name}' ({adapter.family}) nao suporta "
            f"campo(s): {', '.join(unsupported)}."
        )


class FirewallRulesHandler(DefaultXMLJobHandler):
    """Handler for `firewall-rules` (`FirewallRule`) across SFOS 19.x-22.x."""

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

        raw_xml = payload.get("entity_xml") or payload.get("after_xml")
        if raw_xml and (api_version or sfos_version):
            adapter = adapter_registry.get_adapter(
                api_version=api_version,
                sfos_version=sfos_version,
            )
            _check_xml_version_tags(str(raw_xml), adapter, firewall_name)
            return

        name = str(payload.get("name") or payload.get("entity_name") or "").strip()
        if not name:
            raise UnsupportedOperationError(
                f"Informe 'name' para operacao '{op}' no modulo firewall-rules."
            )

        if op == "toggle" and payload.get("status") is not None:
            desired = str(payload["status"]).strip()
            if desired not in ALLOWED_RULE_STATUS:
                raise UnsupportedOperationError(
                    f"Status invalido para toggle: '{desired}'. Use Enable ou Disable."
                )

        if op in ("create", "update"):
            if payload.get("status") is not None:
                desired = str(payload["status"]).strip()
                if desired not in ALLOWED_RULE_STATUS:
                    raise UnsupportedOperationError(f"Status invalido: '{desired}'.")
            if payload.get("action") is not None:
                action = str(payload["action"]).strip()
                if action not in ALLOWED_RULE_ACTIONS:
                    raise UnsupportedOperationError(f"Action invalida: '{action}'.")
            if payload.get("policy_type") is not None:
                p_type = str(payload["policy_type"]).strip()
                if p_type not in ALLOWED_POLICY_TYPES:
                    raise UnsupportedOperationError(f"policy_type invalido: '{p_type}'.")

    async def _collect_names(
        self,
        *,
        client: SophosXMLClient,
        host: str,
        port: int,
        username: str,
        password: str,
        api_version: str,
        entity_tag: str,
    ) -> set[str]:
        resp = await client.get_entities(
            host=host,
            port=port,
            username=username,
            password=password,
            entity_tag=entity_tag,
            api_version=api_version,
        )
        if not resp.ok:
            raise HostOperationError(
                connectivity_status=resp.connectivity_status,
                response_code=resp.response_code,
                message=resp.message or f"Falha ao validar dependencia {entity_tag}.",
            )
        names: set[str] = set()
        if resp.root is not None:
            for item in resp.root.findall(f".//{entity_tag}"):
                item_name = _text(item, "Name")
                if item_name:
                    names.add(item_name)
        return names

    async def _validate_dependencies(
        self,
        *,
        client: SophosXMLClient,
        host: str,
        port: int,
        username: str,
        password: str,
        api_version: str,
        payload: dict[str, Any],
        rule_name: str,
    ) -> None:
        zones_needed = [
            str(z).strip()
            for z in (
                (payload.get("source_zones") or []) + (payload.get("destination_zones") or [])
            )
            if str(z).strip() and str(z).strip().lower() != "any"
        ]
        if zones_needed:
            existing_zones = await self._collect_names(
                client=client,
                host=host,
                port=port,
                username=username,
                password=password,
                api_version=api_version,
                entity_tag="Zone",
            )
            missing_zones = [z for z in zones_needed if z not in existing_zones]
            if missing_zones:
                raise UnsupportedOperationError(
                    f"Zona(s) ausente(s) no firewall para regra '{rule_name}': "
                    f"{', '.join(missing_zones)}."
                )

        nets_needed = [
            str(n).strip()
            for n in (
                (payload.get("source_networks") or [])
                + (payload.get("destination_networks") or [])
            )
            if str(n).strip() and str(n).strip().lower() != "any"
        ]
        if nets_needed:
            known_nets: set[str] = set()
            for tag in ("IPHost", "FQDNHost", "IPHostGroup"):
                known_nets |= await self._collect_names(
                    client=client,
                    host=host,
                    port=port,
                    username=username,
                    password=password,
                    api_version=api_version,
                    entity_tag=tag,
                )
            missing_nets = [n for n in nets_needed if n not in known_nets]
            if missing_nets:
                raise UnsupportedOperationError(
                    f"Objeto(s) de rede ausente(s) no firewall para regra '{rule_name}': "
                    f"{', '.join(missing_nets)}."
                )

        services_needed = [
            str(s).strip()
            for s in (payload.get("services") or [])
            if str(s).strip() and str(s).strip().lower() != "any"
        ]
        if services_needed:
            known_services = await self._collect_names(
                client=client,
                host=host,
                port=port,
                username=username,
                password=password,
                api_version=api_version,
                entity_tag="Services",
            )
            missing_svcs = [s for s in services_needed if s not in known_services]
            if missing_svcs:
                raise UnsupportedOperationError(
                    f"Servico(s) ausente(s) no firewall para regra '{rule_name}': "
                    f"{', '.join(missing_svcs)}."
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
            raw_xml = str(payload.get("entity_xml") or payload.get("after_xml"))
            adapter = adapter_registry.get_adapter(
                api_version=api_version,
                sfos_version=sfos_version,
            )
            _check_xml_version_tags(raw_xml, adapter, host)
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

        rule_name = str(payload.get("name") or payload.get("entity_name") or "").strip()
        op = operation.strip().lower()

        filter_xml = f'<Filter key="Name" criteria="=" value="{escape_xml_text(rule_name)}"/>'
        get_resp = await client.get_entities(
            host=host,
            port=port,
            username=username,
            password=password,
            entity_tag="FirewallRule",
            api_version=api_version,
            filter_xml=filter_xml,
        )
        if not get_resp.ok:
            raise HostOperationError(
                connectivity_status=get_resp.connectivity_status,
                response_code=get_resp.response_code,
                message=get_resp.message or "Falha ao consultar FirewallRule.",
            )

        effective_ver = (
            get_resp.api_version_echo or api_version or DEFAULT_FALLBACK_API_VERSION
        )
        adapter = adapter_registry.get_adapter(
            api_version=effective_ver,
            sfos_version=sfos_version,
        )
        unsupported = adapter.unsupported_fields(module, payload)
        if unsupported:
            raise PayloadCompatibilityError(
                f"Appliance ({adapter.family}) nao suporta campo(s): {', '.join(unsupported)}."
            )

        matched_elem: ET.Element | None = None
        if get_resp.root is not None:
            for item in get_resp.root.findall(".//FirewallRule"):
                if _text(item, "Name") == rule_name:
                    matched_elem = item
                    break

        # Note: FirewallRule uses <Status>Enable|Disable</Status> as a real writable tag!
        # Strip only `transactionid`, preserving <Status> inside FirewallRule.
        before_xml = ""
        if matched_elem is not None:
            before_copy = parse_xml(serialize_xml(matched_elem))
            for node in before_copy.iter():
                node.attrib.pop("transactionid", None)
            before_xml = serialize_xml(before_copy)

        if op == "delete":
            return PreparedMutation(
                entity_name=rule_name,
                before_xml=before_xml,
                after_xml="",
                set_operation="remove",
                api_version_used=effective_ver,
                response_code=get_resp.response_code,
                message=get_resp.message,
            )

        if op == "toggle":
            if not before_xml:
                raise UnsupportedOperationError(
                    f"FirewallRule '{rule_name}' nao encontrada para toggle."
                )
            after_elem = parse_xml(before_xml)
            current_status = _text(after_elem, "Status", "Enable")
            desired = (
                str(payload["status"]).strip()
                if payload.get("status") is not None
                else ("Disable" if current_status == "Enable" else "Enable")
            )
            _set_text(after_elem, "Status", desired)
            return PreparedMutation(
                entity_name=rule_name,
                before_xml=before_xml,
                after_xml=serialize_xml(after_elem),
                set_operation="update",
                api_version_used=effective_ver,
                response_code=get_resp.response_code,
                message=f"Status: {current_status} -> {desired}",
            )

        await self._validate_dependencies(
            client=client,
            host=host,
            port=port,
            username=username,
            password=password,
            api_version=effective_ver,
            payload=payload,
            rule_name=rule_name,
        )

        if before_xml:
            after_elem = parse_xml(before_xml)
        else:
            after_elem = ET.Element("FirewallRule")
            _set_text(after_elem, "Name", rule_name)
            _set_text(after_elem, "IPFamily", str(payload.get("ip_family") or "IPv4").strip())
            _set_text(after_elem, "Status", str(payload.get("status") or "Enable").strip())
            _set_text(after_elem, "Position", str(payload.get("position") or "Top").strip())
            p_type = str(payload.get("policy_type") or "Network").strip()
            _set_text(after_elem, "PolicyType", p_type)

        if payload.get("description") is not None:
            _set_text(after_elem, "Description", str(payload["description"]).strip())
        if payload.get("status") is not None:
            _set_text(after_elem, "Status", str(payload["status"]).strip())
        if payload.get("ip_family") is not None:
            _set_text(after_elem, "IPFamily", str(payload["ip_family"]).strip())
        if payload.get("position") is not None:
            _set_text(after_elem, "Position", str(payload["position"]).strip())

        p_type_label, policy_elem = _resolve_policy_block(after_elem)
        target_policy_type = str(payload.get("policy_type") or p_type_label or "Network").strip()
        policy_tag = f"{target_policy_type}Policy"
        if policy_elem is None:
            policy_elem = ET.SubElement(after_elem, policy_tag)

        if payload.get("action") is not None:
            _set_text(policy_elem, "Action", str(payload["action"]).strip())
        elif policy_elem.find("Action") is None:
            _set_text(policy_elem, "Action", "Accept")

        if payload.get("log_traffic") is not None:
            _set_text(policy_elem, "LogTraffic", str(payload["log_traffic"]).strip())

        if payload.get("source_zones") is not None:
            _set_list_items(policy_elem, "SourceZones", "Zone", list(payload["source_zones"]))
        if payload.get("destination_zones") is not None:
            _set_list_items(
                policy_elem, "DestinationZones", "Zone", list(payload["destination_zones"])
            )
        if payload.get("source_networks") is not None:
            _set_list_items(
                policy_elem, "SourceNetworks", "Network", list(payload["source_networks"])
            )
        if payload.get("destination_networks") is not None:
            _set_list_items(
                policy_elem,
                "DestinationNetworks",
                "Network",
                list(payload["destination_networks"]),
            )
        if payload.get("services") is not None:
            _set_list_items(policy_elem, "Services", "Service", list(payload["services"]))

        optional_policy_tags = {
            "web_filter": "WebFilter",
            "intrusion_prevention": "IntrusionPrevention",
            "application_control": "ApplicationControl",
            "zero_day_protection": "ZeroDayProtection",
            "tls_inspection": "TLSInspection",
            "sdwan_profile": "SDWANProfile",
            "match_identity": "MatchIdentity",
        }
        for key, tag in optional_policy_tags.items():
            if payload.get(key) is not None:
                _set_text(policy_elem, tag, str(payload[key]).strip())

        return PreparedMutation(
            entity_name=rule_name,
            before_xml=before_xml,
            after_xml=serialize_xml(after_elem),
            set_operation="update" if before_xml else "add",
            api_version_used=effective_ver,
            response_code=get_resp.response_code,
            message=get_resp.message,
        )
