"""Module (b): Sophos `User` lightweight streaming parser and admin profile assignment."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from io import BytesIO
from typing import Any
from xml.etree import ElementTree as ET

from lxml import etree as lxml_etree

from src.jobs.handlers import (
    DefaultXMLJobHandler,
    HostOperationError,
    PreparedMutation,
    UnsupportedOperationError,
)
from src.sophos.adapters import DEFAULT_FALLBACK_API_VERSION, adapter_registry
from src.sophos.client import SophosXMLClient
from src.sophos.xml_utils import (
    parse_xml,
    serialize_xml,
    strip_readonly_user_fields,
)

_SENSITIVE_USER_CHILDREN = frozenset({"Password", "PasswordHash"})


def _text_of(elem: Any, child_tag: str, default: str = "") -> str:
    child = elem.find(child_tag)
    if child is not None and child.text is not None:
        return child.text.strip()
    return default


def _local_username(username: str) -> str:
    return username.strip().split("@", 1)[0].lower()


def _matches_target(username: str, target_locals: set[str], target_full: set[str]) -> bool:
    lowered = username.strip().lower()
    return lowered in target_full or _local_username(lowered) in target_locals


def parse_users_lightweight(
    raw_xml: str,
    *,
    user_type: str | None = None,
    search: str | None = None,
) -> list[dict[str, Any]]:
    """Stream-parse `<User>` blocks with minimal RAM and zero password/hash exposure."""
    stripped = (raw_xml or "").lstrip()
    if not stripped or "<User" not in stripped:
        return []

    type_filter = user_type.strip().lower() if user_type else None
    search_filter = search.strip().lower() if search else None

    users: list[dict[str, Any]] = []
    stream = BytesIO(stripped.encode("utf-8"))
    context = lxml_etree.iterparse(
        stream,
        events=("end",),
        tag="User",
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        huge_tree=False,
    )

    for _event, elem in context:
        username = _text_of(elem, "Username")
        if username:
            u_type = _text_of(elem, "UserType", "DESCONHECIDO") or "DESCONHECIDO"
            name = _text_of(elem, "Name")
            profile = _text_of(elem, "Profile", "SEM PERFIL") or "SEM PERFIL"
            email = _text_of(elem, "EmailList/EmailID") or _text_of(elem, "Email")
            group = _text_of(elem, "Group")
            status = _text_of(elem, "Status")

            include = True
            if type_filter and u_type.lower() != type_filter:
                include = False
            if include and search_filter:
                haystack = f"{username} {name} {profile} {u_type}".lower()
                include = search_filter in haystack

            if include:
                users.append(
                    {
                        "username": username,
                        "name": name,
                        "user_type": u_type,
                        "profile": profile,
                        "email": email,
                        "group": group,
                        "status": status,
                    }
                )

        # Release processed subtree memory immediately (critical for firewalls like hobl2).
        elem.clear()
        parent = elem.getparent()
        if parent is not None:
            while elem.getprevious() is not None:
                del parent[0]

    del context
    return users


@dataclass(slots=True)
class MatchedUsersResult:
    """Result of streaming `<User>` blocks to isolate only target administrator XML subtrees."""

    admin_elements: list[ET.Element]
    non_admin_usernames: list[str]
    not_found_targets: list[str]
    total_scanned: int


def extract_matching_user_elements(
    raw_xml: str,
    target_usernames: Sequence[str],
) -> MatchedUsersResult:
    """Stream-scan `<User>` elements and retain full XML ONLY for matching target users."""
    normalized_targets = [t.strip() for t in target_usernames if str(t).strip()]
    target_full = {t.lower() for t in normalized_targets}
    target_locals = {_local_username(t) for t in normalized_targets}

    admin_elements: list[ET.Element] = []
    non_admin_usernames: list[str] = []
    matched_locals: set[str] = set()
    total_scanned = 0

    stripped = (raw_xml or "").lstrip()
    if not stripped or "<User" not in stripped:
        return MatchedUsersResult(
            admin_elements=[],
            non_admin_usernames=[],
            not_found_targets=normalized_targets,
            total_scanned=0,
        )

    stream = BytesIO(stripped.encode("utf-8"))
    context = lxml_etree.iterparse(
        stream,
        events=("end",),
        tag="User",
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        huge_tree=False,
    )

    for _event, elem in context:
        total_scanned += 1
        username = _text_of(elem, "Username")
        if username and _matches_target(username, target_locals, target_full):
            matched_locals.add(_local_username(username))
            u_type = _text_of(elem, "UserType", "DESCONHECIDO").lower()
            if u_type == "administrator":
                xml_str = lxml_etree.tostring(elem, encoding="unicode")
                admin_elements.append(parse_xml(xml_str))
            else:
                non_admin_usernames.append(username)

        elem.clear()
        parent = elem.getparent()
        if parent is not None:
            while elem.getprevious() is not None:
                del parent[0]

    del context

    not_found = [
        target for target in normalized_targets if _local_username(target) not in matched_locals
    ]
    return MatchedUsersResult(
        admin_elements=admin_elements,
        non_admin_usernames=non_admin_usernames,
        not_found_targets=not_found,
        total_scanned=total_scanned,
    )


def _set_user_profile(user_elem: ET.Element, profile_name: str) -> tuple[str, bool]:
    """Return `(previous_profile, changed)` and mutate `user_elem` `<Profile>` safely."""
    strip_readonly_user_fields(user_elem)
    profile_el = user_elem.find("Profile")
    prev_profile = (profile_el.text or "").strip() if profile_el is not None else ""
    if prev_profile == profile_name:
        return prev_profile, False
    if profile_el is None:
        profile_el = ET.SubElement(user_elem, "Profile")
    profile_el.text = profile_name
    return prev_profile, True


class UsersHandler(DefaultXMLJobHandler):
    """Handler for `users` (`User`) including multi-target admin profile assignment."""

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

        if op == "assign_profile":
            profile_name = str(payload.get("profile_name") or payload.get("profile") or "").strip()
            if not profile_name:
                raise UnsupportedOperationError(
                    "Informe 'profile_name' para atribuir perfil aos administradores."
                )
            targets = self._extract_targets(payload)
            if not targets:
                raise UnsupportedOperationError(
                    "Informe 'target_usernames' (ou 'username') para atribuicao de perfil."
                )
            return

        if payload.get("entity_xml") or payload.get("after_xml"):
            return

        username = str(payload.get("username") or payload.get("entity_name") or "").strip()
        if not username:
            raise UnsupportedOperationError(
                f"Informe 'username' para operacao '{op}' no modulo users."
            )

    @staticmethod
    def _extract_targets(payload: dict[str, Any]) -> list[str]:
        raw_list = payload.get("target_usernames")
        targets: list[str] = []
        if isinstance(raw_list, list):
            for item in raw_list:
                cleaned = str(item).strip()
                if cleaned and cleaned not in targets:
                    targets.append(cleaned)
        single = payload.get("username") or payload.get("entity_name")
        if single and str(single).strip() and str(single).strip() not in targets:
            targets.append(str(single).strip())
        return targets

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
        op = operation.strip().lower()
        if op != "assign_profile" and (payload.get("entity_xml") or payload.get("after_xml")):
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

        get_resp = await client.get_entities(
            host=host,
            port=port,
            username=username,
            password=password,
            entity_tag="User",
            api_version=api_version,
        )
        if not get_resp.ok:
            raise HostOperationError(
                connectivity_status=get_resp.connectivity_status,
                response_code=get_resp.response_code,
                message=get_resp.message or "Falha ao consultar <User> no firewall.",
            )

        effective_ver = (
            get_resp.api_version_echo or api_version or DEFAULT_FALLBACK_API_VERSION
        )
        adapter = adapter_registry.get_adapter(
            api_version=effective_ver,
            sfos_version=sfos_version,
        )

        if op == "assign_profile":
            return self._prepare_assign_profile(
                raw_xml=get_resp.raw_xml,
                payload=payload,
                effective_ver=effective_ver,
                response_code=get_resp.response_code,
            )

        target_username = str(payload.get("username") or payload.get("entity_name") or "").strip()
        matched = extract_matching_user_elements(get_resp.raw_xml, [target_username])
        existing_elem: ET.Element | None = None
        if matched.admin_elements:
            existing_elem = matched.admin_elements[0]
        elif matched.non_admin_usernames:
            # Re-parse single matching non-admin user if updating/deleting regular user
            existing_elem = self._find_any_user_element(get_resp.raw_xml, target_username)

        before_xml = ""
        if existing_elem is not None:
            before_xml = serialize_xml(adapter.sanitize_element("User", existing_elem))

        if op == "delete":
            return PreparedMutation(
                entity_name=target_username,
                before_xml=before_xml,
                after_xml="",
                set_operation="remove",
                api_version_used=effective_ver,
                response_code=get_resp.response_code,
                message=get_resp.message,
            )

        if existing_elem is not None:
            after_elem = parse_xml(before_xml)
        else:
            after_elem = ET.Element("User")
            ET.SubElement(after_elem, "Username").text = target_username

        field_map = {
            "name": "Name",
            "user_type": "UserType",
            "profile": "Profile",
            "group": "Group",
        }
        for key, tag in field_map.items():
            if payload.get(key) is not None:
                child = after_elem.find(tag)
                if child is None:
                    child = ET.SubElement(after_elem, tag)
                child.text = str(payload[key]).strip()

        if op == "create" and payload.get("password"):
            pwd_el = after_elem.find("Password")
            if pwd_el is None:
                pwd_el = ET.SubElement(after_elem, "Password")
            pwd_el.text = str(payload["password"])

        after_xml = serialize_xml(
            after_elem
            if op == "create" and existing_elem is None
            else adapter.sanitize_element("User", after_elem)
        )
        return PreparedMutation(
            entity_name=target_username,
            before_xml=before_xml,
            after_xml=after_xml,
            set_operation="update" if before_xml else "add",
            api_version_used=effective_ver,
            response_code=get_resp.response_code,
            message=get_resp.message,
        )

    def _prepare_assign_profile(
        self,
        *,
        raw_xml: str,
        payload: dict[str, Any],
        effective_ver: str,
        response_code: str | None,
    ) -> PreparedMutation:
        profile_name = str(payload.get("profile_name") or payload.get("profile") or "").strip()
        targets = self._extract_targets(payload)
        matched = extract_matching_user_elements(raw_xml, targets)

        before_blocks: list[ET.Element] = []
        after_blocks: list[ET.Element] = []
        already_assigned: list[str] = []
        updated_usernames: list[str] = []

        for admin_elem in matched.admin_elements:
            username_val = _text_of(admin_elem, "Username")
            before_copy = strip_readonly_user_fields(parse_xml(serialize_xml(admin_elem)))
            after_copy = parse_xml(serialize_xml(before_copy))
            _prev_profile, changed = _set_user_profile(after_copy, profile_name)
            if changed:
                before_blocks.append(before_copy)
                after_blocks.append(after_copy)
                updated_usernames.append(username_val)
            else:
                already_assigned.append(username_val)

        diag_parts = [f"usuarios lidos: {matched.total_scanned}"]
        if updated_usernames:
            diag_parts.append(f"alvos a atualizar: {', '.join(updated_usernames)}")
        if already_assigned:
            diag_parts.append(f"ja com perfil: {', '.join(already_assigned)}")
        if matched.non_admin_usernames:
            diag_parts.append(
                f"nao administradores (ignorados): {', '.join(matched.non_admin_usernames)}"
            )
        if matched.not_found_targets:
            diag_parts.append(f"nao encontrados: {', '.join(matched.not_found_targets)}")
        diag_message = " | ".join(diag_parts)

        if not before_blocks:
            return PreparedMutation(
                entity_name=", ".join(targets)[:255] or None,
                before_xml="",
                after_xml="",
                set_operation="update",
                api_version_used=effective_ver,
                response_code=response_code,
                message=diag_message,
            )

        if len(before_blocks) == 1:
            before_xml = serialize_xml(before_blocks[0])
            after_xml = serialize_xml(after_blocks[0])
        else:
            before_batch = ET.Element("SophosEntityBatch")
            after_batch = ET.Element("SophosEntityBatch")
            for b_el, a_el in zip(before_blocks, after_blocks, strict=True):
                before_batch.append(b_el)
                after_batch.append(a_el)
            before_xml = serialize_xml(before_batch)
            after_xml = serialize_xml(after_batch)

        return PreparedMutation(
            entity_name=", ".join(updated_usernames)[:255],
            before_xml=before_xml,
            after_xml=after_xml,
            set_operation="update",
            api_version_used=effective_ver,
            response_code=response_code,
            message=diag_message,
        )

    @staticmethod
    def _find_any_user_element(raw_xml: str, target_username: str) -> ET.Element | None:
        stripped = (raw_xml or "").lstrip()
        if not stripped or "<User" not in stripped:
            return None
        target_full = {target_username.strip().lower()}
        target_local = {_local_username(target_username)}
        stream = BytesIO(stripped.encode("utf-8"))
        context = lxml_etree.iterparse(
            stream,
            events=("end",),
            tag="User",
            resolve_entities=False,
            no_network=True,
            load_dtd=False,
            huge_tree=False,
        )
        found: ET.Element | None = None
        for _event, elem in context:
            uname = _text_of(elem, "Username")
            if uname and _matches_target(uname, target_local, target_full) and found is None:
                found = parse_xml(lxml_etree.tostring(elem, encoding="unicode"))
            elem.clear()
            parent = elem.getparent()
            if parent is not None:
                while elem.getprevious() is not None:
                    del parent[0]
        del context
        return found
