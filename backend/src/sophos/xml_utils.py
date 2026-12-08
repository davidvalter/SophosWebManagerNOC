"""Safe XML parsing, sanitization, status extraction, and semantic diff helpers."""

from __future__ import annotations

import copy
import re
from typing import Any, Literal, TypedDict
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException
from lxml import etree as lxml_etree

from src.security.masking import mask_xml_secrets as mask_xml_secrets

_SAFE_LXML_PARSER = lxml_etree.XMLParser(
    resolve_entities=False,
    no_network=True,
    dtd_validation=False,
    load_dtd=False,
    huge_tree=False,
)

_API_VERSION_RE = re.compile(r'APIVersion="([0-9.]+)"')
_STATUS_CODE_ATTR_RE = re.compile(r'code="([0-9]+)"')
_STATUS_TAG_RE = re.compile(r'<Status\s+code="([0-9]+)">([^<]*)</Status>')

READONLY_USER_TAGS: frozenset[str] = frozenset({"Status", "Password", "PasswordHash"})


class ApiStatusResult(TypedDict):
    """Structured status extracted from a Sophos XML API response."""

    api_version_echo: str | None
    auth_status: Literal["ok", "fail", "n/a"]
    code: str | None
    message: str | None
    has_set_result: bool


class XMLParseError(ValueError):
    """Raised when untrusted XML fails safe parsing."""


def parse_xml(xml_text: str) -> ET.Element:
    """Parse XML safely with DTDs and external entities disabled (XXE-safe)."""
    if not xml_text or not xml_text.strip():
        raise XMLParseError("Empty XML payload")
    try:
        # Validate with lxml safe parser too, ensuring no network/DTD/entity resolution.
        lxml_etree.fromstring(xml_text.encode("utf-8"), parser=_SAFE_LXML_PARSER)
        return DefusedET.fromstring(
            xml_text,
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
    except (DefusedXmlException, ET.ParseError, lxml_etree.XMLSyntaxError, ValueError) as exc:
        raise XMLParseError(f"Invalid or unsafe XML: {exc}") from exc


def serialize_xml(element: ET.Element, *, indent: bool = False) -> str:
    """Serialize an XML Element to UTF-8 unicode string."""
    elem = copy.deepcopy(element)
    if indent:
        ET.indent(elem, space="  ")
    return ET.tostring(elem, encoding="unicode")


def escape_xml_text(value: str) -> str:
    """Escape text for safe inclusion inside an XML element."""
    return xml_escape(value)


def strip_transaction_id(element: ET.Element) -> ET.Element:
    """Remove Sophos `transactionid` attributes from element and all descendants."""
    for node in element.iter():
        node.attrib.pop("transactionid", None)
    return element


def strip_readonly_user_fields(element: ET.Element) -> ET.Element:
    """Strip `transactionid`, `<Status>`, `<Password>`, and `<PasswordHash>` from `<User>`."""
    strip_transaction_id(element)
    for parent in element.iter():
        to_remove = [child for child in list(parent) if child.tag in READONLY_USER_TAGS]
        for child in to_remove:
            parent.remove(child)
    return element


def _detect_auth_status(raw_text: str, root: ET.Element | None) -> Literal["ok", "fail", "n/a"]:
    if root is not None:
        login_elem = root.find(".//Login")
        if login_elem is not None:
            login_text = "".join(login_elem.itertext())
            if "Authentication Successful" in login_text:
                return "ok"
            if "Authentication Failure" in login_text:
                return "fail"
    if "Authentication Successful" in raw_text:
        return "ok"
    if "Authentication Failure" in raw_text:
        return "fail"
    return "n/a"


def extract_api_status(
    xml_text: str,
    *,
    is_set_request: bool = False,
) -> ApiStatusResult:
    """Extract APIVersion echo, auth outcome, status code, message, and <Set> presence.

    Preserves the SFOS 20.x quirk from `assign_profile.yml`: if authentication succeeded
    but `<Set>` is missing on a Set request, classifies `code` as `SET_NOT_PROCESSED`.
    """
    raw = xml_text or ""
    root: ET.Element | None = None
    try:
        root = parse_xml(raw)
    except XMLParseError:
        root = None

    api_version_echo: str | None = None
    if root is not None:
        api_version_echo = root.attrib.get("APIVersion") or None
    if not api_version_echo:
        match = _API_VERSION_RE.search(raw)
        if match:
            api_version_echo = match.group(1)

    auth_status = _detect_auth_status(raw, root)
    has_set_result = bool(root.find(".//Set") is not None) if root is not None else ("<Set" in raw)

    code: str | None = None
    message: str | None = None
    if root is not None:
        status_elem = root.find(".//Status")
        if status_elem is not None:
            code = status_elem.attrib.get("code") or None
            text_val = (status_elem.text or "").strip()
            message = text_val or None

    if code is None:
        tag_match = _STATUS_TAG_RE.search(raw)
        if tag_match:
            code = tag_match.group(1)
            message = tag_match.group(2).strip() or message
        else:
            code_match = _STATUS_CODE_ATTR_RE.search(raw)
            if code_match:
                code = code_match.group(1)

    if is_set_request and auth_status == "ok" and not has_set_result and code is None:
        code = "SET_NOT_PROCESSED"
        message = (
            "SET_NOT_PROCESSED: authentication succeeded but <Set> section was not returned"
        )

    return ApiStatusResult(
        api_version_echo=api_version_echo,
        auth_status=auth_status,
        code=code,
        message=message,
        has_set_result=has_set_result,
    )


def _flatten_element(element: ET.Element, prefix: str = "") -> dict[str, str]:
    """Flatten an XML subtree into deterministic path -> normalized value mappings."""
    path = f"{prefix}/{element.tag}" if prefix else element.tag
    result: dict[str, str] = {}

    if element.attrib:
        for attr_key in sorted(element.attrib):
            result[f"{path}/@{attr_key}"] = element.attrib[attr_key].strip()

    text = (element.text or "").strip()
    children = list(element)
    if text or not children:
        result[path] = text

    tag_counts: dict[str, int] = {}
    for child in children:
        tag_counts[child.tag] = tag_counts.get(child.tag, 0) + 1

    tag_indices: dict[str, int] = {}
    for child in children:
        if tag_counts[child.tag] > 1:
            idx = tag_indices.get(child.tag, 0)
            tag_indices[child.tag] = idx + 1
            child_prefix = f"{path}"
            child_map = _flatten_element(child, child_prefix)
            indexed_prefix = f"{path}/{child.tag}[{idx}]"
            old_prefix = f"{path}/{child.tag}"
            for key, val in child_map.items():
                remapped = indexed_prefix + key[len(old_prefix):]
                result[remapped] = val
        else:
            result.update(_flatten_element(child, path))

    return result


def compute_xml_diff(before_xml: str, after_xml: str) -> dict[str, Any]:
    """Compute a structured summary of added, removed, and modified XML fields."""
    before_map: dict[str, str] = {}
    after_map: dict[str, str] = {}

    if before_xml and before_xml.strip():
        before_map = _flatten_element(parse_xml(before_xml))
    if after_xml and after_xml.strip():
        after_map = _flatten_element(parse_xml(after_xml))

    added: list[dict[str, str]] = []
    removed: list[dict[str, str]] = []
    modified: list[dict[str, str]] = []

    all_keys = sorted(set(before_map) | set(after_map))
    for key in all_keys:
        in_before = key in before_map
        in_after = key in after_map
        if not in_before and in_after:
            added.append({"path": key, "value": after_map[key]})
        elif in_before and not in_after:
            removed.append({"path": key, "value": before_map[key]})
        elif before_map[key] != after_map[key]:
            modified.append(
                {
                    "path": key,
                    "before": before_map[key],
                    "after": after_map[key],
                }
            )

    changed = bool(added or removed or modified)
    if not changed:
        summary = "No changes detected"
    elif not before_map and after_map:
        summary = f"Create entity ({len(added)} fields)"
    elif before_map and not after_map:
        summary = f"Delete entity ({len(removed)} fields)"
    else:
        summary = (
            f"{len(modified)} modified, {len(added)} added, {len(removed)} removed"
        )

    return {
        "changed": changed,
        "added": added,
        "removed": removed,
        "modified": modified,
        "summary": summary,
    }
