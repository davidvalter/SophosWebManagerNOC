"""Unit tests for XXE-safe XML helpers, SFOS 20.x quirks, and semantic diffs."""

from __future__ import annotations

import pytest
from src.sophos import (
    XMLParseError,
    compute_xml_diff,
    extract_api_status,
    mask_xml_secrets,
    parse_xml,
    serialize_xml,
    strip_readonly_user_fields,
)


def test_parse_xml_blocks_xxe_and_dtd() -> None:
    xxe_payload = """<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<Request><Name>&xxe;</Name></Request>"""

    with pytest.raises(XMLParseError):
        parse_xml(xxe_payload)


def test_strip_readonly_user_fields_preserves_editable_user_xml() -> None:
    user_xml = """<User transactionid="">
      <Username>adm.marlon@hobrasil.local</Username>
      <UserType>Administrator</UserType>
      <Profile>Perfil Opty</Profile>
      <Password>secret</Password>
      <PasswordHash/>
      <Status>Active</Status>
    </User>"""

    elem = parse_xml(user_xml)
    cleaned = strip_readonly_user_fields(elem)
    rendered = serialize_xml(cleaned)

    assert "transactionid" not in rendered
    assert "<Password>" not in rendered
    assert "<PasswordHash" not in rendered
    assert "<Status>" not in rendered
    assert "<Profile>Perfil Opty</Profile>" in rendered


def test_extract_api_status_detects_sfos20_set_not_processed() -> None:
    xml_ack_only = """<Response APIVersion="2000.2">
      <Login><status>Authentication Successful</status></Login>
    </Response>"""
    result = extract_api_status(xml_ack_only, is_set_request=True)
    assert result["api_version_echo"] == "2000.2"
    assert result["auth_status"] == "ok"
    assert result["has_set_result"] is False
    assert result["code"] == "SET_NOT_PROCESSED"


def test_compute_xml_diff_and_mask_delegation() -> None:
    before = "<User><Name>op1</Name><Profile>Old</Profile></User>"
    after = "<User><Name>op1</Name><Profile>Perfil Opty Admin</Profile></User>"
    diff = compute_xml_diff(before, after)

    assert diff["changed"] is True
    assert diff["modified"] == [
        {"path": "User/Profile", "before": "Old", "after": "Perfil Opty Admin"}
    ]
    assert "<Password>***</Password>" in mask_xml_secrets("<Password>abc</Password>")
