"""Unit tests for `SophosXMLClient`, SFOS 19.x-22.x adapters, and connectivity probing."""

from __future__ import annotations

import httpx
import pytest
from src.models import ConnectivityStatus
from src.sophos.adapters import VersionAdapterRegistry
from src.sophos.client import SophosXMLClient


@pytest.mark.parametrize(
    ("api_version", "expected_family", "expected_sfos"),
    [
        ("1900.1", "19.x", "SFOS 19.0"),
        ("1905.1", "19.x", "SFOS 19.5"),
        ("2000.2", "20.x", "SFOS 20.0"),
        ("2100.1", "21.x", "SFOS 21.0"),
        ("2200.1", "22.x", "SFOS 22.0"),
        ("2205.1", "22.x", "SFOS 22.5"),
    ],
)
async def test_probe_detects_sfos_versions_19_through_22(
    api_version: str,
    expected_family: str,
    expected_sfos: str,
) -> None:
    registry = VersionAdapterRegistry()
    adapter = registry.get_adapter(api_version=api_version)
    assert adapter.family == expected_family

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/webconsole/APIController":
            body = request.content.decode("utf-8")
            if f"APIVersion%3D%22{api_version}%22" in body or f'APIVersion="{api_version}"' in body:
                return httpx.Response(
                    200,
                    text=(
                        f'<Response APIVersion="{api_version}">'
                        "<Login><status>Authentication Successful</status></Login>"
                        '<ZZZVersaoProbe><Status code="529">'
                        "Input request module is Invalid"
                        "</Status></ZZZVersaoProbe>"
                        "</Response>"
                    ),
                )
            return httpx.Response(
                200,
                text='<Response><Status code="529">There is no API Version</Status></Response>',
            )
        return httpx.Response(404, text="")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as mock_http:
        client = SophosXMLClient(http_client=mock_http)
        result = await client.probe_firewall(
            candidate_ips=["10.0.0.10"],
            port=7777,
            username="api-user",
            password="secret",
            known_api_version="2200.1",
            check_tcp_reachability=False,
        )

    assert result.connectivity_status == ConnectivityStatus.ONLINE
    assert result.api_version == api_version
    assert result.sfos_version == expected_sfos
    assert result.last_error is None


async def test_probe_handles_532_534_auth_fail_offline_and_html_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_resolve_offline(*_args: object, **_kwargs: object) -> str | None:
        return None

    client_offline = SophosXMLClient()
    monkeypatch.setattr(client_offline, "resolve_active_ip", fake_resolve_offline)
    offline_res = await client_offline.probe_firewall(
        candidate_ips=["10.0.0.1", "10.0.0.2"],
        port=7777,
        username="u",
        password="p",
    )
    assert offline_res.connectivity_status == ConnectivityStatus.OFFLINE
    assert offline_res.active_ip is None

    # 532 API disabled + webadmin HTML fallback
    def handler_532(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/webconsole/APIController":
            return httpx.Response(
                200,
                text='<Response><Status code="532">API disabled</Status></Response>',
            )
        return httpx.Response(200, text="<title>Sophos Firewall SFOS 20.0.3 MR-3-Build427</title>")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_532)) as http_532:
        res_532 = await SophosXMLClient(http_client=http_532).probe_firewall(
            candidate_ips=["10.0.0.10"],
            port=7777,
            username="u",
            password="p",
            check_tcp_reachability=False,
        )
    assert res_532.connectivity_status == ConnectivityStatus.API_OFF
    assert res_532.sfos_version == "SFOS 20.0.3"
    assert res_532.source == "pagina-web"

    # 534 IP blocked
    def handler_534(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text='<Response APIVersion="2100.1"><Status code="534">IP blocked</Status></Response>',
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_534)) as http_534:
        res_534 = await SophosXMLClient(http_client=http_534).probe_firewall(
            candidate_ips=["10.0.0.10"],
            port=7777,
            username="u",
            password="p",
            check_tcp_reachability=False,
        )
    assert res_534.connectivity_status == ConnectivityStatus.IP_BLOCKED

    # AUTH_FAIL
    def handler_auth_fail(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text=(
                '<Response APIVersion="2200.1">'
                "<Login><status>Authentication Failure</status></Login>"
                "</Response>"
            ),
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler_auth_fail)) as http_auth:
        res_auth = await SophosXMLClient(http_client=http_auth).probe_firewall(
            candidate_ips=["10.0.0.10"],
            port=7777,
            username="u",
            password="wrong",
            check_tcp_reachability=False,
        )
    assert res_auth.connectivity_status == ConnectivityStatus.AUTH_FAIL
    assert res_auth.api_version == "2200.1"


async def test_resolve_active_ip_failover_and_set_sanitization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_reqxml: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode("utf-8")
        captured_reqxml.append(body)
        return httpx.Response(
            200,
            text=(
                '<Response APIVersion="2000.2">'
                "<Login><status>Authentication Successful</status></Login>"
                '<User><Status code="200">Configuration applied successfully.</Status></User>'
                "</Response>"
            ),
        )

    async def fake_reachable(host: str, port: int) -> bool:
        return host == "10.0.0.2" and port == 7777

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as mock_http:
        client = SophosXMLClient(http_client=mock_http)
        monkeypatch.setattr(client, "is_port_reachable", fake_reachable)

        active = await client.resolve_active_ip(
            ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
            7777,
        )
        assert active == "10.0.0.2"

        resp = await client.set_entity(
            host=active,
            port=7777,
            username="api-user",
            password="secret",
            module="users",
            entity_xml=(
                '<User transactionid="">'
                "<Username>adm.marlon@hobrasil.local</Username>"
                "<Profile>Perfil Opty Admin</Profile>"
                "<Password>leak</Password>"
                "<PasswordHash/>"
                "<Status>Active</Status>"
                "</User>"
            ),
            operation="update",
            api_version="2000.2",
        )

    assert resp.ok is True
    assert resp.response_code == "200"
    assert "transactionid" not in captured_reqxml[0]
    assert "PasswordHash" not in captured_reqxml[0]
    assert "Active" not in captured_reqxml[0]


async def test_set_not_processed_on_login_ack_only() -> None:
    def ack_only_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text=(
                '<Response APIVersion="2000.2">'
                "<Login><status>Authentication Successful</status></Login>"
                "</Response>"
            ),
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(ack_only_handler)) as mock_http:
        client = SophosXMLClient(http_client=mock_http)
        resp = await client.set_entity(
            host="10.0.0.2",
            port=7777,
            username="api-user",
            password="secret",
            module="users",
            entity_xml="<User><Username>op1</Username></User>",
            operation="update",
            api_version="2000.2",
        )

    assert resp.ok is False
    assert resp.response_code == "SET_NOT_PROCESSED"
