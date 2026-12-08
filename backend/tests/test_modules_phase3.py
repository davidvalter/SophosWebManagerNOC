"""Phase 3 tests: access-profiles, users, hosts, firewall-rules, and /api/modules/*/inspect."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from urllib.parse import parse_qs

import httpx
from httpx import AsyncClient
from src.firewalls.router import get_sophos_client
from src.jobs.runner import JobRunner, get_job_runner
from src.models import Operator
from src.sophos.client import SophosXMLClient
from src.sophos.modules.users import parse_users_lightweight

from tests.conftest import InMemoryAsyncSession, InMemorySessionFactory

BACKUP_PROFILES_PATH = (
    Path(__file__).resolve().parents[2]
    / "Ansible"
    / "files"
    / "backups"
    / "AdministrationProfile_lofws001brf.xml"
)


async def _login_and_register_fw(
    client: AsyncClient,
    *,
    name: str,
    ip: str,
    api_version: str | None = None,
    sfos_version: str | None = None,
    fake_db: InMemoryAsyncSession,
) -> tuple[dict[str, str], dict[str, object]]:
    login = await client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "AdminSecret!123"},
    )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    fw = (
        await client.post(
            "/api/firewalls",
            headers=headers,
            json={
                "name": name,
                "candidate_ips": [ip],
                "api_port": 7777,
                "username": "api-admin",
                "password": "StrongApiPassword!1",
            },
        )
    ).json()

    fw_obj = next(item for item in fake_db.firewalls if item.id == fw["id"])
    fw_obj.api_version = api_version
    fw_obj.sfos_version = sfos_version
    return headers, fw


def _decode_reqxml(request: httpx.Request) -> str:
    parsed = parse_qs(request.content.decode("utf-8"))
    return parsed.get("reqxml", [""])[0]


def _wire_mock_sophos(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    handler: Callable[[httpx.Request], httpx.Response],
) -> JobRunner:
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    class _MockClient(SophosXMLClient):
        def __init__(self) -> None:
            super().__init__(http_client=mock_http)

        async def resolve_active_ip(
            self,
            candidate_ips: object,
            port: int,
            **_kw: object,
        ) -> str | None:
            return str(candidate_ips[0])  # type: ignore[index]

    app = client._transport.app  # type: ignore[attr-defined]
    app.dependency_overrides[get_sophos_client] = _MockClient
    runner = JobRunner(
        session_factory=InMemorySessionFactory(fake_db),  # type: ignore[arg-type]
        client_factory=_MockClient,
    )
    app.dependency_overrides[get_job_runner] = lambda: runner
    return runner


async def test_access_profiles_inspect_version_422_and_19_vs_22_contract(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    seeded_admin: Operator,
) -> None:
    headers, fw19 = await _login_and_register_fw(
        client,
        name="fw-sfos19",
        ip="10.30.0.19",
        api_version="1905.1",
        sfos_version="SFOS 19.5",
        fake_db=fake_db,
    )
    _, fw22 = await _login_and_register_fw(
        client,
        name="fw-sfos22",
        ip="10.30.0.22",
        api_version="2200.1",
        sfos_version="SFOS 22.0",
        fake_db=fake_db,
    )

    backup_xml = BACKUP_PROFILES_PATH.read_text(encoding="utf-8")
    sent_sets: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        reqxml = _decode_reqxml(request)
        host = request.url.host
        ver = "1905.1" if host == "10.30.0.19" else "2200.1"
        if "<Get>" in reqxml:
            if "<Filter" in reqxml:
                return httpx.Response(
                    200,
                    text=(
                        f'<Response APIVersion="{ver}">'
                        "<Login><status>Authentication Successful</status></Login>"
                        '<AdministrationProfile><Status code="526">'
                        "No records"
                        "</Status></AdministrationProfile>"
                        "</Response>"
                    ),
                )
            return httpx.Response(200, text=backup_xml)

        sent_sets.append((host, reqxml))
        return httpx.Response(
            200,
            text=(
                f'<Response APIVersion="{ver}">'
                "<Login><status>Authentication Successful</status></Login>"
                '<Set><AdministrationProfile><Status code="200">'
                "OK"
                "</Status></AdministrationProfile></Set>"
                "</Response>"
            ),
        )

    runner = _wire_mock_sophos(client, fake_db, handler)

    inspect_res = await client.get(
        f"/api/modules/access-profiles/inspect?firewall_id={fw22['id']}",
        headers=headers,
    )
    assert inspect_res.status_code == 200
    profiles = inspect_res.json()["entities"]
    assert any(p["name"] == "Perfil Opty Admin" for p in profiles)

    # Decision A1: explicit De-Anonymization on SFOS 19.x must fail with HTTP 422
    incompatible = await client.post(
        "/api/jobs",
        headers=headers,
        json={
            "module": "access-profiles",
            "operation": "create",
            "firewall_ids": [fw19["id"]],
            "payload": {
                "preset": "opty_admin",
                "de_anonymization": "Read-Write",
            },
            "dry_run": False,
        },
    )
    assert incompatible.status_code == 422

    # Preset opty_admin across 19.x and 22.x prunes De-Anonymization only on 19.x
    create_job = await client.post(
        "/api/jobs",
        headers=headers,
        json={
            "module": "access-profiles",
            "operation": "apply_template",
            "firewall_ids": [fw19["id"], fw22["id"]],
            "payload": {"preset": "opty_admin"},
            "dry_run": False,
        },
    )
    assert create_job.status_code == 201
    if runner._active_tasks:
        await list(runner._active_tasks)[0]

    by_host = dict(sent_sets)
    assert "De-Anonymization" not in by_host["10.30.0.19"]
    assert "<De-Anonymization>Read-Write</De-Anonymization>" in by_host["10.30.0.22"]


def test_parse_users_lightweight_handles_1200_users_without_passwords() -> None:
    blocks = []
    for idx in range(1200):
        u_type = "Administrator" if idx < 5 else "User"
        blocks.append(
            '<User transactionid="">'
            f"<Username>user.{idx}@hobrasil.local</Username>"
            f"<Name>User {idx}</Name>"
            f"<UserType>{u_type}</UserType>"
            "<Profile>Perfil Base</Profile>"
            f"<Password>SecretPass{idx}</Password>"
            f"<PasswordHash>Hash{idx}</PasswordHash>"
            "<Status>Active</Status>"
            "</User>"
        )
    xml = (
        '<Response APIVersion="2200.1">'
        "<Login><status>Authentication Successful</status></Login>"
        f"{''.join(blocks)}"
        "</Response>"
    )

    admins = parse_users_lightweight(xml, user_type="Administrator")
    assert len(admins) == 5
    assert all("password" not in str(item).lower() for item in admins)
    assert len(parse_users_lightweight(xml, search="user.1199")) == 1


async def test_users_assign_profile_matching_and_multi_rollback(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    seeded_admin: Operator,
) -> None:
    headers, fw = await _login_and_register_fw(
        client,
        name="fw-users",
        ip="10.31.0.1",
        api_version="2000.2",
        sfos_version="SFOS 20.0",
        fake_db=fake_db,
    )

    set_payloads: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        reqxml = _decode_reqxml(request)
        if "<Get>" in reqxml:
            return httpx.Response(
                200,
                text=(
                    '<Response APIVersion="2000.2">'
                    "<Login><status>Authentication Successful</status></Login>"
                    '<User transactionid="">'
                    "<Username>adm.marlon@hobrasil.local</Username>"
                    "<UserType>Administrator</UserType>"
                    "<Profile>Perfil Antigo</Profile>"
                    "<Password>keep-hidden</Password>"
                    "<PasswordHash/>"
                    "<Status>Active</Status>"
                    "</User>"
                    '<User transactionid="">'
                    "<Username>adm.vandeir@hobrasil.local</Username>"
                    "<UserType>Administrator</UserType>"
                    "<Profile>Perfil Antigo</Profile>"
                    "<Status>Active</Status>"
                    "</User>"
                    '<User transactionid="">'
                    "<Username>adm.laercio@hobrasil.local</Username>"
                    "<UserType>User</UserType>"
                    "<Profile>Default</Profile>"
                    "</User>"
                    "</Response>"
                ),
            )
        set_payloads.append(reqxml)
        return httpx.Response(
            200,
            text=(
                '<Response APIVersion="2000.2">'
                "<Login><status>Authentication Successful</status></Login>"
                '<Set><User><Status code="200">OK</Status></User></Set>'
                "</Response>"
            ),
        )

    runner = _wire_mock_sophos(client, fake_db, handler)

    inspect_res = await client.get(
        f"/api/modules/users/inspect?firewall_id={fw['id']}&user_type=Administrator",
        headers=headers,
    )
    assert inspect_res.status_code == 200
    assert inspect_res.json()["count"] == 2

    job_res = await client.post(
        "/api/jobs",
        headers=headers,
        json={
            "module": "users",
            "operation": "assign_profile",
            "firewall_ids": [fw["id"]],
            "payload": {
                "profile_name": "Perfil Opty Admin",
                "target_usernames": ["ADM.MARLON", "adm.vandeir", "adm.laercio", "adm.missing"],
            },
            "dry_run": False,
        },
    )
    assert job_res.status_code == 201
    if runner._active_tasks:
        await list(runner._active_tasks)[0]

    job_detail = (await client.get(f"/api/jobs/{job_res.json()['job_id']}", headers=headers)).json()
    item = job_detail["items"][0]
    assert item["status"] == "success"
    assert "nao administradores (ignorados): adm.laercio@hobrasil.local" in item["message"]
    assert "nao encontrados: adm.missing" in item["message"]
    assert len(set_payloads) == 2
    for sent in set_payloads:
        assert "transactionid" not in sent
        assert "<Status>" not in sent
        assert "<PasswordHash" not in sent
        assert "<Profile>Perfil Opty Admin</Profile>" in sent

    # Rollback restores BOTH modified administrator blocks to Perfil Antigo
    rb_res = await client.post(
        f"/api/snapshots/{item['snapshot_id']}/rollback",
        headers=headers,
    )
    assert rb_res.status_code == 200
    assert rb_res.json()["status"] == "rolled_back"
    assert len(set_payloads) == 4
    assert "<Profile>Perfil Antigo</Profile>" in set_payloads[2]
    assert "<Profile>Perfil Antigo</Profile>" in set_payloads[3]


async def test_hosts_inspect_and_dependency_validation(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    seeded_admin: Operator,
) -> None:
    headers, fw = await _login_and_register_fw(
        client,
        name="fw-hosts",
        ip="10.32.0.1",
        api_version="2200.1",
        sfos_version="SFOS 22.0",
        fake_db=fake_db,
    )

    set_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        reqxml = _decode_reqxml(request)
        if "<Get>" in reqxml:
            if "<IPHost>" in reqxml or "<IPHost/>" in reqxml:
                return httpx.Response(
                    200,
                    text=(
                        '<Response APIVersion="2200.1">'
                        "<Login><status>Authentication Successful</status></Login>"
                        "<IPHost><Name>LAN_Net</Name><IPFamily>IPv4</IPFamily>"
                        "<HostType>Network</HostType><IPAddress>10.0.0.0</IPAddress>"
                        "<Subnet>255.255.255.0</Subnet></IPHost>"
                        "</Response>"
                    ),
                )
            if "<FQDNHost>" in reqxml or "<FQDNHost/>" in reqxml:
                return httpx.Response(
                    200,
                    text=(
                        '<Response APIVersion="2200.1">'
                        "<Login><status>Authentication Successful</status></Login>"
                        "<FQDNHost><Name>Sophos_FQDN</Name><FQDN>*.sophos.com</FQDN></FQDNHost>"
                        "</Response>"
                    ),
                )
            if "<IPHostGroup>" in reqxml or "<IPHostGroup/>" in reqxml:
                if "<Filter" in reqxml:
                    return httpx.Response(
                        200,
                        text=(
                            '<Response APIVersion="2200.1">'
                            "<Login><status>Authentication Successful</status></Login>"
                            '<IPHostGroup><Status code="526">No records</Status></IPHostGroup>'
                            "</Response>"
                        ),
                    )
                return httpx.Response(
                    200,
                    text=(
                        '<Response APIVersion="2200.1">'
                        "<Login><status>Authentication Successful</status></Login>"
                        "<IPHostGroup><Name>Corp_Group</Name><IPFamily>IPv4</IPFamily>"
                        "<HostList><Host>LAN_Net</Host></HostList></IPHostGroup>"
                        "</Response>"
                    ),
                )
        set_calls.append(reqxml)
        return httpx.Response(
            200,
            text=(
                '<Response APIVersion="2200.1">'
                "<Login><status>Authentication Successful</status></Login>"
                '<Set><IPHostGroup><Status code="200">OK</Status></IPHostGroup></Set>'
                "</Response>"
            ),
        )

    runner = _wire_mock_sophos(client, fake_db, handler)

    inspect_all = await client.get(
        f"/api/modules/hosts/inspect?firewall_id={fw['id']}",
        headers=headers,
    )
    assert inspect_all.status_code == 200
    assert [item["kind"] for item in inspect_all.json()["entities"]] == [
        "IPHost",
        "FQDNHost",
        "IPHostGroup",
    ]

    # Missing member fails dependency check BEFORE sending <Set>
    missing_dep = await client.post(
        "/api/jobs",
        headers=headers,
        json={
            "module": "hosts",
            "operation": "create",
            "firewall_ids": [fw["id"]],
            "payload": {
                "kind": "IPHostGroup",
                "name": "New_Group",
                "members": ["LAN_Net", "NonExistentHost"],
            },
            "dry_run": False,
        },
    )
    assert missing_dep.status_code == 201
    if runner._active_tasks:
        await list(runner._active_tasks)[0]
    failed_detail = (
        await client.get(f"/api/jobs/{missing_dep.json()['job_id']}", headers=headers)
    ).json()
    assert failed_detail["items"][0]["status"] == "failed"
    assert "NonExistentHost" in failed_detail["items"][0]["message"]
    assert len(set_calls) == 0

    # Valid members pass dependency check and execute <Set>
    valid_group = await client.post(
        "/api/jobs",
        headers=headers,
        json={
            "module": "hosts",
            "operation": "create",
            "firewall_ids": [fw["id"]],
            "payload": {
                "kind": "IPHostGroup",
                "name": "New_Group",
                "members": ["LAN_Net", "Sophos_FQDN"],
            },
            "dry_run": False,
        },
    )
    assert valid_group.status_code == 201
    if runner._active_tasks:
        await list(runner._active_tasks)[0]
    ok_detail = (
        await client.get(f"/api/jobs/{valid_group.json()['job_id']}", headers=headers)
    ).json()
    assert ok_detail["items"][0]["status"] == "success"
    assert len(set_calls) == 1


async def test_firewall_rules_422_dependencies_toggle_and_rollback(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    seeded_admin: Operator,
) -> None:
    headers, fw19 = await _login_and_register_fw(
        client,
        name="fw-rule-19",
        ip="10.33.0.19",
        api_version="1905.1",
        sfos_version="SFOS 19.5",
        fake_db=fake_db,
    )
    _, fw22 = await _login_and_register_fw(
        client,
        name="fw-rule-22",
        ip="10.33.0.22",
        api_version="2200.1",
        sfos_version="SFOS 22.0",
        fake_db=fake_db,
    )

    set_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        reqxml = _decode_reqxml(request)
        if "<Get>" in reqxml:
            if "<FirewallRule>" in reqxml or "<FirewallRule/>" in reqxml:
                return httpx.Response(
                    200,
                    text=(
                        '<Response APIVersion="2200.1">'
                        "<Login><status>Authentication Successful</status></Login>"
                        '<FirewallRule transactionid="">'
                        "<Name>Allow_LAN_WAN</Name>"
                        "<Status>Enable</Status>"
                        "<IPFamily>IPv4</IPFamily>"
                        "<Position>Top</Position>"
                        "<PolicyType>Network</PolicyType>"
                        "<NetworkPolicy><Action>Accept</Action>"
                        "<SourceZones><Zone>LAN</Zone></SourceZones>"
                        "<DestinationZones><Zone>WAN</Zone></DestinationZones>"
                        "</NetworkPolicy>"
                        "</FirewallRule>"
                        "</Response>"
                    ),
                )
            if "<Zone/>" in reqxml:
                return httpx.Response(
                    200,
                    text=(
                        '<Response APIVersion="2200.1">'
                        "<Login><status>Authentication Successful</status></Login>"
                        "<Zone><Name>LAN</Name></Zone><Zone><Name>WAN</Zone></Zone>"
                        "</Response>"
                    ),
                )
            if "<IPHost/>" in reqxml:
                return httpx.Response(
                    200,
                    text=(
                        '<Response APIVersion="2200.1">'
                        "<Login><status>Authentication Successful</status></Login>"
                        "<IPHost><Name>Corp_Net</Name></IPHost>"
                        "</Response>"
                    ),
                )
            if "<FQDNHost/>" in reqxml or "<IPHostGroup/>" in reqxml or "<Services/>" in reqxml:
                return httpx.Response(
                    200,
                    text=(
                        '<Response APIVersion="2200.1">'
                        "<Login><status>Authentication Successful</status></Login>"
                        "<Services><Name>HTTPS</Name></Services>"
                        "</Response>"
                    ),
                )
        set_calls.append(reqxml)
        return httpx.Response(
            200,
            text=(
                '<Response APIVersion="2200.1">'
                "<Login><status>Authentication Successful</status></Login>"
                '<Set><FirewallRule><Status code="200">OK</Status></FirewallRule></Set>'
                "</Response>"
            ),
        )

    runner = _wire_mock_sophos(client, fake_db, handler)

    # Decision A1: SFOS 19.x rejects tls_inspection and zero_day_protection with HTTP 422
    bad_ver = await client.post(
        "/api/jobs",
        headers=headers,
        json={
            "module": "firewall-rules",
            "operation": "create",
            "firewall_ids": [fw19["id"]],
            "payload": {
                "name": "Rule_V22_Only",
                "action": "Accept",
                "tls_inspection": "Decrypt",
            },
            "dry_run": True,
        },
    )
    assert bad_ver.status_code == 422

    # Inspect FirewallRule
    inspect_res = await client.get(
        f"/api/modules/firewall-rules/inspect?firewall_id={fw22['id']}",
        headers=headers,
    )
    assert inspect_res.status_code == 200
    assert inspect_res.json()["entities"][0]["name"] == "Allow_LAN_WAN"

    # Toggle Disable preserves <Status>Disable</Status>; rollback restores <Status>Enable</Status>
    toggle_res = await client.post(
        "/api/jobs",
        headers=headers,
        json={
            "module": "firewall-rules",
            "operation": "toggle",
            "firewall_ids": [fw22["id"]],
            "payload": {"name": "Allow_LAN_WAN"},
            "dry_run": False,
        },
    )
    assert toggle_res.status_code == 201
    if runner._active_tasks:
        await list(runner._active_tasks)[0]

    toggle_detail = (
        await client.get(f"/api/jobs/{toggle_res.json()['job_id']}", headers=headers)
    ).json()
    toggle_item = toggle_detail["items"][0]
    assert toggle_item["status"] == "success"
    assert "<Status>Disable</Status>" in set_calls[0]

    rb_res = await client.post(
        f"/api/snapshots/{toggle_item['snapshot_id']}/rollback",
        headers=headers,
    )
    assert rb_res.status_code == 200
    assert "<Status>Enable</Status>" in set_calls[1]

    # Dependency validation rejects missing zone on create before <Set>
    missing_zone = await client.post(
        "/api/jobs",
        headers=headers,
        json={
            "module": "firewall-rules",
            "operation": "create",
            "firewall_ids": [fw22["id"]],
            "payload": {
                "name": "New_Rule",
                "action": "Accept",
                "source_zones": ["DMZ_Missing"],
                "destination_zones": ["WAN"],
            },
            "dry_run": False,
        },
    )
    assert missing_zone.status_code == 201
    if runner._active_tasks:
        await list(runner._active_tasks)[0]
    missing_detail = (
        await client.get(f"/api/jobs/{missing_zone.json()['job_id']}", headers=headers)
    ).json()
    assert missing_detail["items"][0]["status"] == "failed"
    assert "DMZ_Missing" in missing_detail["items"][0]["message"]
    assert len(set_calls) == 2
