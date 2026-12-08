"""Unit tests for batch jobs, dry-run diff, partial_success, SSE stream, rollback, and audit."""

from __future__ import annotations

import json

import httpx
from httpx import AsyncClient
from src.jobs.runner import JobRunner, get_job_runner
from src.models import Operator
from src.sophos.client import SophosXMLClient

from tests.conftest import InMemoryAsyncSession, InMemorySessionFactory


async def _setup_two_firewalls(
    client: AsyncClient,
) -> tuple[dict[str, str], dict[str, object], dict[str, object]]:
    login = await client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "AdminSecret!123"},
    )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    fw_online = (
        await client.post(
            "/api/firewalls",
            headers=headers,
            json={
                "name": "fw-online",
                "candidate_ips": ["10.20.0.1"],
                "api_port": 7777,
                "username": "api-admin",
                "password": "OnlinePassword!1",
            },
        )
    ).json()
    fw_offline = (
        await client.post(
            "/api/firewalls",
            headers=headers,
            json={
                "name": "fw-offline",
                "candidate_ips": ["10.20.0.2"],
                "api_port": 7777,
                "username": "api-admin",
                "password": "OfflinePassword!2",
            },
        )
    ).json()
    return headers, fw_online, fw_offline


def _make_mock_runner(
    fake_db: InMemoryAsyncSession,
    *,
    set_calls: list[str],
) -> JobRunner:
    def http_handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode("utf-8")
        if "%3CGet%3E" in body or "<Get>" in body:
            return httpx.Response(
                200,
                text=(
                    '<Response APIVersion="2200.1">'
                    "<Login><status>Authentication Successful</status></Login>"
                    '<User transactionid="">'
                    "<Username>adm.marlon@hobrasil.local</Username>"
                    "<UserType>Administrator</UserType>"
                    "<Profile>Perfil Antigo</Profile>"
                    "<Status>Active</Status>"
                    "</User>"
                    "</Response>"
                ),
            )
        set_calls.append(body)
        return httpx.Response(
            200,
            text=(
                '<Response APIVersion="2200.1">'
                "<Login><status>Authentication Successful</status></Login>"
                '<Set><User><Status code="200">'
                "Configuration applied successfully."
                "</Status></User></Set>"
                "</Response>"
            ),
        )

    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(http_handler))

    class _MockSophosClient(SophosXMLClient):
        def __init__(self) -> None:
            super().__init__(http_client=mock_http)

        async def resolve_active_ip(
            self,
            candidate_ips: object,
            port: int,
            *,
            preferred_ip: str | None = None,
        ) -> str | None:
            if candidate_ips == ["10.20.0.1"]:
                return "10.20.0.1"
            return None

    return JobRunner(
        session_factory=InMemorySessionFactory(fake_db),  # type: ignore[arg-type]
        client_factory=_MockSophosClient,
        max_concurrency=2,
    )


async def test_dry_run_live_partial_success_sse_and_rollback(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    seeded_admin: Operator,
) -> None:
    headers, fw_online, fw_offline = await _setup_two_firewalls(client)
    set_calls: list[str] = []
    runner = _make_mock_runner(fake_db, set_calls=set_calls)

    app = client._transport.app  # type: ignore[attr-defined]
    app.dependency_overrides[get_job_runner] = lambda: runner

    target_xml = (
        "<User>"
        "<Username>adm.marlon@hobrasil.local</Username>"
        "<UserType>Administrator</UserType>"
        "<Profile>Perfil Opty Admin</Profile>"
        "</User>"
    )

    # 1. Dry-Run with 1 online + 1 offline firewall
    dry_res = await client.post(
        "/api/jobs",
        headers=headers,
        json={
            "module": "users",
            "operation": "assign_profile",
            "firewall_ids": [fw_online["id"], fw_offline["id"]],
            "payload": {"entity_name": "adm.marlon", "entity_xml": target_xml},
            "dry_run": True,
        },
    )
    assert dry_res.status_code == 201
    dry_job_id = dry_res.json()["job_id"]
    if runner._active_tasks:
        await list(runner._active_tasks)[0]

    dry_detail = (await client.get(f"/api/jobs/{dry_job_id}", headers=headers)).json()
    assert dry_detail["status"] == "partial_success"
    assert dry_detail["success_count"] == 1
    assert dry_detail["failed_count"] == 1
    assert len(set_calls) == 0
    assert len(fake_db.snapshots) == 0

    by_fw_dry = {item["firewall_id"]: item for item in dry_detail["items"]}
    assert by_fw_dry[fw_online["id"]]["status"] == "dry_run"
    assert by_fw_dry[fw_online["id"]]["diff_summary"]["changed"] is True
    assert by_fw_dry[fw_online["id"]]["can_rollback"] is False
    assert by_fw_dry[fw_offline["id"]]["status"] == "skipped_offline"

    # 2. Live run with 1 online + 1 offline firewall -> partial_success + EntitySnapshot
    live_res = await client.post(
        "/api/jobs",
        headers=headers,
        json={
            "module": "users",
            "operation": "assign_profile",
            "firewall_ids": [fw_online["id"], fw_offline["id"]],
            "payload": {"entity_name": "adm.marlon", "entity_xml": target_xml},
            "dry_run": False,
        },
    )
    assert live_res.status_code == 201
    live_job_id = live_res.json()["job_id"]
    if runner._active_tasks:
        await list(runner._active_tasks)[0]

    live_detail = (await client.get(f"/api/jobs/{live_job_id}", headers=headers)).json()
    assert live_detail["status"] == "partial_success"
    assert len(set_calls) == 1
    assert len(fake_db.snapshots) == 1

    snap = fake_db.snapshots[0]
    assert "<Profile>Perfil Antigo</Profile>" in snap.before_xml
    assert "<Profile>Perfil Opty Admin</Profile>" in (snap.after_xml or "")

    by_fw_live = {item["firewall_id"]: item for item in live_detail["items"]}
    online_item = by_fw_live[fw_online["id"]]
    assert online_item["status"] == "success"
    assert online_item["snapshot_id"] == snap.id
    assert online_item["can_rollback"] is True
    assert by_fw_live[fw_offline["id"]]["status"] == "skipped_offline"

    # 3. SSE replay stream emits job_update, item_update, and done
    sse_res = await client.get(f"/api/jobs/{live_job_id}/stream", headers=headers)
    assert sse_res.status_code == 200
    assert "event: job_update" in sse_res.text
    assert "event: item_update" in sse_res.text
    assert "event: done" in sse_res.text

    # 4. Rollback by JobItem and verify before_xml is sent back
    rb_res = await client.post(
        f"/api/jobs/{live_job_id}/items/{online_item['id']}/rollback",
        headers=headers,
    )
    assert rb_res.status_code == 200
    assert rb_res.json()["status"] == "rolled_back"
    assert len(set_calls) == 2
    assert "Perfil+Antigo" in set_calls[1] or "Perfil%20Antigo" in set_calls[1]

    after_rb = (await client.get(f"/api/jobs/{live_job_id}", headers=headers)).json()
    rb_item = next(i for i in after_rb["items"] if i["id"] == online_item["id"])
    assert rb_item["status"] == "rolled_back"
    assert rb_item["can_rollback"] is False

    # 5. Rollback endpoint by snapshot_id also works cleanly
    rb_snap = await client.post(f"/api/snapshots/{snap.id}/rollback", headers=headers)
    assert rb_snap.status_code == 200
    assert rb_snap.json()["snapshot_id"] == snap.id

    # 6. Audit logs endpoint filters cleanly and never leaks passwords
    audit_res = await client.get(
        f"/api/audit-logs?action=snapshot.rollback&firewall_id={fw_online['id']}",
        headers=headers,
    )
    assert audit_res.status_code == 200
    audit_items = audit_res.json()
    assert len(audit_items) == 2
    assert audit_items[0]["resource_type"] == "snapshot"
    assert audit_items[0]["firewall_id"] == fw_online["id"]
    serialized = json.dumps(audit_items)
    assert "OnlinePassword!1" not in serialized
