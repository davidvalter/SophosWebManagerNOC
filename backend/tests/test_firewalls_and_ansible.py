"""Unit tests for firewall inventory CRUD, vault credential protection, probe, and import."""

from __future__ import annotations

from httpx import AsyncClient
from src.ansible_bridge.importer import parse_ansible_inventory
from src.firewalls.router import get_sophos_client
from src.models import ConnectivityStatus, Operator
from src.sophos.client import ProbeResult, SophosXMLClient

from tests.conftest import InMemoryAsyncSession


def test_parse_ansible_inventory_loads_all_34_hosts() -> None:
    entries = parse_ansible_inventory()
    assert len(entries) == 34

    by_name = {entry.name: entry for entry in entries}
    assert by_name["hobl2"].group_name == "fw_sfos_22"
    assert len(by_name["hobl2"].candidate_ips) == 4
    assert by_name["hobl2"].api_port == 7777
    assert by_name["hobl2"].api_version == "2200.1"
    assert by_name["dayhorc_ctb"].group_name == "fw_sfos_20"
    assert by_name["dayhorc_ctb"].api_version == "2000.2"


async def _login_token(client: AsyncClient, username: str, password: str) -> str:
    res = await client.post("/api/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200
    return str(res.json()["access_token"])


async def test_import_ansible_and_crud_never_expose_credentials(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    seeded_admin: Operator,
) -> None:
    token = await _login_token(client, "admin", "AdminSecret!123")
    headers = {"Authorization": f"Bearer {token}"}

    import_res = await client.post("/api/firewalls/import-ansible", headers=headers)
    assert import_res.status_code == 200
    body = import_res.json()
    assert body["imported_count"] == 34
    assert body["updated_count"] == 0
    assert body["skipped_count"] == 0
    assert all(fw["has_credentials"] is False for fw in body["firewalls"])

    reimport_res = await client.post("/api/firewalls/import-ansible", headers=headers)
    assert reimport_res.status_code == 200
    assert reimport_res.json()["imported_count"] == 0
    assert reimport_res.json()["skipped_count"] == 34

    create_res = await client.post(
        "/api/firewalls",
        headers=headers,
        json={
            "name": "fw-lab-01",
            "candidate_ips": ["192.168.10.1", "192.168.20.1"],
            "api_port": 7777,
            "username": "vault-user",
            "password": "VaultSecretPassword!9",
        },
    )
    assert create_res.status_code == 201
    created = create_res.json()
    assert created["has_credentials"] is True
    assert "VaultSecretPassword!9" not in create_res.text
    assert "vault-user" not in create_res.text

    stored_cred = next(
        c for c in fake_db.credentials if c.firewall_id == created["id"]
    )
    assert "VaultSecretPassword!9" not in stored_cred.encrypted_password
    assert "vault-user" not in stored_cred.encrypted_username

    patch_res = await client.patch(
        f"/api/firewalls/{created['id']}",
        headers=headers,
        json={"password": "RotatedSecret!88"},
    )
    assert patch_res.status_code == 200
    assert "RotatedSecret!88" not in patch_res.text
    assert "RotatedSecret!88" not in stored_cred.encrypted_password

    del_res = await client.delete(f"/api/firewalls/{created['id']}", headers=headers)
    assert del_res.status_code == 204


async def test_probe_requires_credentials_and_maps_ip_bloqueado(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    seeded_admin: Operator,
) -> None:
    token = await _login_token(client, "admin", "AdminSecret!123")
    headers = {"Authorization": f"Bearer {token}"}

    # Import 34 hosts without credentials
    await client.post("/api/firewalls/import-ansible", headers=headers)
    list_res = await client.get("/api/firewalls", headers=headers)
    first_fw = list_res.json()[0]

    # Single-host probe without credentials must fail with 400 (Decision A2)
    missing_res = await client.post(
        f"/api/firewalls/{first_fw['id']}/probe",
        headers=headers,
    )
    assert missing_res.status_code == 400

    # Create two firewalls with credentials for batch probe
    fw_ok = (
        await client.post(
            "/api/firewalls",
            headers=headers,
            json={
                "name": "fw-probe-ok",
                "candidate_ips": ["10.10.0.1"],
                "api_port": 7777,
                "username": "u1",
                "password": "p1",
            },
        )
    ).json()
    fw_blocked = (
        await client.post(
            "/api/firewalls",
            headers=headers,
            json={
                "name": "fw-probe-534",
                "candidate_ips": ["10.10.0.2"],
                "api_port": 7777,
                "username": "u2",
                "password": "p2",
            },
        )
    ).json()

    class _FakeProbeClient(SophosXMLClient):
        async def probe_firewall(self, **kwargs: object) -> ProbeResult:
            ips = kwargs["candidate_ips"]
            if ips == ["10.10.0.1"]:
                return ProbeResult(
                    connectivity_status=ConnectivityStatus.ONLINE,
                    active_ip="10.10.0.1",
                    api_version="2200.1",
                    sfos_version="SFOS 22.0",
                    source="sonda-set",
                    last_error=None,
                )
            return ProbeResult(
                connectivity_status=ConnectivityStatus.IP_BLOCKED,
                active_ip="10.10.0.2",
                api_version="2100.1",
                sfos_version="SFOS 21.0",
                source="sonda-set",
                last_error="IP bloqueado (534)",
                response_code="534",
            )

    app = client._transport.app  # type: ignore[attr-defined]
    app.dependency_overrides[get_sophos_client] = lambda: _FakeProbeClient()

    batch_res = await client.post(
        "/api/firewalls/probe",
        headers=headers,
        json={"firewall_ids": [first_fw["id"], fw_ok["id"], fw_blocked["id"]]},
    )
    assert batch_res.status_code == 200
    results = {item["firewall_id"]: item for item in batch_res.json()["results"]}
    assert results[first_fw["id"]]["connectivity_status"] == "UNKNOWN"
    assert results[fw_ok["id"]]["connectivity_status"] == "ONLINE"
    assert results[fw_ok["id"]]["api_version"] == "2200.1"
    assert results[fw_blocked["id"]]["connectivity_status"] == "IP_BLOQUEADO"
