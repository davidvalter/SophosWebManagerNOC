"""Async Sophos XG/XGS XML API client with multi-IP failover and SFOS version probing."""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass
from xml.etree import ElementTree as ET

import httpx

from src.models import ConnectivityStatus
from src.security.masking import mask_log_message, mask_xml_secrets
from src.sophos.adapters import (
    DEFAULT_FALLBACK_API_VERSION,
    PROBE_CANDIDATE_API_VERSIONS,
    VersionAdapterRegistry,
    adapter_registry,
)
from src.sophos.xml_utils import (
    ApiStatusResult,
    XMLParseError,
    escape_xml_text,
    extract_api_status,
    parse_xml,
    serialize_xml,
)

logger = logging.getLogger("sophos_manager.sophos_client")

_WEBADMIN_SFOS_RE = re.compile(
    r"(?:SFOS|Sophos Firewall)[^0-9]{0,6}([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class SophosResponse:
    """Normalized result of a single XML API call to a Sophos firewall."""

    ok: bool
    connectivity_status: ConnectivityStatus
    api_version_echo: str | None
    response_code: str | None
    message: str | None
    raw_xml: str
    root: ET.Element | None = None
    auth_status: str = "n/a"


@dataclass(frozen=True, slots=True)
class ProbeResult:
    """Outcome of full multi-IP connectivity + SFOS version probe."""

    connectivity_status: ConnectivityStatus
    active_ip: str | None
    api_version: str | None
    sfos_version: str | None
    source: str
    last_error: str | None
    response_code: str | None = None


def _deduplicate_candidates(
    candidate_ips: Sequence[str],
    preferred_ip: str | None = None,
) -> list[str]:
    ordered: list[str] = []
    seen: set[str] = set()
    if preferred_ip:
        cleaned_pref = preferred_ip.strip()
        if cleaned_pref and cleaned_pref in candidate_ips:
            ordered.append(cleaned_pref)
            seen.add(cleaned_pref)
    for raw in candidate_ips:
        cleaned = raw.strip()
        if cleaned and cleaned not in seen:
            ordered.append(cleaned)
            seen.add(cleaned)
    return ordered


def _classify_status(
    status: ApiStatusResult,
    *,
    is_set_request: bool = False,
) -> tuple[bool, ConnectivityStatus, str | None]:
    code = status["code"]
    message = status["message"]
    auth_status = status["auth_status"]

    if auth_status == "fail":
        return (
            False,
            ConnectivityStatus.AUTH_FAIL,
            message or "Falha de autenticacao na XML API.",
        )

    if code == "534":
        return (
            False,
            ConnectivityStatus.IP_BLOCKED,
            message or "IP de origem bloqueado pela allowlist da API (534).",
        )

    if code == "532":
        return (
            False,
            ConnectivityStatus.API_OFF,
            message or "XML API desabilitada no firewall (532).",
        )

    if code == "529":
        return (
            False,
            ConnectivityStatus.API_ERROR,
            message or "API indisponivel / modulo ou versao nao reconhecidos (529).",
        )

    if code == "SET_NOT_PROCESSED":
        return (
            False,
            ConnectivityStatus.ONLINE,
            message or "SET_NOT_PROCESSED: autenticou mas <Set> nao foi processado.",
        )

    if code in ("200", "526"):
        return True, ConnectivityStatus.ONLINE, message

    if is_set_request:
        return (
            False,
            ConnectivityStatus.ONLINE if auth_status == "ok" else ConnectivityStatus.API_ERROR,
            message or f"Falha na operacao XML ({code or 'N/D'}).",
        )

    if auth_status == "ok" and code is None:
        return True, ConnectivityStatus.ONLINE, message

    if code is not None:
        return (
            False,
            ConnectivityStatus.API_ERROR,
            message or f"Erro retornado pela XML API ({code}).",
        )

    return (
        False,
        ConnectivityStatus.API_ERROR,
        message or "Resposta XML inesperada sem codigo de status.",
    )


class SophosXMLClient:
    """Async client for Sophos XG/XGS XML API (`port 7777` self-signed TLS)."""

    def __init__(
        self,
        *,
        timeout: float = 15.0,
        connect_timeout: float = 5.0,
        verify_ssl: bool = False,
        registry: VersionAdapterRegistry | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._timeout = max(1.0, timeout)
        self._connect_timeout = max(0.5, connect_timeout)
        self._verify_ssl = verify_ssl
        self._registry = registry or adapter_registry
        self._external_client = http_client

    async def is_port_reachable(self, host: str, port: int) -> bool:
        """Check TCP connectivity to `host:port` using async socket connect."""
        writer: asyncio.StreamWriter | None = None
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self._connect_timeout,
            )
            return True
        except (OSError, TimeoutError):
            return False
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

    async def resolve_active_ip(
        self,
        candidate_ips: Sequence[str],
        port: int,
        *,
        preferred_ip: str | None = None,
    ) -> str | None:
        """Return the first TCP-reachable IP/hostname from `candidate_ips`."""
        for host in _deduplicate_candidates(candidate_ips, preferred_ip=preferred_ip):
            if await self.is_port_reachable(host, port):
                return host
        return None

    @staticmethod
    def build_request_xml(
        *,
        api_version: str,
        username: str,
        password: str,
        body_xml: str,
    ) -> str:
        """Wrap an operation body in a Sophos `<Request>` envelope with escaped credentials."""
        safe_ver = escape_xml_text(api_version.strip() or DEFAULT_FALLBACK_API_VERSION)
        safe_user = escape_xml_text(username)
        safe_pass = escape_xml_text(password)
        return (
            f'<Request APIVersion="{safe_ver}">'
            f"<Login><Username>{safe_user}</Username><Password>{safe_pass}</Password></Login>"
            f"{body_xml}"
            "</Request>"
        )

    async def _post_reqxml(
        self,
        host: str,
        port: int,
        reqxml: str,
    ) -> str:
        url = f"https://{host}:{port}/webconsole/APIController"
        if self._external_client is not None:
            response = await self._external_client.post(
                url,
                data={"reqxml": reqxml},
                timeout=self._timeout,
            )
            response.raise_for_status()
            return response.text

        async with httpx.AsyncClient(
            verify=self._verify_ssl,
            timeout=self._timeout,
        ) as client:
            response = await client.post(url, data={"reqxml": reqxml})
            response.raise_for_status()
            return response.text

    async def _get_webadmin_html(self, host: str, port: int) -> str | None:
        url = f"https://{host}:{port}/"
        try:
            if self._external_client is not None:
                response = await self._external_client.get(
                    url,
                    follow_redirects=True,
                    timeout=self._timeout,
                )
            else:
                async with httpx.AsyncClient(
                    verify=self._verify_ssl,
                    timeout=self._timeout,
                    follow_redirects=True,
                ) as client:
                    response = await client.get(url)
            if response.status_code in (200, 301, 302, 303, 307, 404):
                return response.text
        except httpx.HTTPError:
            return None
        return None

    async def send_xml(
        self,
        *,
        host: str,
        port: int,
        username: str,
        password: str,
        body_xml: str,
        api_version: str = DEFAULT_FALLBACK_API_VERSION,
        is_set_request: bool = False,
    ) -> SophosResponse:
        """Send an XML API request and parse its status safely."""
        reqxml = self.build_request_xml(
            api_version=api_version,
            username=username,
            password=password,
            body_xml=body_xml,
        )
        try:
            raw_xml = await self._post_reqxml(host, port, reqxml)
        except httpx.TimeoutException as exc:
            return SophosResponse(
                ok=False,
                connectivity_status=ConnectivityStatus.OFFLINE,
                api_version_echo=None,
                response_code=None,
                message=f"Timeout de conexao/HTTP com {host}:{port}: {exc}",
                raw_xml="",
            )
        except httpx.HTTPError as exc:
            return SophosResponse(
                ok=False,
                connectivity_status=ConnectivityStatus.OFFLINE,
                api_version_echo=None,
                response_code=None,
                message=mask_log_message(f"Erro HTTP ao conectar em {host}:{port}: {exc}"),
                raw_xml="",
            )

        status_info = extract_api_status(raw_xml, is_set_request=is_set_request)
        ok, conn_status, msg = _classify_status(status_info, is_set_request=is_set_request)

        parsed_root: ET.Element | None = None
        if raw_xml.strip():
            try:
                parsed_root = parse_xml(raw_xml)
            except XMLParseError as exc:
                logger.warning(
                    "Invalid XML response from %s:%s: %s",
                    host,
                    port,
                    mask_xml_secrets(str(exc)),
                )

        return SophosResponse(
            ok=ok,
            connectivity_status=conn_status,
            api_version_echo=status_info["api_version_echo"],
            response_code=status_info["code"],
            message=msg,
            raw_xml=raw_xml,
            root=parsed_root,
            auth_status=status_info["auth_status"],
        )

    async def probe_firewall(
        self,
        *,
        candidate_ips: Sequence[str],
        port: int,
        username: str,
        password: str,
        known_api_version: str | None = None,
        preferred_ip: str | None = None,
        check_tcp_reachability: bool = True,
    ) -> ProbeResult:
        """Resolve active IP, detect `APIVersion` (19.x-22.x), and classify connectivity."""
        ordered_ips = _deduplicate_candidates(candidate_ips, preferred_ip=preferred_ip)
        if not ordered_ips:
            return ProbeResult(
                connectivity_status=ConnectivityStatus.OFFLINE,
                active_ip=None,
                api_version=None,
                sfos_version=None,
                source="none",
                last_error="Nenhum IP candidato configurado.",
            )

        active_ip: str | None
        if check_tcp_reachability:
            active_ip = await self.resolve_active_ip(
                ordered_ips,
                port,
                preferred_ip=preferred_ip,
            )
            if active_ip is None:
                return ProbeResult(
                    connectivity_status=ConnectivityStatus.OFFLINE,
                    active_ip=None,
                    api_version=None,
                    sfos_version=None,
                    source="tcp",
                    last_error=f"Inacessivel na porta {port} em todos os IPs candidatos.",
                )
        else:
            active_ip = ordered_ips[0]

        probe_body = '<Set operation="add"><ZZZVersaoProbe/></Set>'
        initial_ver = (known_api_version or "").strip() or DEFAULT_FALLBACK_API_VERSION

        # Sonda A — direct echo check using known/fallback APIVersion
        sonda_a = await self.send_xml(
            host=active_ip,
            port=port,
            username=username,
            password=password,
            body_xml=probe_body,
            api_version=initial_ver,
            is_set_request=False,
        )

        if sonda_a.connectivity_status == ConnectivityStatus.OFFLINE:
            return ProbeResult(
                connectivity_status=ConnectivityStatus.OFFLINE,
                active_ip=None,
                api_version=None,
                sfos_version=None,
                source="sonda-a",
                last_error=sonda_a.message,
            )

        echoed_version = sonda_a.api_version_echo
        source = "sonda-set" if echoed_version else "none"
        saw_532 = sonda_a.response_code == "532"
        saw_534 = sonda_a.response_code == "534"
        auth_ok = sonda_a.auth_status == "ok"
        final_status = sonda_a.connectivity_status
        final_code = sonda_a.response_code
        final_error = sonda_a.message

        # Sonda B — iterate candidate APIVersions (19.x–22.x) when Sonda A has no echo
        if not echoed_version and sonda_a.auth_status != "fail":
            for candidate_ver in PROBE_CANDIDATE_API_VERSIONS:
                if candidate_ver == initial_ver:
                    continue
                sonda_b = await self.send_xml(
                    host=active_ip,
                    port=port,
                    username=username,
                    password=password,
                    body_xml=probe_body,
                    api_version=candidate_ver,
                    is_set_request=False,
                )
                if sonda_b.response_code == "532":
                    saw_532 = True
                if sonda_b.response_code == "534":
                    saw_534 = True
                if sonda_b.auth_status == "ok":
                    auth_ok = True
                if sonda_b.api_version_echo:
                    echoed_version = sonda_b.api_version_echo
                    source = "sonda-versions"
                    final_status = sonda_b.connectivity_status
                    final_code = sonda_b.response_code
                    final_error = sonda_b.message
                    break
                if sonda_b.auth_status == "fail":
                    final_status = ConnectivityStatus.AUTH_FAIL
                    final_code = sonda_b.response_code
                    final_error = sonda_b.message
                    break

        if saw_534 and final_status not in (
            ConnectivityStatus.ONLINE,
            ConnectivityStatus.AUTH_FAIL,
        ):
            final_status = ConnectivityStatus.IP_BLOCKED
            final_code = "534"
            final_error = final_error or "IP da VM bloqueado pela allowlist da API (534)."
        elif saw_532 and final_status not in (
            ConnectivityStatus.ONLINE,
            ConnectivityStatus.AUTH_FAIL,
            ConnectivityStatus.IP_BLOCKED,
        ):
            final_status = ConnectivityStatus.API_OFF
            final_code = "532"
            final_error = final_error or "XML API desabilitada no webadmin (532)."

        # Sonda C — webadmin HTML fallback (best-effort) when APIVersion was not echoed
        html_sfos: str | None = None
        if not echoed_version:
            html_body = await self._get_webadmin_html(active_ip, port)
            if html_body:
                match = _WEBADMIN_SFOS_RE.search(html_body)
                if match:
                    html_sfos = f"SFOS {match.group(1)}"
                    source = "pagina-web"

        # If Sonda A/B got Authentication Successful (even on nonexistent ZZZVersaoProbe 529/500),
        # the API is ONLINE and authenticated!
        if auth_ok:
            final_status = ConnectivityStatus.ONLINE
            final_error = None

        if echoed_version and final_status == ConnectivityStatus.ONLINE:
            final_error = None

        sfos_version = html_sfos or self._registry.map_api_version_to_sfos(echoed_version)
        return ProbeResult(
            connectivity_status=final_status,
            active_ip=active_ip,
            api_version=echoed_version,
            sfos_version=sfos_version,
            source=source,
            last_error=final_error,
            response_code=final_code,
        )

    async def get_entities(
        self,
        *,
        host: str,
        port: int,
        username: str,
        password: str,
        entity_tag: str,
        api_version: str = DEFAULT_FALLBACK_API_VERSION,
        filter_xml: str = "",
    ) -> SophosResponse:
        """Execute a `<Get>` query for a Sophos XML entity tag."""
        inner = f"<{entity_tag}>{filter_xml}</{entity_tag}>" if filter_xml else f"<{entity_tag}/>"
        return await self.send_xml(
            host=host,
            port=port,
            username=username,
            password=password,
            body_xml=f"<Get>{inner}</Get>",
            api_version=api_version,
            is_set_request=False,
        )

    async def set_entity(
        self,
        *,
        host: str,
        port: int,
        username: str,
        password: str,
        module: str,
        entity_xml: str,
        operation: str = "update",
        api_version: str = DEFAULT_FALLBACK_API_VERSION,
        sfos_version: str | None = None,
    ) -> SophosResponse:
        """Sanitize an XML entity via its SFOS adapter and execute `<Set operation='...'>`."""
        adapter = self._registry.get_adapter(
            api_version=api_version,
            sfos_version=sfos_version,
        )
        sanitized_xml = adapter.sanitize_set_entity(module, entity_xml)
        safe_op = escape_xml_text(operation)
        return await self.send_xml(
            host=host,
            port=port,
            username=username,
            password=password,
            body_xml=f'<Set operation="{safe_op}">{sanitized_xml}</Set>',
            api_version=api_version,
            is_set_request=True,
        )

    async def remove_entity(
        self,
        *,
        host: str,
        port: int,
        username: str,
        password: str,
        entity_xml: str,
        api_version: str = DEFAULT_FALLBACK_API_VERSION,
    ) -> SophosResponse:
        """Execute `<Remove>` for rollback of newly created entities."""
        parsed = parse_xml(entity_xml)
        clean_xml = serialize_xml(parsed)
        return await self.send_xml(
            host=host,
            port=port,
            username=username,
            password=password,
            body_xml=f"<Remove>{clean_xml}</Remove>",
            api_version=api_version,
            is_set_request=False,
        )
