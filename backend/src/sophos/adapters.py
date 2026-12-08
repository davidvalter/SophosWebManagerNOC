"""SFOS version registry and XML payload adapters for SFOS 19.x through 22.x."""

from __future__ import annotations

from dataclasses import dataclass
from xml.etree import ElementTree as ET

from src.sophos.xml_utils import (
    parse_xml,
    serialize_xml,
    strip_readonly_user_fields,
    strip_transaction_id,
)

# Ordered newest-first so Version B probe resolves highest supported APIVersion first.
PROBE_CANDIDATE_API_VERSIONS: tuple[str, ...] = (
    "2205.1",
    "2200.1",
    "2105.1",
    "2100.1",
    "2005.1",
    "2000.2",
    "1905.1",
    "1900.1",
    "1800.1",
)

API_PREFIX_TO_SFOS: dict[str, str] = {
    "2205": "SFOS 22.5",
    "2200": "SFOS 22.0",
    "2105": "SFOS 21.5",
    "2100": "SFOS 21.0",
    "2005": "SFOS 20.5",
    "2000": "SFOS 20.0",
    "1905": "SFOS 19.5",
    "1900": "SFOS 19.0",
    "1850": "SFOS 18.5",
    "1800": "SFOS 18.0",
    "1750": "SFOS 17.5",
    "1702": "SFOS 17.x",
    "1700": "SFOS 17.0",
}

DEFAULT_FALLBACK_API_VERSION = "2200.1"


@dataclass(frozen=True, slots=True)
class SFOSVersionAdapter:
    """Version-specific SFOS XML API capabilities and payload sanitization rules."""

    family: str
    default_api_version: str
    strip_transaction_id: bool = True
    supports_zero_day_protection: bool = True
    supports_cloud_app_dashboard: bool = True
    supports_de_anonymization: bool = True
    supports_rule_zero_day: bool = True
    supports_rule_tls_inspection: bool = True
    supports_rule_sdwan: bool = True

    def unsupported_fields(self, module: str, payload: dict[str, object]) -> list[str]:
        """Return payload field names unsupported by this SFOS version family."""
        mod = module.strip().lower()
        unsupported: list[str] = []

        if mod in ("access-profiles", "access_profiles"):
            if not self.supports_de_anonymization and _has_field(
                payload, ("de_anonymization", "De-Anonymization")
            ):
                unsupported.append("de_anonymization")
            if not self.supports_cloud_app_dashboard and _has_field(
                payload, ("cloud_application_dashboard", "CloudApplicationDashboard")
            ):
                unsupported.append("cloud_application_dashboard")
            if not self.supports_zero_day_protection and _has_field(
                payload, ("zero_day_protection", "ZeroDayProtection")
            ):
                unsupported.append("zero_day_protection")

        elif mod in ("firewall-rules", "firewall_rules"):
            if not self.supports_rule_zero_day and _has_field(
                payload, ("zero_day_protection", "ZeroDayProtection")
            ):
                unsupported.append("zero_day_protection")
            if not self.supports_rule_tls_inspection and _has_field(
                payload, ("tls_inspection", "TLSInspection", "decrypt_https")
            ):
                unsupported.append("tls_inspection")
            if not self.supports_rule_sdwan and _has_field(
                payload, ("sdwan_profile", "SDWANProfile")
            ):
                unsupported.append("sdwan_profile")

        return unsupported

    def sanitize_set_entity(self, module: str, entity_xml: str) -> str:
        """Sanitize an entity XML fragment before wrapping inside `<Set>`."""
        root = parse_xml(entity_xml)
        return serialize_xml(self.sanitize_element(module, root))

    def sanitize_element(self, module: str, element: ET.Element) -> ET.Element:
        """Remove read-only tags and SFOS 20.x+ `transactionid` attributes as required."""
        normalized = module.strip().lower()
        if normalized in ("user", "users"):
            return strip_readonly_user_fields(element)
        if self.strip_transaction_id:
            strip_transaction_id(element)
        is_firewall_rule = normalized in ("firewall-rules", "firewall_rules", "firewallrule")
        for parent in element.iter():
            to_remove = [
                child
                for child in list(parent)
                if child.tag == "Status"
                and (not is_firewall_rule or "code" in child.attrib)
            ]
            for child in to_remove:
                parent.remove(child)
        return element


def _has_field(payload: dict[str, object], keys: tuple[str, ...]) -> bool:
    for key in keys:
        if key in payload and payload[key] is not None:
            return True
    for nested_key in ("permissions", "logs_reports", "policy", "security_features"):
        nested = payload.get(nested_key)
        if isinstance(nested, dict):
            for key in keys:
                if key in nested and nested[key] is not None:
                    return True
    return False


class VersionAdapterRegistry:
    """Registry resolving SFOS version adapters from `APIVersion` or `sfos_version`."""

    def __init__(self) -> None:
        self._adapters: dict[str, SFOSVersionAdapter] = {
            "19": SFOSVersionAdapter(
                family="19.x",
                default_api_version="1905.1",
                strip_transaction_id=True,
                supports_zero_day_protection=True,
                supports_cloud_app_dashboard=True,
                supports_de_anonymization=False,
                supports_rule_zero_day=False,
                supports_rule_tls_inspection=False,
                supports_rule_sdwan=False,
            ),
            "20": SFOSVersionAdapter(
                family="20.x",
                default_api_version="2000.2",
                strip_transaction_id=True,
                supports_zero_day_protection=True,
                supports_cloud_app_dashboard=True,
                supports_de_anonymization=True,
                supports_rule_zero_day=True,
                supports_rule_tls_inspection=False,
                supports_rule_sdwan=False,
            ),
            "21": SFOSVersionAdapter(
                family="21.x",
                default_api_version="2100.1",
                strip_transaction_id=True,
                supports_zero_day_protection=True,
                supports_cloud_app_dashboard=True,
                supports_de_anonymization=True,
                supports_rule_zero_day=True,
                supports_rule_tls_inspection=True,
                supports_rule_sdwan=True,
            ),
            "22": SFOSVersionAdapter(
                family="22.x",
                default_api_version="2200.1",
                strip_transaction_id=True,
                supports_zero_day_protection=True,
                supports_cloud_app_dashboard=True,
                supports_de_anonymization=True,
                supports_rule_zero_day=True,
                supports_rule_tls_inspection=True,
                supports_rule_sdwan=True,
            ),
        }

    @staticmethod
    def map_api_version_to_sfos(api_version: str | None) -> str | None:
        """Map Sophos XML `APIVersion` (e.g. `2000.2`) to a human-readable SFOS label."""
        if not api_version:
            return None
        prefix = api_version.strip().split(".", 1)[0]
        if prefix in API_PREFIX_TO_SFOS:
            return API_PREFIX_TO_SFOS[prefix]
        if len(prefix) >= 2 and prefix[:2].isdigit():
            return f"SFOS {int(prefix[:2])}.x"
        return f"geracao {api_version.strip()}"

    @staticmethod
    def extract_major_family(version_str: str | None) -> str | None:
        """Extract two-digit SFOS major generation (`19`, `20`, `21`, `22`)."""
        if not version_str:
            return None
        cleaned = version_str.strip()
        if cleaned.upper().startswith("SFOS"):
            cleaned = cleaned[4:].strip()
        digits = ""
        for ch in cleaned:
            if ch.isdigit():
                digits += ch
            elif digits:
                break
        if len(digits) >= 2:
            return digits[:2]
        return None

    def get_adapter(
        self,
        *,
        api_version: str | None = None,
        sfos_version: str | None = None,
    ) -> SFOSVersionAdapter:
        """Return the matching SFOSVersionAdapter, defaulting to latest SFOS 22.x."""
        major = self.extract_major_family(api_version) or self.extract_major_family(
            sfos_version
        )
        if major and major in self._adapters:
            return self._adapters[major]
        return self._adapters["22"]

    def list_families(self) -> list[str]:
        """Return registered SFOS major family identifiers."""
        return sorted(adapter.family for adapter in self._adapters.values())


adapter_registry = VersionAdapterRegistry()
