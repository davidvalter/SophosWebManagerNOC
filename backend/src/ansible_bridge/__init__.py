"""Bridge utilities to import Sophos inventory from Ansible YAML files."""

from __future__ import annotations

from typing import Any

__all__ = [
    "AnsibleFirewallEntry",
    "ImportSummary",
    "import_firewalls_from_inventory",
    "parse_ansible_inventory",
]


def __getattr__(name: str) -> Any:
    if name in __all__:
        from src.ansible_bridge import importer

        return getattr(importer, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
