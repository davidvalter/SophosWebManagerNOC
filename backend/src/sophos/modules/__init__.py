"""Sophos domain modules (`access-profiles`, `users`, `hosts`, `firewall-rules`)."""

from src.jobs.handlers import module_handler_registry
from src.sophos.modules.access_profiles import AccessProfilesHandler
from src.sophos.modules.firewall_rules import FirewallRulesHandler
from src.sophos.modules.hosts import HostsHandler
from src.sophos.modules.router import InspectResponse, router
from src.sophos.modules.users import UsersHandler


def register_module_handlers() -> None:
    """Register all four Phase 3 Sophos handlers in the batch job registry."""
    access_handler = AccessProfilesHandler()
    users_handler = UsersHandler()
    hosts_handler = HostsHandler()
    rules_handler = FirewallRulesHandler()

    for alias in ("access-profiles", "access_profiles"):
        module_handler_registry.register(alias, access_handler)
    module_handler_registry.register("users", users_handler)
    module_handler_registry.register("hosts", hosts_handler)
    for alias in ("firewall-rules", "firewall_rules"):
        module_handler_registry.register(alias, rules_handler)


register_module_handlers()

__all__ = [
    "AccessProfilesHandler",
    "FirewallRulesHandler",
    "HostsHandler",
    "InspectResponse",
    "UsersHandler",
    "register_module_handlers",
    "router",
]
