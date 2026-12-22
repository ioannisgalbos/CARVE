"""Cisco ASA platform namespace.

Milestone 2 adds Tier-1 declarative specs (``specs/``) and Milestone 3 adds
Tier-2 specialized plugins (``plugins/``). Both register here.
"""

from __future__ import annotations

from typing import Any

PLATFORM = "cisco_asa"
NETMIKO_DEVICE_TYPE = "cisco_asa"
FILESYSTEM = "disk0:"

# Declared ASA dependency chains (README section 3.4). Used by later milestones to
# cross-check spec/plugin ``depends_on`` declarations.
SECTION_DEPENDENCIES: dict[str, tuple[str, ...]] = {
    "interface": (),
    "object": (),
    "object-group": ("object",),
    "ldap": (),
    "aaa-server": ("ldap", "interface"),
    "access-list": ("object", "object-group"),
    "nat": ("object", "object-group", "interface"),
    "access-group": ("access-list", "interface"),
    "class-map": ("access-list",),
    "policy-map": ("class-map",),
    "service-policy": ("policy-map", "interface"),
    "group-policy": ("access-list",),
    "tunnel-group": ("group-policy", "aaa-server"),
    "dap": ("access-list", "group-policy", "tunnel-group"),
    "ntp": ("interface",),
    "ssh": ("interface",),
    "http": ("interface",),
    "logging": ("interface",),
    "snmp": ("interface",),
    "dns": ("interface",),
    "route": ("interface",),
}


def register(registry: Any) -> None:
    """Register all ASA section plugins/specs with the registry."""
    # Milestone 2: Tier-1 spec-driven GenericSectionPlugin instances.
    # Milestone 3: Tier-2 specialized plugins.
    return None
