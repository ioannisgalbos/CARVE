"""Cisco ASA platform namespace.

Registers all Tier-1 declarative specs (specs/) and Tier-2 specialized plugins
(plugins/) into the CARVE plugin registry.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any

from carve.generic.engine import SpecDrivenPlugin
from carve.generic.spec import Tier1Spec, load_specs_from_dir
from carve.platforms.cisco_asa.plugins import register_tier2_plugins

PLATFORM = "cisco_asa"
NETMIKO_DEVICE_TYPE = "cisco_asa"
FILESYSTEM = "disk0:"
SPECS_DIR = Path(__file__).parent / "specs"

# Declared ASA dependency chains (README section 3.4).
SECTION_DEPENDENCIES: dict[str, tuple[str, ...]] = {
    "hostname": (),
    "username": (),
    "banner": (),
    "clock": (),
    "threat-detection": (),
    "interface": (),
    "object": (),
    "object-group": ("object",),
    "ldap": (),
    "aaa-server": ("ldap", "interface"),
    "aaa": ("aaa-server",),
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
    "icmp": ("interface",),
    "mtu": ("interface",),
    "dhcpd": ("interface",),
    "dhcprelay": ("interface",),
    "sysopt": ("interface",),
    "fragment": ("interface",),
}


def load_builtin_specs() -> list[Tier1Spec]:
    """Load all built-in Cisco ASA Tier-1 YAML specs."""
    return load_specs_from_dir(SPECS_DIR)


def register(
    registry: Any,
    custom_spec_dirs: Iterable[str | Path] | None = None,
) -> None:
    """Register all Cisco ASA Tier-1 specs, Tier-2 plugins, and optional user spec dirs."""
    for spec in load_builtin_specs():
        registry.register(SpecDrivenPlugin(spec))
    register_tier2_plugins(registry)
    for extra_dir in custom_spec_dirs or ():
        for spec in load_specs_from_dir(extra_dir):
            registry.unregister(spec.platform, spec.section)
            registry.register(SpecDrivenPlugin(spec))
