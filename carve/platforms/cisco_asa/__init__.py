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
from carve.platforms.cisco_asa.raw import build_asa_raw_profile
from carve.raw.plugin import RawCliPlugin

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
    "bfd": (),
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
    "ipv6-route": ("interface",),
    "priority-queue": ("interface",),
    "icmp": ("interface",),
    "mtu": ("interface",),
    "dhcpd": ("interface",),
    "dhcprelay": ("interface",),
    "sysopt": ("interface",),
    "fragment": ("interface",),
    "crypto-ikev1": ("interface",),
    "crypto-ikev2": ("interface",),
    "crypto-ipsec": (),
    "crypto-map": (
        "interface",
        "access-list",
        "crypto-ipsec",
        "crypto-ikev1",
        "crypto-ikev2",
        "tunnel-group",
    ),
    "prefix-list": (),
    "route-map": ("prefix-list", "access-list"),
    "router-ospf": ("interface", "route-map", "prefix-list"),
    "router-eigrp": ("interface", "route-map", "prefix-list"),
    "router-bgp": ("interface", "route-map", "prefix-list", "bfd"),
    "multicast-routing": ("interface", "access-list"),
    "device-mode": (),
    "lacp": (),
    "vxlan": ("interface",),
    "cluster": ("interface", "vxlan"),
    "multi-context": ("interface",),
}


def load_builtin_specs() -> list[Tier1Spec]:
    """Load all built-in Cisco ASA Tier-1 YAML specs."""
    return load_specs_from_dir(SPECS_DIR)


def register(
    registry: Any,
    custom_spec_dirs: Iterable[str | Path] | None = None,
) -> None:
    """Register Cisco ASA Tier-0 raw base layer, Tier-1 specs, Tier-2 plugins, and custom specs."""
    loaded_specs: dict[str, Tier1Spec] = {}
    for spec in load_builtin_specs():
        loaded_specs[spec.section] = spec
        registry.register(SpecDrivenPlugin(spec))
    register_tier2_plugins(registry)
    for extra_dir in custom_spec_dirs or ():
        for spec in load_specs_from_dir(extra_dir):
            loaded_specs[spec.section] = spec
            registry.unregister(spec.platform, spec.section)
            registry.register(SpecDrivenPlugin(spec))
    registry.register(RawCliPlugin(build_asa_raw_profile(loaded_specs.values())))
