"""Cisco ASA Tier-2 specialized plugins."""

from __future__ import annotations

from typing import Any

from carve.platforms.cisco_asa.plugins.access_list import AccessGroupPlugin, AccessListPlugin
from carve.platforms.cisco_asa.plugins.banner import BannerPlugin
from carve.platforms.cisco_asa.plugins.bfd import BfdPlugin
from carve.platforms.cisco_asa.plugins.boot_image import BootImagePlugin
from carve.platforms.cisco_asa.plugins.cluster import ClusterPlugin
from carve.platforms.cisco_asa.plugins.crypto_ike import CryptoIkev1Plugin, CryptoIkev2Plugin
from carve.platforms.cisco_asa.plugins.crypto_ipsec import CryptoIpsecPlugin
from carve.platforms.cisco_asa.plugins.crypto_map import CryptoMapPlugin
from carve.platforms.cisco_asa.plugins.crypto_pki import CryptoPkiPlugin
from carve.platforms.cisco_asa.plugins.dap import DapPlugin
from carve.platforms.cisco_asa.plugins.device_mode import DeviceModePlugin
from carve.platforms.cisco_asa.plugins.failover import FailoverPlugin
from carve.platforms.cisco_asa.plugins.group_policy import GroupPolicyPlugin
from carve.platforms.cisco_asa.plugins.interface import InterfacePlugin
from carve.platforms.cisco_asa.plugins.logging import LoggingPlugin
from carve.platforms.cisco_asa.plugins.multi_context import MultiContextPlugin
from carve.platforms.cisco_asa.plugins.multicast_routing import MulticastRoutingPlugin
from carve.platforms.cisco_asa.plugins.nat import NatPlugin
from carve.platforms.cisco_asa.plugins.policy_map import PolicyMapPlugin
from carve.platforms.cisco_asa.plugins.router_bgp import RouterBgpPlugin
from carve.platforms.cisco_asa.plugins.router_eigrp import RouterEigrpPlugin
from carve.platforms.cisco_asa.plugins.router_ospf import RouterOspfPlugin
from carve.platforms.cisco_asa.plugins.tunnel_group import TunnelGroupPlugin
from carve.platforms.cisco_asa.plugins.username import UsernamePlugin
from carve.platforms.cisco_asa.plugins.vxlan import VxlanPlugin
from carve.platforms.cisco_asa.plugins.webvpn import WebvpnPlugin

TIER2_PLUGIN_CLASSES = (
    InterfacePlugin,
    AccessListPlugin,
    AccessGroupPlugin,
    NatPlugin,
    PolicyMapPlugin,
    GroupPolicyPlugin,
    TunnelGroupPlugin,
    DapPlugin,
    WebvpnPlugin,
    CryptoPkiPlugin,
    CryptoIkev1Plugin,
    CryptoIkev2Plugin,
    CryptoIpsecPlugin,
    CryptoMapPlugin,
    RouterOspfPlugin,
    RouterEigrpPlugin,
    RouterBgpPlugin,
    MulticastRoutingPlugin,
    BfdPlugin,
    FailoverPlugin,
    ClusterPlugin,
    DeviceModePlugin,
    MultiContextPlugin,
    VxlanPlugin,
    BootImagePlugin,
    UsernamePlugin,
    BannerPlugin,
    LoggingPlugin,
)


def register_tier2_plugins(registry: Any) -> None:
    """Register all built-in Cisco ASA Tier-2 specialized plugins."""
    for plugin_cls in TIER2_PLUGIN_CLASSES:
        registry.register(plugin_cls())


__all__ = [
    "AccessGroupPlugin",
    "AccessListPlugin",
    "BannerPlugin",
    "BfdPlugin",
    "BootImagePlugin",
    "ClusterPlugin",
    "DeviceModePlugin",
    "CryptoIkev1Plugin",
    "CryptoIkev2Plugin",
    "CryptoIpsecPlugin",
    "CryptoMapPlugin",
    "CryptoPkiPlugin",
    "DapPlugin",
    "FailoverPlugin",
    "GroupPolicyPlugin",
    "InterfacePlugin",
    "LoggingPlugin",
    "MultiContextPlugin",
    "MulticastRoutingPlugin",
    "NatPlugin",
    "PolicyMapPlugin",
    "RouterBgpPlugin",
    "RouterEigrpPlugin",
    "RouterOspfPlugin",
    "TIER2_PLUGIN_CLASSES",
    "TunnelGroupPlugin",
    "UsernamePlugin",
    "VxlanPlugin",
    "WebvpnPlugin",
    "register_tier2_plugins",
]
