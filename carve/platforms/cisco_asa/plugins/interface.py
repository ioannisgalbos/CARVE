"""Tier-2 plugin for Cisco ASA physical, subinterface, VTI tunnel, and management interfaces.

Handles:
- Physical interfaces (GigabitEthernet, TenGigabitEthernet, Port-channel, Management)
- Subinterfaces (e.g., GigabitEthernet0/1.100 with 'vlan 100')
- Virtual Tunnel Interfaces (VTI, e.g., Tunnel1 with tunnel source/destination/mode/protection)
- nameif / security-level ordering (ASA requires nameif before security-level/IP)
- IPv4 (static, standby, DHCP) and IPv6 addresses
- Policy-based routing ('policy-route route-map')
- Per-interface OSPF, EIGRP, PIM, IGMP, and BFD tuning
- Shutdown state
- Management interface safety (CRITICAL/HIGH risk flags on modification/removal)
"""

from __future__ import annotations

import re
from typing import Any

from carve.core.confirmations import (
    GuardedOperation,
    check_confirmation,
    format_guarded_error,
)
from carve.core.errors import ConfigError
from carve.core.models import (
    Change,
    ChangeAction,
    ImportedSecret,
    RiskFlag,
    RiskSeverity,
    SectionApplyResult,
    SectionPlan,
    ValidationIssue,
)
from carve.core.plugin import PlanContext, ValidationContext
from carve.core.references import ExtractedReference, FieldReference, matches_ignore_pattern
from carve.generic.spec import parse_asa_version, version_in_range
from carve.platforms.cisco_asa.plugins._common import (
    AsaTier2Plugin,
    is_asa_masked,
    is_valid_ipv4,
    is_valid_ipv6_prefix,
    is_valid_netmask,
    mask_command,
    parse_indented_blocks,
    secrets_match,
    unpack_authoritative,
    validate_authoritative_mapping,
)
from carve.transport.session import SessionProtocol

NAMEIF_RE = re.compile(r"^[A-Za-z0-9._-]{1,48}$")
_TUNNEL_RE = re.compile(r"^tunnel\s*\d+$", re.IGNORECASE)
_EIGRP_HELLO_RE = re.compile(r"^hello-interval eigrp\s+(\d+)\s+(\d+)$")
_EIGRP_HOLD_RE = re.compile(r"^hold-time eigrp\s+(\d+)\s+(\d+)$")
_EIGRP_SPLIT_RE = re.compile(r"^(no\s+)?split-horizon eigrp\s+(\d+)$")
_EIGRP_SUMMARY_RE = re.compile(
    r"^summary-address eigrp\s+(\d+)\s+(\S+)\s+(\S+)(?:\s+(\d+))?$"
)
_EIGRP_AUTH_MODE_RE = re.compile(r"^authentication mode eigrp\s+(\d+)\s+(md5)$")
_EIGRP_AUTH_KEY_RE = re.compile(
    r"^authentication key eigrp\s+(\d+)\s+(\S+)\s+key-id\s+(\d+)$"
)
_BFD_INTERVAL_RE = re.compile(
    r"^bfd interval\s+(\d+)\s+min_rx\s+(\d+)\s+multiplier\s+(\d+)$"
)


def _is_mgmt_interface(name: str, cfg: dict[str, Any] | None = None) -> bool:
    if name.lower().startswith("management"):
        return True
    if cfg:
        if cfg.get("management_only"):
            return True
        nameif = (cfg.get("nameif") or "").lower()
        if nameif in {"management", "mgmt"}:
            return True
    return False


_CHANNEL_GROUP_RE = re.compile(r"^([1-9]|[1-3][0-9]|4[0-8])\s+mode\s+(active|passive|on)$")

_PORT_CHANNEL_LOAD_BALANCE_METHODS = (
    "dst-ip",
    "dst-ip-port",
    "dst-mac",
    "dst-port",
    "src-dst-ip",
    "src-dst-ip-port",
    "src-dst-mac",
    "src-dst-port",
    "src-ip",
    "src-ip-port",
    "src-mac",
    "src-port",
    "vlan-dst-ip",
    "vlan-dst-ip-port",
    "vlan-src-dst-ip",
    "vlan-src-dst-ip-port",
    "vlan-src-ip",
    "vlan-src-ip-port",
)


def _is_subinterface(name: str) -> bool:
    return "." in name


def _is_tunnel_interface(name: str) -> bool:
    return bool(_TUNNEL_RE.match(name.strip()))


def _is_bvi(name: str) -> bool:
    return name.lower().startswith("bvi")


def _is_port_channel(name: str) -> bool:
    return name.lower().startswith("port-channel")


def _is_deletable_logical(name: str) -> bool:
    return (
        _is_subinterface(name)
        or _is_tunnel_interface(name)
        or _is_bvi(name)
        or _is_port_channel(name)
    )


def _default_iface_state(name: str) -> dict[str, Any]:
    return {
        "name": name,
        "description": None,
        "vlan": None,
        "nameif": None,
        "security_level": None,
        "ip_address": None,
        "netmask": None,
        "standby_ip": None,
        "dhcp": False,
        "dhcp_setroute": False,
        "ipv6_addresses": [],
        "management_only": False,
        "shutdown": False,
        "bridge_group": None,
        "channel_group": None,
        "lacp_port_priority": None,
        "lacp_max_bundle": None,
        "port_channel_min_bundle": None,
        "port_channel_load_balance": None,
        "ospf_cost": None,
        "ospf_network": None,
        "ospf_hello_interval": None,
        "ospf_dead_interval": None,
        "ospf_priority": None,
        # VTI
        "tunnel_source_interface": None,
        "tunnel_destination": None,
        "tunnel_mode": None,
        "tunnel_protection_ipsec_profile": None,
        # PBR
        "policy_route_map": None,
        # EIGRP per-interface
        "eigrp_hello_interval": None,
        "eigrp_hold_time": None,
        "eigrp_split_horizon": None,
        "eigrp_summary_addresses": [],
        "eigrp_auth_mode": None,
        "eigrp_auth_key": None,
        # Multicast (PIM & IGMP) per-interface
        "pim_enabled": None,
        "pim_dr_priority": None,
        "pim_hello_interval": None,
        "pim_join_prune_interval": None,
        "pim_bsr_border": False,
        "pim_neighbor_filter": None,
        "igmp_enabled": None,
        "igmp_version": None,
        "igmp_query_interval": None,
        "igmp_query_max_response_time": None,
        "igmp_query_timeout": None,
        "igmp_limit": None,
        "igmp_access_group": None,
        "igmp_join_groups": [],
        "igmp_static_groups": [],
        # BFD per-interface
        "bfd_interval": None,
        "bfd_template": None,
        "bfd_echo": False,
    }


def parse_interfaces(output: str) -> dict[str, dict[str, Any]]:
    """Parse 'show running-config interface' into a dict keyed by interface name."""
    result: dict[str, dict[str, Any]] = {}
    for header, children in parse_indented_blocks(output, "interface "):
        name = header[len("interface ") :].strip()
        if not name or name.lower().startswith("vni"):
            continue
        state = _default_iface_state(name)
        for line in children:
            if line == "shutdown":
                state["shutdown"] = True
            elif line == "no shutdown":
                state["shutdown"] = False
            elif line == "management-only":
                state["management_only"] = True
            elif line.startswith("description "):
                state["description"] = line[len("description ") :].strip()
            elif line.startswith("vlan "):
                val = line[len("vlan ") :].strip()
                if val.isdigit():
                    state["vlan"] = int(val)
            elif line.startswith("nameif "):
                state["nameif"] = line[len("nameif ") :].strip()
            elif line == "no nameif":
                state["nameif"] = None
            elif line.startswith("security-level "):
                val = line[len("security-level ") :].strip()
                if val.isdigit():
                    state["security_level"] = int(val)
            elif line == "no security-level":
                state["security_level"] = None
            elif line.startswith("ip address dhcp"):
                state["dhcp"] = True
                state["dhcp_setroute"] = "setroute" in line.split()
                state["ip_address"] = None
                state["netmask"] = None
            elif line.startswith("ip address "):
                parts = line.split()
                if len(parts) >= 4:
                    state["ip_address"] = parts[2]
                    state["netmask"] = parts[3]
                    if len(parts) >= 6 and parts[4] == "standby":
                        state["standby_ip"] = parts[5]
            elif line == "no ip address":
                state["ip_address"] = None
                state["netmask"] = None
                state["dhcp"] = False
            elif line.startswith("ipv6 address "):
                addr = line[len("ipv6 address ") :].strip()
                if addr not in state["ipv6_addresses"]:
                    state["ipv6_addresses"].append(addr)
            elif line.startswith("bridge-group "):
                val = line[len("bridge-group ") :].strip()
                if val.isdigit():
                    state["bridge_group"] = int(val)
            elif line.startswith("channel-group "):
                state["channel_group"] = line[len("channel-group ") :].strip()
            elif line.startswith("lacp port-priority "):
                val = line[len("lacp port-priority ") :].strip()
                if val.isdigit():
                    state["lacp_port_priority"] = int(val)
            elif line.startswith("lacp max-bundle "):
                val = line[len("lacp max-bundle ") :].strip()
                if val.isdigit():
                    state["lacp_max_bundle"] = int(val)
            elif line.startswith("port-channel min-bundle "):
                val = line[len("port-channel min-bundle ") :].strip()
                if val.isdigit():
                    state["port_channel_min_bundle"] = int(val)
            elif line.startswith("port-channel load-balance "):
                state["port_channel_load_balance"] = line[
                    len("port-channel load-balance ") :
                ].strip()
            elif line.startswith("ospf cost "):
                val = line[len("ospf cost ") :].strip()
                if val.isdigit():
                    state["ospf_cost"] = int(val)
            elif line.startswith("ospf network "):
                state["ospf_network"] = line[len("ospf network ") :].strip()
            elif line.startswith("ospf hello-interval "):
                val = line[len("ospf hello-interval ") :].strip()
                if val.isdigit():
                    state["ospf_hello_interval"] = int(val)
            elif line.startswith("ospf dead-interval "):
                val = line[len("ospf dead-interval ") :].strip()
                if val.isdigit():
                    state["ospf_dead_interval"] = int(val)
            elif line.startswith("ospf priority "):
                val = line[len("ospf priority ") :].strip()
                if val.isdigit():
                    state["ospf_priority"] = int(val)
            # VTI
            elif line.startswith("tunnel source interface "):
                state["tunnel_source_interface"] = line[len("tunnel source interface ") :].strip()
            elif line.startswith("tunnel destination "):
                state["tunnel_destination"] = line[len("tunnel destination ") :].strip()
            elif line.startswith("tunnel mode "):
                state["tunnel_mode"] = line[len("tunnel mode ") :].strip()
            elif line.startswith("tunnel protection ipsec profile "):
                state["tunnel_protection_ipsec_profile"] = line[
                    len("tunnel protection ipsec profile ") :
                ].strip()
            # PBR
            elif line.startswith("policy-route route-map "):
                state["policy_route_map"] = line[len("policy-route route-map ") :].strip()
            # EIGRP per-interface
            elif m := _EIGRP_HELLO_RE.match(line):
                state["eigrp_hello_interval"] = {
                    "as_number": int(m.group(1)),
                    "seconds": int(m.group(2)),
                }
            elif m := _EIGRP_HOLD_RE.match(line):
                state["eigrp_hold_time"] = {
                    "as_number": int(m.group(1)),
                    "seconds": int(m.group(2)),
                }
            elif m := _EIGRP_SPLIT_RE.match(line):
                state["eigrp_split_horizon"] = {
                    "as_number": int(m.group(2)),
                    "enabled": not bool(m.group(1)),
                }
            elif m := _EIGRP_SUMMARY_RE.match(line):
                rec: dict[str, Any] = {
                    "as_number": int(m.group(1)),
                    "address": m.group(2),
                    "mask": m.group(3),
                }
                if m.group(4):
                    rec["distance"] = int(m.group(4))
                state["eigrp_summary_addresses"].append(rec)
            elif m := _EIGRP_AUTH_MODE_RE.match(line):
                state["eigrp_auth_mode"] = {
                    "as_number": int(m.group(1)),
                    "mode": m.group(2),
                }
            elif m := _EIGRP_AUTH_KEY_RE.match(line):
                state["eigrp_auth_key"] = {
                    "as_number": int(m.group(1)),
                    "key": m.group(2),
                    "key_id": int(m.group(3)),
                }
            # PIM per-interface
            elif line == "no pim":
                state["pim_enabled"] = False
            elif line == "pim":
                state["pim_enabled"] = True
            elif line.startswith("pim dr-priority "):
                val = line[len("pim dr-priority ") :].strip()
                if val.isdigit():
                    state["pim_dr_priority"] = int(val)
            elif line.startswith("pim hello-interval "):
                val = line[len("pim hello-interval ") :].strip()
                if val.isdigit():
                    state["pim_hello_interval"] = int(val)
            elif line.startswith("pim join-prune-interval "):
                val = line[len("pim join-prune-interval ") :].strip()
                if val.isdigit():
                    state["pim_join_prune_interval"] = int(val)
            elif line == "pim bsr-border":
                state["pim_bsr_border"] = True
            elif line.startswith("pim neighbor-filter "):
                state["pim_neighbor_filter"] = line[len("pim neighbor-filter ") :].strip()
            # IGMP per-interface
            elif line == "no igmp":
                state["igmp_enabled"] = False
            elif line == "igmp":
                state["igmp_enabled"] = True
            elif line.startswith("igmp version "):
                val = line[len("igmp version ") :].strip()
                if val.isdigit():
                    state["igmp_version"] = int(val)
            elif line.startswith("igmp query-interval "):
                val = line[len("igmp query-interval ") :].strip()
                if val.isdigit():
                    state["igmp_query_interval"] = int(val)
            elif line.startswith("igmp query-max-response-time "):
                val = line[len("igmp query-max-response-time ") :].strip()
                if val.isdigit():
                    state["igmp_query_max_response_time"] = int(val)
            elif line.startswith("igmp query-timeout "):
                val = line[len("igmp query-timeout ") :].strip()
                if val.isdigit():
                    state["igmp_query_timeout"] = int(val)
            elif line.startswith("igmp limit "):
                val = line[len("igmp limit ") :].strip()
                if val.isdigit():
                    state["igmp_limit"] = int(val)
            elif line.startswith("igmp access-group "):
                state["igmp_access_group"] = line[len("igmp access-group ") :].strip()
            elif line.startswith("igmp join-group "):
                grp = line[len("igmp join-group ") :].strip()
                if grp not in state["igmp_join_groups"]:
                    state["igmp_join_groups"].append(grp)
            elif line.startswith("igmp static-group "):
                grp = line[len("igmp static-group ") :].strip()
                if grp not in state["igmp_static_groups"]:
                    state["igmp_static_groups"].append(grp)
            # BFD per-interface
            elif m := _BFD_INTERVAL_RE.match(line):
                state["bfd_interval"] = {
                    "interval": int(m.group(1)),
                    "min_rx": int(m.group(2)),
                    "multiplier": int(m.group(3)),
                }
            elif line.startswith("bfd template "):
                state["bfd_template"] = line[len("bfd template ") :].strip()
            elif line == "bfd echo":
                state["bfd_echo"] = True
        state["ipv6_addresses"].sort()
        state["igmp_join_groups"].sort()
        state["igmp_static_groups"].sort()
        state["eigrp_summary_addresses"].sort(
            key=lambda x: (x["as_number"], x["address"], x["mask"])
        )
        result[name] = state
    return result


def _summary_cmd(s: dict[str, Any]) -> str:
    cmd = f"summary-address eigrp {s['as_number']} {s['address']} {s['mask']}"
    if s.get("distance") is not None:
        cmd += f" {s['distance']}"
    return cmd


def _render_state_lines(cfg: dict[str, Any], *, mask_secrets: bool = False) -> list[str]:
    lines = [f"interface {cfg['name']}"]
    if cfg.get("description"):
        lines.append(f" description {cfg['description']}")
    if cfg.get("vlan") is not None:
        lines.append(f" vlan {cfg['vlan']}")
    if cfg.get("management_only"):
        lines.append(" management-only")
    # ASA 9.20 requires bridge-group to be configured before nameif.
    if cfg.get("bridge_group") is not None:
        lines.append(f" bridge-group {cfg['bridge_group']}")
    if cfg.get("nameif"):
        lines.append(f" nameif {cfg['nameif']}")
    if cfg.get("security_level") is not None:
        lines.append(f" security-level {cfg['security_level']}")
    if cfg.get("dhcp"):
        lines.append(
            " ip address dhcp setroute" if cfg.get("dhcp_setroute") else " ip address dhcp"
        )
    elif cfg.get("ip_address") and cfg.get("netmask"):
        ip_line = f" ip address {cfg['ip_address']} {cfg['netmask']}"
        if cfg.get("standby_ip"):
            ip_line += f" standby {cfg['standby_ip']}"
        lines.append(ip_line)
    for v6 in cfg.get("ipv6_addresses") or []:
        lines.append(f" ipv6 address {v6}")
    if cfg.get("channel_group"):
        lines.append(f" channel-group {cfg['channel_group']}")
    if cfg.get("lacp_port_priority") is not None:
        lines.append(f" lacp port-priority {cfg['lacp_port_priority']}")
    if cfg.get("lacp_max_bundle") is not None:
        lines.append(f" lacp max-bundle {cfg['lacp_max_bundle']}")
    if cfg.get("port_channel_min_bundle") is not None:
        lines.append(f" port-channel min-bundle {cfg['port_channel_min_bundle']}")
    if cfg.get("port_channel_load_balance"):
        lines.append(f" port-channel load-balance {cfg['port_channel_load_balance']}")
    # VTI
    if cfg.get("tunnel_source_interface"):
        lines.append(f" tunnel source interface {cfg['tunnel_source_interface']}")
    if cfg.get("tunnel_destination"):
        lines.append(f" tunnel destination {cfg['tunnel_destination']}")
    if cfg.get("tunnel_mode"):
        lines.append(f" tunnel mode {cfg['tunnel_mode']}")
    if cfg.get("tunnel_protection_ipsec_profile"):
        lines.append(
            f" tunnel protection ipsec profile {cfg['tunnel_protection_ipsec_profile']}"
        )
    # PBR
    if cfg.get("policy_route_map"):
        lines.append(f" policy-route route-map {cfg['policy_route_map']}")
    # OSPF
    if cfg.get("ospf_cost") is not None:
        lines.append(f" ospf cost {cfg['ospf_cost']}")
    if cfg.get("ospf_network"):
        lines.append(f" ospf network {cfg['ospf_network']}")
    if cfg.get("ospf_hello_interval") is not None:
        lines.append(f" ospf hello-interval {cfg['ospf_hello_interval']}")
    if cfg.get("ospf_dead_interval") is not None:
        lines.append(f" ospf dead-interval {cfg['ospf_dead_interval']}")
    if cfg.get("ospf_priority") is not None:
        lines.append(f" ospf priority {cfg['ospf_priority']}")
    # EIGRP
    if cfg.get("eigrp_hello_interval"):
        eh = cfg["eigrp_hello_interval"]
        lines.append(f" hello-interval eigrp {eh['as_number']} {eh['seconds']}")
    if cfg.get("eigrp_hold_time"):
        eh = cfg["eigrp_hold_time"]
        lines.append(f" hold-time eigrp {eh['as_number']} {eh['seconds']}")
    if cfg.get("eigrp_split_horizon"):
        es = cfg["eigrp_split_horizon"]
        prefix = "" if es.get("enabled", True) else "no "
        lines.append(f" {prefix}split-horizon eigrp {es['as_number']}")
    for s in cfg.get("eigrp_summary_addresses") or []:
        lines.append(f" {_summary_cmd(s)}")
    if cfg.get("eigrp_auth_mode"):
        am = cfg["eigrp_auth_mode"]
        lines.append(f" authentication mode eigrp {am['as_number']} {am['mode']}")
    if cfg.get("eigrp_auth_key"):
        ak = cfg["eigrp_auth_key"]
        cmd = f" authentication key eigrp {ak['as_number']} {ak['key']} key-id {ak['key_id']}"
        lines.append(mask_command(cmd, ak["key"]) if mask_secrets else cmd)
    # PIM
    if cfg.get("pim_enabled") is False:
        lines.append(" no pim")
    if cfg.get("pim_dr_priority") is not None:
        lines.append(f" pim dr-priority {cfg['pim_dr_priority']}")
    if cfg.get("pim_hello_interval") is not None:
        lines.append(f" pim hello-interval {cfg['pim_hello_interval']}")
    if cfg.get("pim_join_prune_interval") is not None:
        lines.append(f" pim join-prune-interval {cfg['pim_join_prune_interval']}")
    if cfg.get("pim_bsr_border"):
        lines.append(" pim bsr-border")
    if cfg.get("pim_neighbor_filter"):
        lines.append(f" pim neighbor-filter {cfg['pim_neighbor_filter']}")
    # IGMP
    if cfg.get("igmp_enabled") is False:
        lines.append(" no igmp")
    if cfg.get("igmp_version") is not None:
        lines.append(f" igmp version {cfg['igmp_version']}")
    if cfg.get("igmp_query_interval") is not None:
        lines.append(f" igmp query-interval {cfg['igmp_query_interval']}")
    if cfg.get("igmp_query_max_response_time") is not None:
        lines.append(f" igmp query-max-response-time {cfg['igmp_query_max_response_time']}")
    if cfg.get("igmp_query_timeout") is not None:
        lines.append(f" igmp query-timeout {cfg['igmp_query_timeout']}")
    if cfg.get("igmp_limit") is not None:
        lines.append(f" igmp limit {cfg['igmp_limit']}")
    if cfg.get("igmp_access_group"):
        lines.append(f" igmp access-group {cfg['igmp_access_group']}")
    for g in cfg.get("igmp_join_groups") or []:
        lines.append(f" igmp join-group {g}")
    for g in cfg.get("igmp_static_groups") or []:
        lines.append(f" igmp static-group {g}")
    # BFD
    if cfg.get("bfd_interval"):
        bi = cfg["bfd_interval"]
        lines.append(
            f" bfd interval {bi['interval']} min_rx {bi['min_rx']} multiplier {bi['multiplier']}"
        )
    if cfg.get("bfd_template"):
        lines.append(f" bfd template {cfg['bfd_template']}")
    if cfg.get("bfd_echo"):
        lines.append(" bfd echo")
    # BVI interfaces on Cisco ASA do not support shutdown / no shutdown.
    if not _is_bvi(cfg["name"]):
        if cfg.get("shutdown"):
            lines.append(" shutdown")
        else:
            lines.append(" no shutdown")
    return lines



def _is_deletable_logical(name: str) -> bool:
    low = name.lower()
    return "." in name or low.startswith(("vlan", "port-channel", "bvi", "loopback", "tunnel"))


def _is_configured_interface(state: dict[str, Any] | None) -> bool:
    if not state:
        return False
    return bool(
        state.get("nameif") is not None
        or state.get("ip_address") is not None
        or state.get("dhcp")
        or state.get("ipv6_addresses")
        or state.get("description")
        or state.get("channel_group")
        or state.get("shutdown") is False
    )


def _is_protected_mgmt_interface(
    name: str,
    state: dict[str, Any] | None,
    device: Any | None,
) -> bool:
    if _is_mgmt_interface(name, state):
        return True
    if device is not None:
        settings = getattr(device, "settings", None) or {}
        mgmt_setting = settings.get("management_interface")
        if mgmt_setting and (
            mgmt_setting == name or (state and state.get("nameif") == mgmt_setting)
        ):
            return True
        meta = getattr(device, "metadata", None)
        conn = getattr(meta, "connection", None) if meta else None
        ssh_hosts = {
            h
            for h in (
                getattr(conn, "host", None) if conn else None,
                getattr(meta, "ip", None) if meta else None,
            )
            if h
        }
        if ssh_hosts and state and state.get("ip_address") in ssh_hosts:
            return True
    return False


class InterfacePlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA interfaces (physical, subinterface, VTI, management)."""

    name = "interface"
    depends_on: tuple[str, ...] = ()
    field_references: tuple[FieldReference, ...] = (
        FieldReference(
            target_section="route-map",
            extractor=lambda desired: InterfacePlugin._extract_route_map_refs(desired),
        ),
        FieldReference(
            target_section="interface",
            target_field="name",
            extractor=lambda desired: InterfacePlugin._extract_bridge_group_bvi_refs(desired),
        ),
    )

    def __init__(self) -> None:
        self._unmasked_commands: dict[str, list[str]] = {}

    def schema(self) -> dict[str, Any]:
        if_item = {
                "type": "object",
                "additionalProperties": False,
                "required": ["name"],
                "properties": {
                    "name": {"type": "string", "minLength": 1},
                    "description": {"type": ["string", "null"], "maxLength": 200},
                    "vlan": {"type": ["integer", "null"], "minimum": 1, "maximum": 4094},
                    "nameif": {"type": ["string", "null"]},
                    "security_level": {
                        "type": ["integer", "null"],
                        "minimum": 0,
                        "maximum": 100,
                    },
                    "ip_address": {"type": ["string", "null"]},
                    "netmask": {"type": ["string", "null"]},
                    "standby_ip": {"type": ["string", "null"]},
                    "dhcp": {"type": "boolean"},
                    "dhcp_setroute": {"type": "boolean"},
                    "ipv6_addresses": {"type": "array", "items": {"type": "string"}},
                    "management_only": {"type": "boolean"},
                    "shutdown": {"type": "boolean"},
                    "bridge_group": {"type": ["integer", "null"], "minimum": 1, "maximum": 250},
                    "channel_group": {"type": ["string", "null"]},
                    "lacp_port_priority": {
                        "type": ["integer", "null"],
                        "minimum": 1,
                        "maximum": 65535,
                    },
                    "lacp_max_bundle": {"type": ["integer", "null"], "minimum": 1, "maximum": 16},
                    "port_channel_min_bundle": {
                        "type": ["integer", "null"],
                        "minimum": 1,
                        "maximum": 16,
                    },
                    "port_channel_load_balance": {
                        "type": ["string", "null"],
                        "enum": [*_PORT_CHANNEL_LOAD_BALANCE_METHODS, None],
                    },
                    "ospf_cost": {"type": ["integer", "null"], "minimum": 1, "maximum": 65535},
                    "ospf_network": {
                        "type": ["string", "null"],
                        "enum": ["point-to-point non-broadcast", None],
                    },
                    "ospf_hello_interval": {
                        "type": ["integer", "null"],
                        "minimum": 1,
                        "maximum": 65535,
                    },
                    "ospf_dead_interval": {
                        "type": ["integer", "null"],
                        "minimum": 1,
                        "maximum": 65535,
                    },
                    "ospf_priority": {"type": ["integer", "null"], "minimum": 0, "maximum": 255},
                    # VTI
                    "tunnel_source_interface": {"type": ["string", "null"]},
                    "tunnel_destination": {"type": ["string", "null"]},
                    "tunnel_mode": {
                        "type": ["string", "null"],
                        "enum": ["ipsec ipv4", "ipsec ipv6", None],
                    },
                    "tunnel_protection_ipsec_profile": {"type": ["string", "null"]},
                    # PBR
                    "policy_route_map": {"type": ["string", "null"]},
                    # EIGRP per-interface
                    "eigrp_hello_interval": {
                        "type": ["object", "null"],
                        "additionalProperties": False,
                        "required": ["as_number", "seconds"],
                        "properties": {
                            "as_number": {"type": "integer", "minimum": 1, "maximum": 65535},
                            "seconds": {"type": "integer", "minimum": 1, "maximum": 65535},
                        },
                    },
                    "eigrp_hold_time": {
                        "type": ["object", "null"],
                        "additionalProperties": False,
                        "required": ["as_number", "seconds"],
                        "properties": {
                            "as_number": {"type": "integer", "minimum": 1, "maximum": 65535},
                            "seconds": {"type": "integer", "minimum": 1, "maximum": 65535},
                        },
                    },
                    "eigrp_split_horizon": {
                        "type": ["object", "null"],
                        "additionalProperties": False,
                        "required": ["as_number", "enabled"],
                        "properties": {
                            "as_number": {"type": "integer", "minimum": 1, "maximum": 65535},
                            "enabled": {"type": "boolean"},
                        },
                    },
                    "eigrp_summary_addresses": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["as_number", "address", "mask"],
                            "properties": {
                                "as_number": {"type": "integer", "minimum": 1, "maximum": 65535},
                                "address": {"type": "string", "minLength": 1},
                                "mask": {"type": "string", "minLength": 1},
                                "distance": {"type": "integer", "minimum": 1, "maximum": 255},
                            },
                        },
                    },
                    "eigrp_auth_mode": {
                        "type": ["object", "null"],
                        "additionalProperties": False,
                        "required": ["as_number", "mode"],
                        "properties": {
                            "as_number": {"type": "integer", "minimum": 1, "maximum": 65535},
                            "mode": {"type": "string", "enum": ["md5"]},
                        },
                    },
                    "eigrp_auth_key": {
                        "type": ["object", "null"],
                        "additionalProperties": False,
                        "required": ["as_number", "key", "key_id"],
                        "properties": {
                            "as_number": {"type": "integer", "minimum": 1, "maximum": 65535},
                            "key": {"type": "string", "minLength": 1},
                            "key_id": {"type": "integer", "minimum": 1, "maximum": 2147483647},
                        },
                    },
                    # Multicast per-interface
                    "pim_enabled": {"type": ["boolean", "null"]},
                    "pim_dr_priority": {
                        "type": ["integer", "null"],
                        "minimum": 0,
                        "maximum": 4294967295,
                    },
                    "pim_hello_interval": {
                        "type": ["integer", "null"],
                        "minimum": 1,
                        "maximum": 18724,
                    },
                    "pim_join_prune_interval": {
                        "type": ["integer", "null"],
                        "minimum": 10,
                        "maximum": 600,
                    },
                    "pim_bsr_border": {"type": "boolean"},
                    "pim_neighbor_filter": {"type": ["string", "null"]},
                    "igmp_enabled": {"type": ["boolean", "null"]},
                    "igmp_version": {"type": ["integer", "null"], "enum": [1, 2, None]},
                    "igmp_query_interval": {
                        "type": ["integer", "null"],
                        "minimum": 1,
                        "maximum": 18000,
                    },
                    "igmp_query_max_response_time": {
                        "type": ["integer", "null"],
                        "minimum": 1,
                        "maximum": 25,
                    },
                    "igmp_query_timeout": {
                        "type": ["integer", "null"],
                        "minimum": 60,
                        "maximum": 300,
                    },
                    "igmp_limit": {"type": ["integer", "null"], "minimum": 1, "maximum": 500},
                    "igmp_access_group": {"type": ["string", "null"]},
                    "igmp_join_groups": {"type": "array", "items": {"type": "string"}},
                    "igmp_static_groups": {"type": "array", "items": {"type": "string"}},
                    # BFD per-interface
                    "bfd_interval": {
                        "type": ["object", "null"],
                        "additionalProperties": False,
                        "required": ["interval", "min_rx", "multiplier"],
                        "properties": {
                            "interval": {"type": "integer", "minimum": 50, "maximum": 999},
                            "min_rx": {"type": "integer", "minimum": 50, "maximum": 999},
                            "multiplier": {"type": "integer", "minimum": 3, "maximum": 50},
                        },
                    },
                    "bfd_template": {"type": ["string", "null"]},
                    "bfd_echo": {"type": "boolean"},
                    "state": {"type": "string", "enum": ["present", "absent"]},
                },
        }
        if_array = {"type": "array", "items": if_item}
        if_mapping = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "prune_unmanaged": {"type": "boolean", "default": True},
                "ignore": {"type": "array", "items": {"type": "string", "minLength": 1}},
                "confirm_remove": {"type": "array", "items": {"type": "string", "minLength": 1}},
                "interfaces": if_array,
            },
        }
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA interface section",
            "oneOf": [if_array, if_mapping],
        }

    @staticmethod
    def _extract_bridge_group_bvi_refs(desired: Any) -> list[ExtractedReference]:
        refs: list[ExtractedReference] = []
        items, _, _ = unpack_authoritative(desired, "interfaces")
        for idx, item in enumerate(items):
            if not isinstance(item, dict) or item.get("state", "present") == "absent":
                continue
            bg = item.get("bridge_group")
            if isinstance(bg, int) and not isinstance(bg, bool):
                refs.append(
                    ExtractedReference(
                        value=f"BVI{bg}",
                        item=str(item.get("name") or f"interface[{idx}]"),
                        field="bridge_group",
                        path=f"[{idx}].bridge_group",
                    )
                )
        return refs

    @staticmethod
    def _extract_route_map_refs(desired: Any) -> list[ExtractedReference]:
        if desired is None:
            return []
        items, _, _ = unpack_authoritative(desired, "interfaces")
        refs: list[ExtractedReference] = []
        for idx, item in enumerate(items):
            if not isinstance(item, dict) or item.get("state", "present") == "absent":
                continue
            rm = item.get("policy_route_map")
            if isinstance(rm, str) and rm.strip():
                refs.append(
                    ExtractedReference(
                        value=rm.strip(),
                        item=str(item.get("name") or f"[{idx}]"),
                        field="policy_route_map",
                        path=f"[{idx}].policy_route_map",
                    )
                )
        return refs

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        if desired is None:
            return []
        items, _pfx, issues = validate_authoritative_mapping(
            self.name, desired, "interfaces", allow_confirm_remove=True
        )
        if items is None:
            return issues
        seen_names: set[str] = set()
        seen_nameifs: dict[str, str] = {}

        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                issues.append(
                    ValidationIssue(
                        section=self.name, path=f"[{idx}]", message="item must be a mapping"
                    )
                )
                continue
            name = item.get("name", "")
            if not isinstance(name, str) or not name.strip():
                issues.append(
                    ValidationIssue(
                        section=self.name, path=f"[{idx}].name", message="name is required"
                    )
                )
                continue
            if name in seen_names:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].name",
                        message=f"Duplicate interface name {name!r}",
                    )
                )
            seen_names.add(name)

            if item.get("state", "present") == "absent":
                if _is_protected_mgmt_interface(name, item, context.device if context else None):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].state",
                            message=(
                                f"Management interface {name!r} can never be removed or defaulted, "
                                "even with confirmation."
                            ),
                        )
                    )
                elif context and not check_confirmation(
                    context.confirm_removals, self.name, name, context.matched_confirmations
                ):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].state",
                            message=(
                                f"Removing/defaulting interface {name!r} is service-affecting "
                                f"and requires confirmation (confirm_removals.interface: [{name}] "
                                f"or --confirm interface:{name})."
                            ),
                        )
                    )

                continue

            nameif = item.get("nameif")
            if nameif is not None:
                if not isinstance(nameif, str) or not NAMEIF_RE.match(nameif):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].nameif",
                            message=f"Invalid nameif {nameif!r}",
                        )
                    )
                else:
                    lower = nameif.lower()
                    if lower in seen_nameifs:
                        issues.append(
                            ValidationIssue(
                                section=self.name,
                                path=f"[{idx}].nameif",
                                message=(
                                    f"Duplicate nameif {nameif!r} "
                                    f"(already used by {seen_nameifs[lower]})"
                                ),
                            )
                        )
                    seen_nameifs[lower] = name

            sec = item.get("security_level")
            if sec is not None:
                if not isinstance(sec, int) or not (0 <= sec <= 100):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].security_level",
                            message="security_level must be an integer 0..100",
                        )
                    )
                elif not nameif:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].security_level",
                            message="security_level requires nameif on ASA",
                        )
                    )

            ip_addr = item.get("ip_address")
            netmask = item.get("netmask")
            dhcp = bool(item.get("dhcp", False))
            if dhcp and (ip_addr or netmask):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}]",
                        message="Cannot set both dhcp and static ip_address/netmask",
                    )
                )
            if (ip_addr is not None) != (netmask is not None):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}]",
                        message="ip_address and netmask must be provided together",
                    )
                )
            if ip_addr is not None and not is_valid_ipv4(ip_addr):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].ip_address",
                        message=f"Invalid IPv4 address: {ip_addr!r}",
                    )
                )
            if netmask is not None and not is_valid_netmask(netmask):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].netmask",
                        message=f"Invalid IPv4 netmask: {netmask!r}",
                    )
                )
            if item.get("standby_ip") is not None and not is_valid_ipv4(item["standby_ip"]):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].standby_ip",
                        message=f"Invalid standby IPv4 address: {item['standby_ip']!r}",
                    )
                )
            for v6_idx, v6 in enumerate(item.get("ipv6_addresses") or []):
                if not is_valid_ipv6_prefix(v6):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].ipv6_addresses[{v6_idx}]",
                            message=f"Invalid IPv6 prefix: {v6!r}",
                        )
                    )
            if not _is_subinterface(name) and item.get("vlan") is not None:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].vlan",
                        message=f"vlan is only valid on subinterfaces, not {name}",
                    )
                )
            if _is_subinterface(name) and item.get("vlan") is None:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].vlan",
                        message=f"Subinterface {name} requires a vlan ID (1..4094)",
                        severity="warning",
                    )
                )
            version = (
                context.device.metadata.asa_version
                if context and context.device and context.device.metadata
                else None
            )
            if (
                version
                and _is_subinterface(name)
                and item.get("vlan") in (1, "1")
                and item.get("state", "present") != "absent"
                and version_in_range(version, min_version="9.22")[0]
            ):
                try:
                    parse_asa_version(version)
                except ValueError:
                    known_version = False
                else:
                    known_version = True
                if known_version:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].vlan",
                            message=(
                                f"Subinterface {name} uses VLAN 1; ASA 9.22+ does not allow "
                                "VLAN 1 on subinterfaces of models with built-in switches"
                            ),
                            severity="warning",
                        )
                    )
            if item.get("tunnel_destination") is not None and not is_valid_ipv4(
                item["tunnel_destination"]
            ):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].tunnel_destination",
                        message=(
                            f"Invalid tunnel_destination IPv4 address: "
                            f"{item['tunnel_destination']!r}"
                        ),
                    )
                )
            if item.get("bfd_interval") and item.get("bfd_template"):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}]",
                        message="Specify either bfd_interval or bfd_template, not both",
                    )
                )
            for s_idx, s in enumerate(item.get("eigrp_summary_addresses") or []):
                if not is_valid_ipv4(s.get("address")):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].eigrp_summary_addresses[{s_idx}].address",
                            message=f"Invalid EIGRP summary address: {s.get('address')!r}",
                        )
                    )
                if not is_valid_netmask(s.get("mask")):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].eigrp_summary_addresses[{s_idx}].mask",
                            message=f"Invalid EIGRP summary mask: {s.get('mask')!r}",
                        )
                    )

            bg = item.get("bridge_group")
            if bg is not None:
                if _is_mgmt_interface(name, item) or _is_bvi(name):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].bridge_group",
                            message=f"bridge_group is not allowed on {name}",
                        )
                    )
                if ip_addr or dhcp:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].bridge_group",
                            message="Bridge-group member interfaces cannot carry an IP address",
                        )
                    )

            if _is_bvi(name) and (nameif or sec is not None):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}]",
                        message=f"BVI interface {name} does not accept nameif or security_level",
                    )
                )
            if _is_bvi(name) and item.get("shutdown") is True:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].shutdown",
                        message=f"BVI interface {name} does not support shutdown on Cisco ASA",
                    )
                )

            cg = item.get("channel_group")
            if cg is not None and not _CHANNEL_GROUP_RE.match(str(cg)):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].channel_group",
                        message=(
                            f"Invalid channel_group {cg!r}; expected "
                            "'<1-48> mode <active|passive|on>'"
                        ),
                    )
                )

            for pc_field in (
                "lacp_max_bundle",
                "port_channel_min_bundle",
                "port_channel_load_balance",
            ):
                if item.get(pc_field) is not None and not _is_port_channel(name):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].{pc_field}",
                            message=f"{pc_field} is only valid on Port-channel interfaces",
                        )
                    )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, dict[str, Any]]:
        output = session.send_command("show running-config interface")
        return parse_interfaces(output)

    def plan(
        self,
        desired: Any,
        current: dict[str, dict[str, Any]],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        items, prune_unmanaged, ignore_patterns = unpack_authoritative(desired, "interfaces")
        device = context.device if context else None
        confirmations = context.confirm_removals if context else {}
        matched = context.matched_confirmations if context else None

        changes: list[Change] = []
        hard_blocked: list[GuardedOperation] = []
        unconfirmed: list[GuardedOperation] = []
        declared_names: set[str] = set()

        def _plan_interface_removal(name: str, live: dict[str, Any], *, undeclared: bool) -> None:
            if _is_protected_mgmt_interface(name, live, device):
                hard_blocked.append(
                    GuardedOperation(
                        section=self.name,
                        item=name,
                        reason=(
                            "Management / SSH interface can never be removed or defaulted, "
                            "even with confirmation. Declare it in 'interface' or 'ignore'."
                        ),
                        hard_blocked=True,
                    )
                )
                return
            if _is_deletable_logical(name):
                cmds = [f"no interface {name}"]
                op_desc = f"Deleting logical interface {name}"
            else:
                if not _is_configured_interface(live):
                    return
                cmds = [f"clear configure interface {name}"]
                op_desc = f"Defaulting physical interface {name}"
            reason = (
                f"{op_desc} ({'undeclared in YAML' if undeclared else 'state: absent'}) "
                "drops all traffic on this interface."
            )
            if not check_confirmation(confirmations, self.name, name, matched):
                unconfirmed.append(
                    GuardedOperation(
                        section=self.name,
                        item=name,
                        reason=reason,
                        commands=tuple(cmds),
                    )
                )
                return
            changes.append(
                self.make_change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target=f"interface {name}",
                    commands=cmds,
                    before=_render_state_lines(live),
                    after=[],
                    phase="reverse",
                    risks=[
                        RiskFlag(
                            code="GUARDED_REMOVAL",
                            severity=RiskSeverity.CRITICAL,
                            message=f"{op_desc} (confirmed)",
                            section=self.name,
                            commands=cmds,
                        )
                    ],
                )
            )

        for raw_item in items:
            name = raw_item["name"]
            declared_names.add(name)
            state = raw_item.get("state", "present")
            live = current.get(name)

            if state == "absent":
                if live is None:
                    continue
                _plan_interface_removal(name, live, undeclared=False)
                continue

            want = _default_iface_state(name)
            want.update(
                {
                    "description": raw_item.get("description"),
                    "vlan": raw_item.get("vlan"),
                    "nameif": raw_item.get("nameif"),
                    "security_level": raw_item.get("security_level"),
                    "ip_address": raw_item.get("ip_address"),
                    "netmask": raw_item.get("netmask"),
                    "standby_ip": raw_item.get("standby_ip"),
                    "dhcp": bool(raw_item.get("dhcp", False)),
                    "dhcp_setroute": bool(raw_item.get("dhcp_setroute", False)),
                    "ipv6_addresses": sorted(raw_item.get("ipv6_addresses") or []),
                    "management_only": bool(raw_item.get("management_only", False)),
                    "shutdown": bool(raw_item.get("shutdown", False)),
                    "bridge_group": raw_item.get("bridge_group"),
                    "channel_group": raw_item.get("channel_group"),
                    "lacp_port_priority": raw_item.get("lacp_port_priority"),
                    "lacp_max_bundle": raw_item.get("lacp_max_bundle"),
                    "port_channel_min_bundle": raw_item.get("port_channel_min_bundle"),
                    "port_channel_load_balance": raw_item.get("port_channel_load_balance"),
                    "ospf_cost": raw_item.get("ospf_cost"),
                    "ospf_network": raw_item.get("ospf_network"),
                    "ospf_hello_interval": raw_item.get("ospf_hello_interval"),
                    "ospf_dead_interval": raw_item.get("ospf_dead_interval"),
                    "ospf_priority": raw_item.get("ospf_priority"),
                    "tunnel_source_interface": raw_item.get("tunnel_source_interface"),
                    "tunnel_destination": raw_item.get("tunnel_destination"),
                    "tunnel_mode": raw_item.get("tunnel_mode"),
                    "tunnel_protection_ipsec_profile": raw_item.get(
                        "tunnel_protection_ipsec_profile"
                    ),
                    "policy_route_map": raw_item.get("policy_route_map"),
                    "eigrp_hello_interval": raw_item.get("eigrp_hello_interval"),
                    "eigrp_hold_time": raw_item.get("eigrp_hold_time"),
                    "eigrp_split_horizon": raw_item.get("eigrp_split_horizon"),
                    "eigrp_summary_addresses": sorted(
                        list(raw_item.get("eigrp_summary_addresses") or []),
                        key=lambda x: (x["as_number"], x["address"], x["mask"]),
                    ),
                    "eigrp_auth_mode": raw_item.get("eigrp_auth_mode"),
                    "eigrp_auth_key": raw_item.get("eigrp_auth_key"),
                    "pim_enabled": raw_item.get("pim_enabled"),
                    "pim_dr_priority": raw_item.get("pim_dr_priority"),
                    "pim_hello_interval": raw_item.get("pim_hello_interval"),
                    "pim_join_prune_interval": raw_item.get("pim_join_prune_interval"),
                    "pim_bsr_border": bool(raw_item.get("pim_bsr_border", False)),
                    "pim_neighbor_filter": raw_item.get("pim_neighbor_filter"),
                    "igmp_enabled": raw_item.get("igmp_enabled"),
                    "igmp_version": raw_item.get("igmp_version"),
                    "igmp_query_interval": raw_item.get("igmp_query_interval"),
                    "igmp_query_max_response_time": raw_item.get("igmp_query_max_response_time"),
                    "igmp_query_timeout": raw_item.get("igmp_query_timeout"),
                    "igmp_limit": raw_item.get("igmp_limit"),
                    "igmp_access_group": raw_item.get("igmp_access_group"),
                    "igmp_join_groups": sorted(raw_item.get("igmp_join_groups") or []),
                    "igmp_static_groups": sorted(raw_item.get("igmp_static_groups") or []),
                    "bfd_interval": raw_item.get("bfd_interval"),
                    "bfd_template": raw_item.get("bfd_template"),
                    "bfd_echo": bool(raw_item.get("bfd_echo", False)),
                }
            )
            if (
                want["nameif"]
                and want["security_level"] is None
                and not _is_tunnel_interface(name)
            ):
                want["security_level"] = 100 if want["nameif"].lower() == "inside" else 0

            is_mgmt = _is_mgmt_interface(name, want) or _is_mgmt_interface(name, live)

            if live is None:
                cmds = _render_state_lines(want, mask_secrets=True) + ["exit"]
                raw_cmds = _render_state_lines(want, mask_secrets=False) + ["exit"]
                risks = []
                if is_mgmt:
                    risks.append(
                        RiskFlag(
                            code="MGMT_INTERFACE",
                            severity=RiskSeverity.HIGH,
                            message=f"Configuring management interface {name}",
                            section=self.name,
                            commands=cmds,
                        )
                    )
                self._unmasked_commands[f"interface {name}"] = raw_cmds
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=f"interface {name}",
                        commands=cmds,
                        before=[],
                        after=_render_state_lines(want, mask_secrets=True),
                        phase="forward",
                        risks=risks,
                    )
                )
                continue

            sub_cmds: list[str] = []
            raw_sub_cmds: list[str] = []
            risks = []

            def _emit(
                cmd: str,
                raw_cmd: str | None = None,
                _sub: list[str] = sub_cmds,
                _raw: list[str] = raw_sub_cmds,
            ) -> None:
                _sub.append(cmd)
                _raw.append(raw_cmd if raw_cmd is not None else cmd)

            if want["description"] != live.get("description"):
                if want["description"]:
                    _emit(f" description {want['description']}")
                elif "description" in raw_item:
                    _emit(" no description")

            if want["vlan"] != live.get("vlan"):
                if want["vlan"] is not None:
                    _emit(f" vlan {want['vlan']}")
                elif "vlan" in raw_item and live.get("vlan") is not None:
                    _emit(" no vlan")

            if want["management_only"] != bool(live.get("management_only")):
                if want["management_only"]:
                    _emit(" management-only")
                elif "management_only" in raw_item:
                    _emit(" no management-only")

            bg_changing = "bridge_group" in raw_item and want["bridge_group"] != live.get(
                "bridge_group"
            )
            nameif_cleared_for_bg = False
            if bg_changing:
                # ASA 9.20 rejects changing or removing bridge-group while nameif is set.
                if live.get("nameif"):
                    _emit(" no nameif")
                    nameif_cleared_for_bg = True
                if want["bridge_group"] is not None:
                    _emit(f" bridge-group {want['bridge_group']}")
                elif live.get("bridge_group") is not None:
                    _emit(f" no bridge-group {live['bridge_group']}")

            if nameif_cleared_for_bg:
                if (
                    not want["nameif"]
                    and want["security_level"] is None
                    and live.get("security_level") is not None
                ):
                    _emit(" no security-level")
                if want["nameif"]:
                    _emit(f" nameif {want['nameif']}")
                    if want["security_level"] is not None:
                        _emit(f" security-level {want['security_level']}")
            else:
                if want["nameif"] != live.get("nameif"):
                    if want["nameif"]:
                        _emit(f" nameif {want['nameif']}")
                    elif "nameif" in raw_item:
                        _emit(" no nameif")
                        # ASA keeps an explicitly configured security level after no nameif.
                        if (
                            want["security_level"] is None
                            and live.get("security_level") is not None
                        ):
                            _emit(" no security-level")

                if want["nameif"] and want["security_level"] != live.get("security_level"):
                    if want["security_level"] is not None:
                        _emit(f" security-level {want['security_level']}")

            live_ip = (
                live.get("ip_address"),
                live.get("netmask"),
                live.get("standby_ip"),
                bool(live.get("dhcp")),
                bool(live.get("dhcp_setroute")),
            )
            want_ip = (
                want["ip_address"],
                want["netmask"],
                want["standby_ip"],
                want["dhcp"],
                want["dhcp_setroute"],
            )
            if want_ip != live_ip:
                if want["dhcp"]:
                    cmd = (
                        " ip address dhcp setroute" if want["dhcp_setroute"] else " ip address dhcp"
                    )
                    _emit(cmd)
                elif want["ip_address"] and want["netmask"]:
                    cmd = f" ip address {want['ip_address']} {want['netmask']}"
                    if want["standby_ip"]:
                        cmd += f" standby {want['standby_ip']}"
                    _emit(cmd)
                elif ("ip_address" in raw_item or "dhcp" in raw_item) and (
                    live.get("ip_address") or live.get("dhcp")
                ):
                    _emit(" no ip address")

            live_v6 = set(live.get("ipv6_addresses") or [])
            want_v6 = set(want["ipv6_addresses"])
            if "ipv6_addresses" in raw_item and live_v6 != want_v6:
                for addr in sorted(want_v6 - live_v6):
                    _emit(f" ipv6 address {addr}")
                for addr in sorted(live_v6 - want_v6):
                    _emit(f" no ipv6 address {addr}")

            if "channel_group" in raw_item and want["channel_group"] != live.get("channel_group"):
                if want["channel_group"]:
                    _emit(f" channel-group {want['channel_group']}")
                elif live.get("channel_group"):
                    _emit(" no channel-group")

            # VTI fields
            if want["tunnel_source_interface"] != live.get("tunnel_source_interface"):
                if want["tunnel_source_interface"]:
                    _emit(f" tunnel source interface {want['tunnel_source_interface']}")
                elif live.get("tunnel_source_interface"):
                    _emit(" no tunnel source interface")

            if want["tunnel_destination"] != live.get("tunnel_destination"):
                if want["tunnel_destination"]:
                    _emit(f" tunnel destination {want['tunnel_destination']}")
                elif live.get("tunnel_destination"):
                    _emit(" no tunnel destination")

            if want["tunnel_mode"] != live.get("tunnel_mode"):
                if want["tunnel_mode"]:
                    _emit(f" tunnel mode {want['tunnel_mode']}")
                elif live.get("tunnel_mode"):
                    _emit(" no tunnel mode")

            if want["tunnel_protection_ipsec_profile"] != live.get(
                "tunnel_protection_ipsec_profile"
            ):
                if live.get("tunnel_protection_ipsec_profile"):
                    risks.append(
                        RiskFlag(
                            code="VPN_CHANGE",
                            severity=RiskSeverity.HIGH,
                            message=(
                                f"Removing or rebinding tunnel protection on {name} "
                                "disrupts VTI VPN traffic"
                            ),
                            section=self.name,
                        )
                    )
                if want["tunnel_protection_ipsec_profile"]:
                    prof = want["tunnel_protection_ipsec_profile"]
                    _emit(f" tunnel protection ipsec profile {prof}")
                elif live.get("tunnel_protection_ipsec_profile"):
                    _emit(" no tunnel protection ipsec profile")

            # PBR
            if want["policy_route_map"] != live.get("policy_route_map"):
                if live.get("policy_route_map"):
                    _emit(f" no policy-route route-map {live['policy_route_map']}")
                    risks.append(
                        RiskFlag(
                            code="ROUTING",
                            severity=RiskSeverity.HIGH,
                            message=(
                                f"Removing or changing policy-route on {name} "
                                "may disrupt policy-based routed traffic"
                            ),
                            section=self.name,
                        )
                    )
                if want["policy_route_map"]:
                    _emit(f" policy-route route-map {want['policy_route_map']}")

            # OSPF per-interface
            for field, cli_kw in (
                ("lacp_port_priority", "lacp port-priority"),
                ("lacp_max_bundle", "lacp max-bundle"),
                ("port_channel_min_bundle", "port-channel min-bundle"),
                ("port_channel_load_balance", "port-channel load-balance"),
            ):
                if field not in raw_item:
                    continue
                if want[field] != live.get(field):
                    if want[field] is not None:
                        sub_cmds.append(f" {cli_kw} {want[field]}")
                    elif live.get(field) is not None:
                        sub_cmds.append(f" no {cli_kw}")

            for field, cli_kw in (
                ("ospf_cost", "ospf cost"),
                ("ospf_network", "ospf network"),
                ("ospf_hello_interval", "ospf hello-interval"),
                ("ospf_dead_interval", "ospf dead-interval"),
                ("ospf_priority", "ospf priority"),
            ):
                if field not in raw_item:
                    continue
                live_val = live.get(field)
                want_val = want[field]
                if field == "ospf_hello_interval" and live_val is None:
                    live_val = 10
                    if want_val is None:
                        want_val = 10
                if field == "ospf_dead_interval" and live_val is None:
                    live_hello = live.get("ospf_hello_interval")
                    live_val = 4 * (live_hello if live_hello is not None else 10)
                    if want_val is None:
                        want_hello = want["ospf_hello_interval"]
                        want_val = 4 * (want_hello if want_hello is not None else 10)
                if want_val != live_val:
                    if want_val is not None:
                        _emit(f" {cli_kw} {want_val}")
                    elif live.get(field) is not None:
                        if field in ("ospf_network", "ospf_dead_interval"):
                            _emit(f" no {cli_kw} {live[field]}")
                        else:
                            _emit(f" no {cli_kw}")

            # EIGRP per-interface (ASA 9.20 hides default hello=5, hold=15)
            w_eh = want["eigrp_hello_interval"]
            l_eh = live.get("eigrp_hello_interval")
            if l_eh is None and w_eh is not None and w_eh.get("seconds") == 5:
                l_eh = w_eh
            if w_eh != l_eh:
                if live.get("eigrp_hello_interval") and not w_eh:
                    _emit(f" no hello-interval eigrp {live['eigrp_hello_interval']['as_number']}")
                if w_eh:
                    _emit(f" hello-interval eigrp {w_eh['as_number']} {w_eh['seconds']}")

            w_ht = want["eigrp_hold_time"]
            l_ht = live.get("eigrp_hold_time")
            if l_ht is None and w_ht is not None and w_ht.get("seconds") == 15:
                l_ht = w_ht
            if w_ht != l_ht:
                if live.get("eigrp_hold_time") and not w_ht:
                    _emit(f" no hold-time eigrp {live['eigrp_hold_time']['as_number']}")
                if w_ht:
                    _emit(f" hold-time eigrp {w_ht['as_number']} {w_ht['seconds']}")

            if want["eigrp_split_horizon"] != live.get("eigrp_split_horizon"):
                if want["eigrp_split_horizon"]:
                    es = want["eigrp_split_horizon"]
                    prefix = "" if es.get("enabled", True) else "no "
                    _emit(f" {prefix}split-horizon eigrp {es['as_number']}")
                elif live.get("eigrp_split_horizon"):
                    _emit(f" split-horizon eigrp {live['eigrp_split_horizon']['as_number']}")

            live_sums = {_summary_cmd(s) for s in (live.get("eigrp_summary_addresses") or [])}
            want_sums = {_summary_cmd(s) for s in (want["eigrp_summary_addresses"] or [])}
            for cmd in sorted(live_sums - want_sums):
                _emit(f" no {cmd}")
            for cmd in sorted(want_sums - live_sums):
                _emit(f" {cmd}")

            if want["eigrp_auth_mode"] != live.get("eigrp_auth_mode"):
                if live.get("eigrp_auth_mode") and not want["eigrp_auth_mode"]:
                    am = live["eigrp_auth_mode"]
                    _emit(f" no authentication mode eigrp {am['as_number']} {am['mode']}")
                if want["eigrp_auth_mode"]:
                    am = want["eigrp_auth_mode"]
                    _emit(f" authentication mode eigrp {am['as_number']} {am['mode']}")

            l_ak = live.get("eigrp_auth_key")
            w_ak = want["eigrp_auth_key"]
            ak_same = (
                (l_ak is None and w_ak is None)
                or (
                    l_ak is not None
                    and w_ak is not None
                    and l_ak["as_number"] == w_ak["as_number"]
                    and l_ak["key_id"] == w_ak["key_id"]
                    and secrets_match(w_ak["key"], l_ak["key"])
                )
            )
            if not ak_same:
                if l_ak and not w_ak:
                    _emit(f" no authentication key eigrp {l_ak['as_number']}")
                if w_ak:
                    raw_c = (
                        f" authentication key eigrp {w_ak['as_number']} "
                        f"{w_ak['key']} key-id {w_ak['key_id']}"
                    )
                    _emit(mask_command(raw_c, w_ak["key"]), raw_c)

            # PIM per-interface
            if want["pim_enabled"] is not None and want["pim_enabled"] != live.get("pim_enabled"):
                _emit(" pim" if want["pim_enabled"] else " no pim")
            for field, cli_kw in (
                ("pim_dr_priority", "pim dr-priority"),
                ("pim_hello_interval", "pim hello-interval"),
                ("pim_join_prune_interval", "pim join-prune-interval"),
                ("pim_neighbor_filter", "pim neighbor-filter"),
            ):
                l_val = live.get(field)
                # ASA 9.20 hides default pim hello-interval 30
                if field == "pim_hello_interval" and l_val is None and want[field] == 30:
                    l_val = 30
                if want[field] != l_val:
                    if want[field] is not None:
                        _emit(f" {cli_kw} {want[field]}")
                    elif live.get(field) is not None:
                        _emit(f" no {cli_kw}")
            if want["pim_bsr_border"] != bool(live.get("pim_bsr_border")):
                _emit(" pim bsr-border" if want["pim_bsr_border"] else " no pim bsr-border")

            # IGMP per-interface
            if want["igmp_enabled"] is not None and want["igmp_enabled"] != live.get(
                "igmp_enabled"
            ):
                _emit(" igmp" if want["igmp_enabled"] else " no igmp")
            for field, cli_kw in (
                ("igmp_version", "igmp version"),
                ("igmp_query_interval", "igmp query-interval"),
                ("igmp_query_max_response_time", "igmp query-max-response-time"),
                ("igmp_query_timeout", "igmp query-timeout"),
                ("igmp_limit", "igmp limit"),
                ("igmp_access_group", "igmp access-group"),
            ):
                l_val = live.get(field)
                # ASA 9.20 hides default igmp version 2
                if field == "igmp_version" and l_val is None and want[field] == 2:
                    l_val = 2
                if want[field] != l_val:
                    if want[field] is not None:
                        _emit(f" {cli_kw} {want[field]}")
                    elif live.get(field) is not None:
                        _emit(f" no {cli_kw}")
            live_jg = set(live.get("igmp_join_groups") or [])
            want_jg = set(want["igmp_join_groups"])
            for g in sorted(live_jg - want_jg):
                _emit(f" no igmp join-group {g}")
            for g in sorted(want_jg - live_jg):
                _emit(f" igmp join-group {g}")
            live_sg = set(live.get("igmp_static_groups") or [])
            want_sg = set(want["igmp_static_groups"])
            for g in sorted(live_sg - want_sg):
                _emit(f" no igmp static-group {g}")
            for g in sorted(want_sg - live_sg):
                _emit(f" igmp static-group {g}")

            # BFD per-interface
            if want["bfd_interval"] != live.get("bfd_interval"):
                if want["bfd_interval"]:
                    bi = want["bfd_interval"]
                    _emit(
                        f" bfd interval {bi['interval']} min_rx {bi['min_rx']} "
                        f"multiplier {bi['multiplier']}"
                    )
                elif live.get("bfd_interval"):
                    _emit(" no bfd interval")
            if want["bfd_template"] != live.get("bfd_template"):
                if live.get("bfd_template") and not want["bfd_template"]:
                    _emit(f" no bfd template {live['bfd_template']}")
                if want["bfd_template"]:
                    _emit(f" bfd template {want['bfd_template']}")
            if want["bfd_echo"] != bool(live.get("bfd_echo")):
                _emit(" bfd echo" if want["bfd_echo"] else " no bfd echo")

            if not _is_bvi(name) and want["shutdown"] != bool(live.get("shutdown")):
                _emit(" shutdown" if want["shutdown"] else " no shutdown")

            if not sub_cmds:
                continue

            cmds = [f"interface {name}", *sub_cmds, "exit"]
            raw_cmds = [f"interface {name}", *raw_sub_cmds, "exit"]
            if is_mgmt:
                risks.append(
                    RiskFlag(
                        code="MGMT_INTERFACE",
                        severity=(
                            RiskSeverity.CRITICAL
                            if want["shutdown"] or want_ip != live_ip
                            else RiskSeverity.HIGH
                        ),
                        message=f"Modifying management interface {name}",
                        section=self.name,
                        commands=cmds,
                    )
                )

            self._unmasked_commands[f"interface {name}"] = raw_cmds
            changes.append(
                self.make_change(
                    action=ChangeAction.UPDATE,
                    section=self.name,
                    target=f"interface {name}",
                    commands=cmds,
                    before=_render_state_lines(live, mask_secrets=True),
                    after=_render_state_lines(want, mask_secrets=True),
                    phase="forward",
                    risks=risks,
                )
            )

        if prune_unmanaged:
            for name in sorted(current):
                if name in declared_names:
                    continue
                if any(matches_ignore_pattern(name, pat) for pat in ignore_patterns):
                    continue
                live = current[name]
                if not _is_deletable_logical(name) and not _is_configured_interface(live):
                    continue
                _plan_interface_removal(name, live, undeclared=True)

        if hard_blocked or unconfirmed:
            raise ConfigError(format_guarded_error(hard_blocked, unconfirmed))

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        commands: list[str] = []
        for change in plan.changes:
            if change.action == ChangeAction.NOOP:
                continue
            commands.extend(self._unmasked_commands.get(change.target, change.commands))
        try:
            output = session.send_config(commands) if commands else ""
        except Exception as exc:  # noqa: BLE001
            return SectionApplyResult(
                section=plan.section,
                phase=plan.phase,
                success=False,
                commands_sent=plan.commands(),
                error=str(exc),
            )
        return SectionApplyResult(
            section=plan.section,
            phase=plan.phase,
            success=True,
            commands_sent=plan.commands(),
            output=output,
        )

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[list[dict[str, Any]] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict) or not current:
            return None, [], []
        items: list[dict[str, Any]] = []
        secrets: list[ImportedSecret] = []
        for name in sorted(current):
            raw = current[name]
            if not isinstance(raw, dict):
                continue
            item: dict[str, Any] = {"name": name}
            for key in (
                "description",
                "vlan",
                "nameif",
                "security_level",
                "ip_address",
                "netmask",
                "standby_ip",
                "bridge_group",
                "channel_group",
                "lacp_port_priority",
                "lacp_max_bundle",
                "port_channel_min_bundle",
                "port_channel_load_balance",
                "ospf_cost",
                "ospf_network",
                "ospf_hello_interval",
                "ospf_dead_interval",
                "ospf_priority",
                "tunnel_source_interface",
                "tunnel_destination",
                "tunnel_mode",
                "tunnel_protection_ipsec_profile",
                "policy_route_map",
                "eigrp_hello_interval",
                "eigrp_hold_time",
                "eigrp_split_horizon",
                "eigrp_auth_mode",
                "pim_enabled",
                "pim_dr_priority",
                "pim_hello_interval",
                "pim_join_prune_interval",
                "pim_neighbor_filter",
                "igmp_enabled",
                "igmp_version",
                "igmp_query_interval",
                "igmp_query_max_response_time",
                "igmp_query_timeout",
                "igmp_limit",
                "igmp_access_group",
                "bfd_interval",
                "bfd_template",
            ):
                if raw.get(key) is not None:
                    item[key] = raw[key]
            for bkey in (
                "dhcp",
                "dhcp_setroute",
                "management_only",
                "shutdown",
                "pim_bsr_border",
                "bfd_echo",
            ):
                if raw.get(bkey):
                    item[bkey] = True
            for lkey in (
                "ipv6_addresses",
                "eigrp_summary_addresses",
                "igmp_join_groups",
                "igmp_static_groups",
            ):
                if raw.get(lkey):
                    item[lkey] = list(raw[lkey])
            if raw.get("eigrp_auth_key"):
                ak = dict(raw["eigrp_auth_key"])
                if is_asa_masked(ak.get("key")):
                    slug = re.sub(r"[^A-Za-z0-9]+", "_", name).upper().strip("_")
                    key_name = f"EIGRP_{slug}_AUTH_KEY"
                    ak["key"] = f"{{{{ secret:{key_name} }}}}"
                    secrets.append(
                        ImportedSecret(
                            section=self.name,
                            path=f"interface[{name}].eigrp_auth_key.key",
                            placeholder=f"{{{{ secret:{key_name} }}}}",
                            env_var=f"CARVE_SECRET_{key_name}",
                        )
                    )
                item["eigrp_auth_key"] = ak
            items.append(item)
        return (items if items else None), secrets, []
