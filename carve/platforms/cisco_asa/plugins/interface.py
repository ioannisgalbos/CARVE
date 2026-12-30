"""Tier-2 plugin for Cisco ASA interface configuration.

Safety design:
- Undeclared interfaces on the device (including Management0/0 and unused
  physical ports) are NEVER modified or deleted unless explicitly declared in YAML.
- Removing an interface requires explicit state: absent on that item.
- Physical interfaces cannot be deleted with 'no interface' on ASA; state: absent
  clears their logical config (no nameif, no ip address, shutdown).
  Subinterfaces (e.g. GigabitEthernet0/1.100) are deleted with 'no interface <name>'.
- Any change to Management0/0, any management-only interface, or an interface
  with nameif: management raises a MGMT_INTERFACE risk flag (HIGH/CRITICAL).
- On ASA 9.20, 'show running-config interface' omits 'no shutdown' for active
  interfaces and only prints 'shutdown' when administratively down.
"""

from __future__ import annotations

import re
from typing import Any

from carve.core.models import (
    Change,
    ChangeAction,
    ImportedSecret,
    RiskFlag,
    RiskSeverity,
    SectionPlan,
    ValidationIssue,
)
from carve.core.plugin import PlanContext, ValidationContext
from carve.platforms.cisco_asa.plugins._common import (
    AsaTier2Plugin,
    is_valid_ipv4,
    is_valid_ipv6_prefix,
    is_valid_netmask,
    parse_indented_blocks,
)
from carve.transport.session import SessionProtocol

_IFACE_NAME_RE = re.compile(
    r"^(?:GigabitEthernet|TenGigabitEthernet|FastEthernet|Ethernet|Management|Port-channel|Vlan|BVI|Loopback)"
    r"[0-9]+(?:/[0-9]+)*(?:\.[0-9]+)?$",
    re.IGNORECASE,
)


def _is_mgmt_interface(name: str, cfg: dict[str, Any] | None = None) -> bool:
    if name.lower().startswith("management"):
        return True
    if cfg:
        if cfg.get("management_only"):
            return True
        if str(cfg.get("nameif") or "").lower() == "management":
            return True
    return False


def _is_subinterface(name: str) -> bool:
    return "." in name


def parse_interfaces(output: str) -> dict[str, dict[str, Any]]:
    """Parse 'show running-config interface' into a dict keyed by interface name."""
    result: dict[str, dict[str, Any]] = {}
    for header, children in parse_indented_blocks(output, "interface "):
        name = header[len("interface ") :].strip()
        if not name:
            continue
        state: dict[str, Any] = {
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
            "channel_group": None,
            "ospf_cost": None,
            "ospf_network": None,
            "ospf_hello_interval": None,
            "ospf_dead_interval": None,
            "ospf_priority": None,
        }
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
            elif line.startswith("channel-group "):
                state["channel_group"] = line[len("channel-group ") :].strip()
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
        result[name] = state
    return result


def _render_state_lines(cfg: dict[str, Any]) -> list[str]:
    lines = [f"interface {cfg['name']}"]
    if cfg.get("description"):
        lines.append(f" description {cfg['description']}")
    if cfg.get("vlan") is not None:
        lines.append(f" vlan {cfg['vlan']}")
    if cfg.get("management_only"):
        lines.append(" management-only")
    if cfg.get("nameif"):
        lines.append(f" nameif {cfg['nameif']}")
    if cfg.get("security_level") is not None:
        lines.append(f" security-level {cfg['security_level']}")
    if cfg.get("dhcp"):
        cmd = " ip address dhcp setroute" if cfg.get("dhcp_setroute") else " ip address dhcp"
        lines.append(cmd)
    elif cfg.get("ip_address") and cfg.get("netmask"):
        cmd = f" ip address {cfg['ip_address']} {cfg['netmask']}"
        if cfg.get("standby_ip"):
            cmd += f" standby {cfg['standby_ip']}"
        lines.append(cmd)
    for v6 in sorted(cfg.get("ipv6_addresses") or []):
        lines.append(f" ipv6 address {v6}")
    if cfg.get("channel_group"):
        lines.append(f" channel-group {cfg['channel_group']}")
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
    if cfg.get("shutdown"):
        lines.append(" shutdown")
    else:
        lines.append(" no shutdown")
    return lines


class InterfacePlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA interfaces."""

    name = "interface"
    depends_on: tuple[str, ...] = ()

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA interface section",
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["name"],
                "properties": {
                    "name": {"type": "string", "minLength": 1},
                    "state": {"type": "string", "enum": ["present", "absent"]},
                    "description": {"type": ["string", "null"]},
                    "vlan": {"type": ["integer", "null"], "minimum": 1, "maximum": 4094},
                    "nameif": {"type": ["string", "null"], "maxLength": 48},
                    "security_level": {"type": ["integer", "null"], "minimum": 0, "maximum": 100},
                    "ip_address": {"type": ["string", "null"]},
                    "netmask": {"type": ["string", "null"]},
                    "standby_ip": {"type": ["string", "null"]},
                    "dhcp": {"type": "boolean"},
                    "dhcp_setroute": {"type": "boolean"},
                    "ipv6_addresses": {"type": "array", "items": {"type": "string"}},
                    "management_only": {"type": "boolean"},
                    "shutdown": {"type": "boolean"},
                    "channel_group": {"type": ["string", "null"]},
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
                },
            },
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, list):
            return [ValidationIssue(section=self.name, message="interface section must be a list")]

        seen_names: set[str] = set()
        seen_nameifs: set[str] = set()
        for idx, item in enumerate(desired):
            if not isinstance(item, dict):
                issues.append(
                    ValidationIssue(section=self.name, path=f"[{idx}]", message="must be a mapping")
                )
                continue
            name = item.get("name", "")
            if not _IFACE_NAME_RE.match(name):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].name",
                        message=f"Invalid Cisco ASA interface name {name!r}",
                    )
                )
            if name in seen_names:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].name",
                        message=f"Duplicate interface {name!r}",
                    )
                )
            seen_names.add(name)

            if item.get("state", "present") == "absent":
                continue

            nameif = item.get("nameif")
            if nameif:
                if nameif in seen_nameifs:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].nameif",
                            message=f"Duplicate nameif {nameif!r}",
                        )
                    )
                seen_nameifs.add(nameif)

            sec = item.get("security_level")
            if sec is not None:
                if not isinstance(sec, int) or isinstance(sec, bool) or not (0 <= sec <= 100):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].security_level",
                            message="security_level must be an integer between 0 and 100",
                        )
                    )
                if not nameif:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].security_level",
                            message="security_level requires nameif to be set",
                        )
                    )

            ip_addr = item.get("ip_address")
            mask = item.get("netmask")
            dhcp = bool(item.get("dhcp", False))
            if dhcp and (ip_addr or mask):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}]",
                        message="Cannot specify both dhcp and static ip_address/netmask",
                    )
                )
            if bool(ip_addr) != bool(mask):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}]",
                        message="ip_address and netmask must be provided together",
                    )
                )
            if ip_addr and not is_valid_ipv4(ip_addr):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].ip_address",
                        message=f"Invalid IPv4 address {ip_addr!r}",
                    )
                )
            if mask and not is_valid_netmask(mask):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].netmask",
                        message=f"Invalid IPv4 netmask {mask!r}",
                    )
                )
            standby = item.get("standby_ip")
            if standby and not is_valid_ipv4(standby):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].standby_ip",
                        message=f"Invalid IPv4 standby_ip {standby!r}",
                    )
                )
            for v6_idx, v6 in enumerate(item.get("ipv6_addresses") or []):
                if not is_valid_ipv6_prefix(v6):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].ipv6_addresses[{v6_idx}]",
                            message=f"Invalid IPv6 prefix {v6!r}",
                        )
                    )
            vlan = item.get("vlan")
            if vlan is not None and not _is_subinterface(name):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].vlan",
                        message=f"vlan is only valid on subinterfaces (got {name!r})",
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

        changes: list[Change] = []
        for raw_item in desired:
            name = raw_item["name"]
            state = raw_item.get("state", "present")
            live = current.get(name)

            if state == "absent":
                if live is None:
                    continue
                is_mgmt = _is_mgmt_interface(name, live)
                if _is_subinterface(name):
                    cmds = [f"no interface {name}"]
                else:
                    if (
                        live.get("nameif") is None
                        and live.get("ip_address") is None
                        and not live.get("dhcp")
                        and live.get("shutdown") is True
                    ):
                        continue
                    cmds = [
                        f"interface {name}",
                        " no nameif",
                        " no ip address",
                        " shutdown",
                        "exit",
                    ]
                risks = [
                    RiskFlag(
                        code="MGMT_INTERFACE" if is_mgmt else "REMOVAL",
                        severity=RiskSeverity.CRITICAL if is_mgmt else RiskSeverity.HIGH,
                        message=(
                            f"Clearing management interface {name} may lock out device access"
                            if is_mgmt
                            else f"Removing/clearing interface {name}"
                        ),
                        section=self.name,
                        commands=cmds,
                    )
                ]
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"interface {name}",
                        commands=cmds,
                        before=_render_state_lines(live),
                        after=[],
                        phase="reverse",
                        risks=risks,
                    )
                )
                continue

            want: dict[str, Any] = {
                "name": name,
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
                "channel_group": raw_item.get("channel_group"),
                "ospf_cost": raw_item.get("ospf_cost"),
                "ospf_network": raw_item.get("ospf_network"),
                "ospf_hello_interval": raw_item.get("ospf_hello_interval"),
                "ospf_dead_interval": raw_item.get("ospf_dead_interval"),
                "ospf_priority": raw_item.get("ospf_priority"),
            }
            if want["nameif"] and want["security_level"] is None:
                want["security_level"] = 100 if want["nameif"].lower() == "inside" else 0

            is_mgmt = _is_mgmt_interface(name, want) or _is_mgmt_interface(name, live)

            if live is None:
                cmds = _render_state_lines(want) + ["exit"]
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
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=f"interface {name}",
                        commands=cmds,
                        before=[],
                        after=_render_state_lines(want),
                        phase="forward",
                        risks=risks,
                    )
                )
                continue

            sub_cmds: list[str] = []
            risks = []

            if want["description"] != live.get("description"):
                if want["description"]:
                    sub_cmds.append(f" description {want['description']}")
                elif "description" in raw_item:
                    sub_cmds.append(" no description")

            if want["vlan"] != live.get("vlan"):
                if want["vlan"] is not None:
                    sub_cmds.append(f" vlan {want['vlan']}")
                elif "vlan" in raw_item and live.get("vlan") is not None:
                    sub_cmds.append(" no vlan")

            if want["management_only"] != bool(live.get("management_only")):
                if want["management_only"]:
                    sub_cmds.append(" management-only")
                elif "management_only" in raw_item:
                    sub_cmds.append(" no management-only")

            if want["nameif"] != live.get("nameif"):
                if want["nameif"]:
                    sub_cmds.append(f" nameif {want['nameif']}")
                elif "nameif" in raw_item:
                    sub_cmds.append(" no nameif")

            if want["nameif"] and want["security_level"] != live.get("security_level"):
                if want["security_level"] is not None:
                    sub_cmds.append(f" security-level {want['security_level']}")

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
                    sub_cmds.append(cmd)
                elif want["ip_address"] and want["netmask"]:
                    cmd = f" ip address {want['ip_address']} {want['netmask']}"
                    if want["standby_ip"]:
                        cmd += f" standby {want['standby_ip']}"
                    sub_cmds.append(cmd)
                elif ("ip_address" in raw_item or "dhcp" in raw_item) and (
                    live.get("ip_address") or live.get("dhcp")
                ):
                    sub_cmds.append(" no ip address")

            live_v6 = set(live.get("ipv6_addresses") or [])
            want_v6 = set(want["ipv6_addresses"])
            if "ipv6_addresses" in raw_item and live_v6 != want_v6:
                for addr in sorted(want_v6 - live_v6):
                    sub_cmds.append(f" ipv6 address {addr}")
                for addr in sorted(live_v6 - want_v6):
                    sub_cmds.append(f" no ipv6 address {addr}")

            if "channel_group" in raw_item and want["channel_group"] != live.get("channel_group"):
                if want["channel_group"]:
                    sub_cmds.append(f" channel-group {want['channel_group']}")
                elif live.get("channel_group"):
                    sub_cmds.append(" no channel-group")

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
                # ASA 9.20 omits default OSPF timers: hello 10, dead = 4 x hello.
                if field == "ospf_hello_interval" and live_val is None:
                    live_val = 10
                    if want_val is None:
                        want_val = 10
                if field == "ospf_dead_interval" and live_val is None:
                    live_hello = live.get("ospf_hello_interval")
                    live_val = 4 * (live_hello if live_hello is not None else 10)
                    if want_val is None:
                        want_val = live_val
                if want_val == live_val:
                    continue
                if want_val is not None:
                    sub_cmds.append(f" {cli_kw} {want_val}")
                elif live.get(field) is not None:
                    # ASA 9.20 requires the configured value when negating these.
                    if field in ("ospf_network", "ospf_dead_interval"):
                        sub_cmds.append(f" no {cli_kw} {live.get(field)}")
                    else:
                        sub_cmds.append(f" no {cli_kw}")

            if want["shutdown"] != bool(live.get("shutdown")):
                if want["shutdown"]:
                    sub_cmds.append(" shutdown")
                else:
                    sub_cmds.append(" no shutdown")

            if not sub_cmds:
                continue

            cmds = [f"interface {name}", *sub_cmds, "exit"]
            if is_mgmt:
                risks.append(
                    RiskFlag(
                        code="MGMT_INTERFACE",
                        severity=RiskSeverity.CRITICAL if want["shutdown"] else RiskSeverity.HIGH,
                        message=(
                            f"Modifying management interface {name} may impact management access"
                        ),
                        section=self.name,
                        commands=cmds,
                    )
                )
            elif want["shutdown"] and not live.get("shutdown"):
                risks.append(
                    RiskFlag(
                        code="INTERFACE_SHUTDOWN",
                        severity=RiskSeverity.HIGH,
                        message=f"Administratively shutting down interface {name}",
                        section=self.name,
                        commands=cmds,
                    )
                )
            else:
                risks.append(
                    RiskFlag(
                        code="INTERFACE_CHANGE",
                        severity=RiskSeverity.MEDIUM,
                        message=f"Modifying interface {name}",
                        section=self.name,
                        commands=cmds,
                    )
                )

            changes.append(
                self.make_change(
                    action=ChangeAction.UPDATE,
                    section=self.name,
                    target=f"interface {name}",
                    commands=cmds,
                    before=_render_state_lines(live),
                    after=_render_state_lines(want),
                    phase="forward",
                    risks=risks,
                )
            )

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[list[dict[str, Any]] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict) or not current:
            return None, [], []
        items: list[dict[str, Any]] = []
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
                "channel_group",
                "ospf_cost",
                "ospf_network",
                "ospf_hello_interval",
                "ospf_dead_interval",
                "ospf_priority",
            ):
                if raw.get(key) is not None:
                    item[key] = raw[key]
            for bkey in ("dhcp", "dhcp_setroute", "management_only", "shutdown"):
                if raw.get(bkey):
                    item[bkey] = True
            if raw.get("ipv6_addresses"):
                item["ipv6_addresses"] = list(raw["ipv6_addresses"])
            items.append(item)
        return (items if items else None), [], []
