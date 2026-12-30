"""Tier-2 plugin for Cisco ASA OSPF routing processes ('router ospf <id>').

Supports both a single-process mapping (convenient for the common single-OSPF
deployment) and a list of process mappings (for multi-process ASA configs).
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
    is_valid_netmask,
    parse_indented_blocks,
)
from carve.transport.session import SessionProtocol

_OSPF_HDR_RE = re.compile(r"^router ospf\s+(\d+)$")
_NET_RE = re.compile(r"^network\s+(\S+)\s+(\S+)\s+area\s+(\S+)$")
_AREA_AUTH_RE = re.compile(r"^area\s+(\S+)\s+authentication(?:\s+(\S+))?$")
_REDIST_RE = re.compile(r"^redistribute\s+(\S+)(.*)$")


def _norm_area(val: Any) -> str:
    return str(val).strip()


def parse_router_ospf(output: str) -> dict[int, dict[str, Any]]:
    """Parse 'show running-config router ospf' keyed by process_id."""
    procs: dict[int, dict[str, Any]] = {}
    for header, children in parse_indented_blocks(output, "router ospf "):
        m = _OSPF_HDR_RE.match(header)
        if not m:
            continue
        pid = int(m.group(1))
        state: dict[str, Any] = {
            "process_id": pid,
            "router_id": None,
            "networks": [],
            "passive_interfaces": [],
            "passive_interface_default": False,
            "default_information_originate": False,
            "default_information_always": False,
            "default_information_route_map": None,
            "log_adj_changes": False,
            "areas": [],
            "redistribute": [],
        }
        for line in children:
            norm = " ".join(line.split())
            if norm.startswith("router-id "):
                state["router_id"] = norm.split()[1]
            elif norm == "passive-interface default":
                state["passive_interface_default"] = True
            elif norm.startswith("passive-interface "):
                iface = norm.split()[1]
                if iface not in state["passive_interfaces"]:
                    state["passive_interfaces"].append(iface)
            elif norm.startswith("default-information originate"):
                state["default_information_originate"] = True
                parts = norm.split()
                if "always" in parts:
                    state["default_information_always"] = True
                if "route-map" in parts:
                    idx = parts.index("route-map")
                    if idx + 1 < len(parts):
                        state["default_information_route_map"] = parts[idx + 1]
            elif norm.startswith("log-adj-changes"):
                state["log_adj_changes"] = True
            else:
                m_net = _NET_RE.match(norm)
                if m_net:
                    state["networks"].append(
                        {
                            "prefix": m_net.group(1),
                            "netmask": m_net.group(2),
                            "area": m_net.group(3),
                        }
                    )
                    continue
                m_area = _AREA_AUTH_RE.match(norm)
                if m_area:
                    state["areas"].append(
                        {
                            "area": m_area.group(1),
                            "authentication": m_area.group(2) or "simple",
                        }
                    )
                    continue
                m_red = _REDIST_RE.match(norm)
                if m_red:
                    proto = m_red.group(1)
                    rest = m_red.group(2).split()
                    rec: dict[str, Any] = {"protocol": proto}
                    if "subnets" in rest:
                        rec["subnets"] = True
                    if "metric" in rest:
                        idx = rest.index("metric")
                        if idx + 1 < len(rest) and rest[idx + 1].isdigit():
                            rec["metric"] = int(rest[idx + 1])
                    if "metric-type" in rest:
                        idx = rest.index("metric-type")
                        if idx + 1 < len(rest) and rest[idx + 1].isdigit():
                            rec["metric_type"] = int(rest[idx + 1])
                    if "route-map" in rest:
                        idx = rest.index("route-map")
                        if idx + 1 < len(rest):
                            rec["route_map"] = rest[idx + 1]
                    state["redistribute"].append(rec)

        state["passive_interfaces"].sort()
        state["networks"].sort(key=lambda n: (n["prefix"], n["netmask"], n["area"]))
        state["areas"].sort(key=lambda a: a["area"])
        state["redistribute"].sort(key=lambda r: r["protocol"])
        procs[pid] = state
    return procs


def _norm_proc(item: dict[str, Any]) -> dict[str, Any]:
    nets = sorted(
        [
            {
                "prefix": str(n["prefix"]),
                "netmask": str(n["netmask"]),
                "area": _norm_area(n["area"]),
            }
            for n in (item.get("networks") or [])
        ],
        key=lambda n: (n["prefix"], n["netmask"], n["area"]),
    )
    areas = sorted(
        [
            {
                "area": _norm_area(a["area"]),
                "authentication": str(a.get("authentication", "message-digest")),
            }
            for a in (item.get("areas") or [])
        ],
        key=lambda a: a["area"],
    )
    redists: list[dict[str, Any]] = []
    for r in item.get("redistribute") or []:
        rec: dict[str, Any] = {"protocol": str(r["protocol"])}
        if r.get("subnets"):
            rec["subnets"] = True
        if r.get("metric") is not None:
            rec["metric"] = int(r["metric"])
        if r.get("metric_type") is not None:
            rec["metric_type"] = int(r["metric_type"])
        if r.get("route_map"):
            rec["route_map"] = str(r["route_map"])
        redists.append(rec)
    redists.sort(key=lambda r: r["protocol"])

    return {
        "process_id": int(item["process_id"]),
        "router_id": item.get("router_id"),
        "networks": nets,
        "passive_interfaces": sorted(str(p) for p in (item.get("passive_interfaces") or [])),
        "passive_interface_default": bool(item.get("passive_interface_default", False)),
        "default_information_originate": bool(item.get("default_information_originate", False)),
        "default_information_always": bool(item.get("default_information_always", False)),
        "default_information_route_map": item.get("default_information_route_map"),
        "log_adj_changes": bool(item.get("log_adj_changes", False)),
        "areas": areas,
        "redistribute": redists,
    }


def _render_redist(r: dict[str, Any]) -> str:
    parts = ["redistribute", r["protocol"]]
    if r.get("metric") is not None:
        parts.extend(["metric", str(r["metric"])])
    if r.get("metric_type") is not None:
        parts.extend(["metric-type", str(r["metric_type"])])
    if r.get("subnets"):
        parts.append("subnets")
    if r.get("route_map"):
        parts.extend(["route-map", r["route_map"]])
    return " ".join(parts)


def _render_default_info(p: dict[str, Any]) -> str:
    parts = ["default-information", "originate"]
    if p.get("default_information_always"):
        parts.append("always")
    if p.get("default_information_route_map"):
        parts.extend(["route-map", p["default_information_route_map"]])
    return " ".join(parts)


def _render_area_auth(a: dict[str, Any]) -> str:
    if a["authentication"] == "simple":
        return f"area {a['area']} authentication"
    return f"area {a['area']} authentication {a['authentication']}"


def _render_proc_lines(p: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    if p.get("router_id"):
        lines.append(f"router-id {p['router_id']}")
    for n in p["networks"]:
        lines.append(f"network {n['prefix']} {n['netmask']} area {n['area']}")
    for a in p["areas"]:
        lines.append(_render_area_auth(a))
    if p.get("passive_interface_default"):
        lines.append("passive-interface default")
    for iface in p["passive_interfaces"]:
        lines.append(f"passive-interface {iface}")
    for r in p["redistribute"]:
        lines.append(_render_redist(r))
    if p.get("default_information_originate"):
        lines.append(_render_default_info(p))
    if p.get("log_adj_changes"):
        lines.append("log-adj-changes")
    return lines


def _render_proc_add(p: dict[str, Any]) -> list[str]:
    return [f"router ospf {p['process_id']}", *[f" {ln}" for ln in _render_proc_lines(p)], "exit"]


def _render_proc_diff(live: dict[str, Any], want: dict[str, Any]) -> list[str]:
    body: list[str] = []
    if live.get("router_id") != want.get("router_id"):
        if want.get("router_id"):
            body.append(f" router-id {want['router_id']}")
        elif live.get("router_id"):
            body.append(" no router-id")

    live_nets = {(n["prefix"], n["netmask"], n["area"]) for n in live["networks"]}
    want_nets = {(n["prefix"], n["netmask"], n["area"]) for n in want["networks"]}
    for pfx, mask, area in sorted(live_nets - want_nets):
        body.append(f" no network {pfx} {mask} area {area}")
    for pfx, mask, area in sorted(want_nets - live_nets):
        body.append(f" network {pfx} {mask} area {area}")

    live_areas = {a["area"]: a for a in live["areas"]}
    want_areas = {a["area"]: a for a in want["areas"]}
    for area in sorted(set(live_areas) - set(want_areas)):
        body.append(f" no {_render_area_auth(live_areas[area])}")
    for area in sorted(want_areas):
        if live_areas.get(area) != want_areas[area]:
            body.append(f" {_render_area_auth(want_areas[area])}")

    if live["passive_interface_default"] != want["passive_interface_default"]:
        body.append(
            " passive-interface default"
            if want["passive_interface_default"]
            else " no passive-interface default"
        )

    live_pif = set(live["passive_interfaces"])
    want_pif = set(want["passive_interfaces"])
    for iface in sorted(live_pif - want_pif):
        body.append(f" no passive-interface {iface}")
    for iface in sorted(want_pif - live_pif):
        body.append(f" passive-interface {iface}")

    live_red = {r["protocol"]: r for r in live["redistribute"]}
    want_red = {r["protocol"]: r for r in want["redistribute"]}
    for proto in sorted(set(live_red) - set(want_red)):
        body.append(f" no redistribute {proto}")
    for proto in sorted(want_red):
        if live_red.get(proto) != want_red[proto]:
            body.append(f" {_render_redist(want_red[proto])}")

    live_di = (
        live["default_information_originate"],
        live["default_information_always"],
        live["default_information_route_map"],
    )
    want_di = (
        want["default_information_originate"],
        want["default_information_always"],
        want["default_information_route_map"],
    )
    if live_di != want_di:
        if want["default_information_originate"]:
            body.append(f" {_render_default_info(want)}")
        else:
            body.append(" no default-information originate")

    if live["log_adj_changes"] != want["log_adj_changes"]:
        body.append(" log-adj-changes" if want["log_adj_changes"] else " no log-adj-changes")

    if not body:
        return []
    return [f"router ospf {want['process_id']}", *body, "exit"]


def _proc_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["process_id"],
        "properties": {
            "process_id": {"type": "integer", "minimum": 1, "maximum": 65535},
            "router_id": {"type": ["string", "null"]},
            "networks": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["prefix", "netmask", "area"],
                    "properties": {
                        "prefix": {"type": "string"},
                        "netmask": {"type": "string"},
                        "area": {"type": ["integer", "string"]},
                    },
                },
            },
            "passive_interfaces": {"type": "array", "items": {"type": "string"}},
            "passive_interface_default": {"type": "boolean"},
            "default_information_originate": {"type": "boolean"},
            "default_information_always": {"type": "boolean"},
            "default_information_route_map": {"type": ["string", "null"]},
            "log_adj_changes": {"type": "boolean"},
            "areas": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["area"],
                    "properties": {
                        "area": {"type": ["integer", "string"]},
                        "authentication": {"type": "string", "enum": ["message-digest", "simple"]},
                    },
                },
            },
            "redistribute": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["protocol"],
                    "properties": {
                        "protocol": {"type": "string", "minLength": 1},
                        "subnets": {"type": "boolean"},
                        "metric": {"type": "integer", "minimum": 0, "maximum": 16777214},
                        "metric_type": {"type": "integer", "enum": [1, 2]},
                        "route_map": {"type": "string"},
                    },
                },
            },
            "state": {"type": "string", "enum": ["present", "absent"]},
        },
    }


class RouterOspfPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA OSPF routing processes."""

    name = "router-ospf"
    depends_on: tuple[str, ...] = ("interface", "route-map", "prefix-list")

    def schema(self) -> dict[str, Any]:
        ps = _proc_schema()
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA router-ospf section",
            "oneOf": [
                ps,
                {"type": "array", "items": ps},
            ],
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        items = [desired] if isinstance(desired, dict) else desired
        if not isinstance(items, list):
            return [
                ValidationIssue(
                    section=self.name,
                    message="router-ospf must be a process mapping or list of process mappings",
                )
            ]

        seen: set[int] = set()
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                issues.append(
                    ValidationIssue(section=self.name, path=f"[{idx}]", message="must be a mapping")
                )
                continue
            if item.get("passive_interfaces") or item.get("passive_interface_default"):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}]",
                        message=(
                            "Cisco ASA does not support 'passive-interface' under 'router ospf'; "
                            "remove passive_interfaces / passive_interface_default"
                        ),
                    )
                )
            pid = item.get("process_id")
            if not isinstance(pid, int) or isinstance(pid, bool) or not (1 <= pid <= 65535):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].process_id",
                        message="process_id must be an integer between 1 and 65535",
                    )
                )
                continue
            if pid in seen:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].process_id",
                        message=f"Duplicate OSPF process_id {pid}",
                    )
                )
            seen.add(pid)
            rid = item.get("router_id")
            if rid is not None and not is_valid_ipv4(rid):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].router_id",
                        message=f"Invalid OSPF router_id {rid!r}",
                    )
                )
            for nidx, net in enumerate(item.get("networks") or []):
                if not is_valid_ipv4(net.get("prefix")):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].networks[{nidx}].prefix",
                            message=f"Invalid IPv4 network prefix {net.get('prefix')!r}",
                        )
                    )
                if not is_valid_netmask(net.get("netmask")):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].networks[{nidx}].netmask",
                            message=f"Invalid IPv4 netmask {net.get('netmask')!r}",
                        )
                    )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[int, dict[str, Any]]:
        return parse_router_ospf(session.send_command("show running-config router ospf"))

    def plan(
        self,
        desired: Any,
        current: dict[int, dict[str, Any]],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        items = [desired] if isinstance(desired, dict) else list(desired)
        want_procs: dict[int, dict[str, Any]] = {}
        absent_procs: set[int] = set()
        for item in items:
            pid = int(item["process_id"])
            if item.get("state") == "absent":
                absent_procs.add(pid)
            else:
                want_procs[pid] = _norm_proc(item)

        changes: list[Change] = []
        for pid in sorted(want_procs):
            wp = want_procs[pid]
            lp = current.get(pid)
            target = f"router ospf {pid}"
            if lp is None:
                cmds = _render_proc_add(wp)
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=target,
                        commands=cmds,
                        before=[],
                        after=cmds,
                        phase="forward",
                    )
                )
            elif lp != wp:
                cmds = _render_proc_diff(lp, wp)
                if cmds:
                    risks: list[RiskFlag] = []
                    if any(c.strip().startswith("no network ") for c in cmds):
                        risks.append(
                            RiskFlag(
                                code="ROUTING",
                                severity=RiskSeverity.HIGH,
                                message=(
                                    f"Removing OSPF network statements from process {pid} "
                                    "may drop adjacencies"
                                ),
                                section=self.name,
                                commands=cmds,
                            )
                        )
                    changes.append(
                        self.make_change(
                            action=ChangeAction.UPDATE,
                            section=self.name,
                            target=target,
                            commands=cmds,
                            before=_render_proc_add(lp),
                            after=_render_proc_add(wp),
                            phase="forward",
                            risks=risks,
                        )
                    )

        del_pids = (set(current) - set(want_procs)) | (absent_procs & set(current))
        for pid in sorted(del_pids, reverse=True):
            cmd = f"no router ospf {pid}"
            changes.append(
                self.make_change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target=f"router ospf {pid}",
                    commands=[cmd],
                    before=_render_proc_add(current[pid]),
                    after=[],
                    phase="reverse",
                    risks=[
                        RiskFlag(
                            code="ROUTING",
                            severity=RiskSeverity.HIGH,
                            message=(
                                f"Removing OSPF process {pid} drops all "
                                "OSPF adjacencies and routes"
                            ),
                            section=self.name,
                            commands=[cmd],
                        )
                    ],
                )
            )

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | list[dict[str, Any]] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict) or not current:
            return None, [], []
        exported: list[dict[str, Any]] = []
        for pid in sorted(current):
            p = current[pid]
            rec: dict[str, Any] = {"process_id": pid}
            if p.get("router_id"):
                rec["router_id"] = p["router_id"]
            if p.get("networks"):
                rec["networks"] = list(p["networks"])
            if p.get("passive_interface_default"):
                rec["passive_interface_default"] = True
            if p.get("passive_interfaces"):
                rec["passive_interfaces"] = list(p["passive_interfaces"])
            if p.get("areas"):
                rec["areas"] = list(p["areas"])
            if p.get("redistribute"):
                rec["redistribute"] = list(p["redistribute"])
            if p.get("default_information_originate"):
                rec["default_information_originate"] = True
                if p.get("default_information_always"):
                    rec["default_information_always"] = True
                if p.get("default_information_route_map"):
                    rec["default_information_route_map"] = p["default_information_route_map"]
            if p.get("log_adj_changes"):
                rec["log_adj_changes"] = True
            exported.append(rec)
        if len(exported) == 1:
            return exported[0], [], []
        return exported, [], []
