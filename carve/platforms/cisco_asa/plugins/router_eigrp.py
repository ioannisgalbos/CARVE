"""Tier-2 plugin for Cisco ASA EIGRP routing processes.

Manages 'router eigrp <as-number>' blocks including router-id, auto-summary,
networks, passive-interface (default and per-interface), redistribution,
default-metric, administrative distance, and static neighbors.
Per-interface EIGRP tuning lives on the 'interface' section.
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
from carve.core.references import ExtractedReference, FieldReference
from carve.platforms.cisco_asa.plugins._common import (
    AsaTier2Plugin,
    is_valid_ipv4,
    is_valid_netmask,
    parse_indented_blocks,
)
from carve.transport.session import SessionProtocol

_PROC_RE = re.compile(r"^router eigrp\s+(\d+)$")
_RID_RE = re.compile(r"^eigrp router-id\s+(\S+)$")
_NET_RE = re.compile(r"^network\s+(\S+)(?:\s+(\S+))?$")
_PASSIVE_RE = re.compile(r"^(no\s+)?passive-interface\s+(\S+)$")
_DIST_RE = re.compile(r"^distance eigrp\s+(\d+)\s+(\d+)$")
_DEF_METRIC_RE = re.compile(
    r"^default-metric\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$"
)
_NEIGHBOR_RE = re.compile(r"^neighbor\s+(\S+)\s+interface\s+(\S+)$")
_REDIST_RE = re.compile(
    r"^redistribute\s+(connected|static|rip|isis|ospf|bgp)(?:\s+(\d+))?"
    r"(?:\s+metric\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+))?"
    r"(?:\s+route-map\s+(\S+))?$"
)


def parse_router_eigrp(output: str) -> dict[int, dict[str, Any]]:
    """Parse 'show running-config router eigrp'."""
    procs: dict[int, dict[str, Any]] = {}
    for header, children in parse_indented_blocks(output, "router eigrp "):
        m = _PROC_RE.match(header)
        if not m:
            continue
        asn = int(m.group(1))
        proc: dict[str, Any] = {
            "as_number": asn,
            "router_id": None,
            "auto_summary": False,
            "networks": [],
            "passive_interface_default": False,
            "passive_interfaces": [],
            "no_passive_interfaces": [],
            "redistribute": [],
            "default_metric": None,
            "distance": None,
            "neighbors": [],
        }
        for line in children:
            if line == "auto-summary":
                proc["auto_summary"] = True
                continue
            if line == "no auto-summary":
                proc["auto_summary"] = False
                continue
            if m_rid := _RID_RE.match(line):
                proc["router_id"] = m_rid.group(1)
            elif m_net := _NET_RE.match(line):
                entry: dict[str, Any] = {"address": m_net.group(1)}
                if m_net.group(2):
                    entry["mask"] = m_net.group(2)
                proc["networks"].append(entry)
            elif m_p := _PASSIVE_RE.match(line):
                neg = bool(m_p.group(1))
                iface = m_p.group(2)
                if iface == "default":
                    proc["passive_interface_default"] = not neg
                elif neg:
                    proc["no_passive_interfaces"].append(iface)
                else:
                    proc["passive_interfaces"].append(iface)
            elif m_d := _DIST_RE.match(line):
                proc["distance"] = {
                    "internal": int(m_d.group(1)),
                    "external": int(m_d.group(2)),
                }
            elif m_dm := _DEF_METRIC_RE.match(line):
                proc["default_metric"] = {
                    "bandwidth": int(m_dm.group(1)),
                    "delay": int(m_dm.group(2)),
                    "reliability": int(m_dm.group(3)),
                    "load": int(m_dm.group(4)),
                    "mtu": int(m_dm.group(5)),
                }
            elif m_n := _NEIGHBOR_RE.match(line):
                proc["neighbors"].append(
                    {"address": m_n.group(1), "interface": m_n.group(2)}
                )
            elif m_r := _REDIST_RE.match(line):
                r_rec: dict[str, Any] = {"protocol": m_r.group(1)}
                if m_r.group(2):
                    r_rec["process_id"] = int(m_r.group(2))
                if m_r.group(3):
                    r_rec["metric"] = {
                        "bandwidth": int(m_r.group(3)),
                        "delay": int(m_r.group(4)),
                        "reliability": int(m_r.group(5)),
                        "load": int(m_r.group(6)),
                        "mtu": int(m_r.group(7)),
                    }
                if m_r.group(8):
                    r_rec["route_map"] = m_r.group(8)
                proc["redistribute"].append(r_rec)
        procs[asn] = _norm_proc(proc)
    return procs


def _norm_metric(m: dict[str, Any] | None) -> dict[str, int] | None:
    if not m:
        return None
    return {
        "bandwidth": int(m["bandwidth"]),
        "delay": int(m["delay"]),
        "reliability": int(m["reliability"]),
        "load": int(m["load"]),
        "mtu": int(m["mtu"]),
    }


def _norm_proc(item: dict[str, Any]) -> dict[str, Any]:
    nets = []
    for n in item.get("networks") or []:
        rec: dict[str, Any] = {"address": str(n["address"])}
        if n.get("mask"):
            rec["mask"] = str(n["mask"])
        nets.append(rec)
    nets.sort(key=lambda x: (x["address"], x.get("mask", "")))

    redists = []
    for r in item.get("redistribute") or []:
        rr: dict[str, Any] = {"protocol": str(r["protocol"])}
        if r.get("process_id") is not None:
            rr["process_id"] = int(r["process_id"])
        if r.get("metric"):
            rr["metric"] = _norm_metric(r["metric"])
        if r.get("route_map"):
            rr["route_map"] = str(r["route_map"])
        redists.append(rr)
    redists.sort(key=lambda x: (x["protocol"], x.get("process_id", 0)))

    neighbors = sorted(
        [
            {"address": str(n["address"]), "interface": str(n["interface"])}
            for n in (item.get("neighbors") or [])
        ],
        key=lambda x: (x["address"], x["interface"]),
    )

    dist = item.get("distance")
    norm_dist = (
        {"internal": int(dist["internal"]), "external": int(dist["external"])}
        if dist
        else None
    )

    return {
        "as_number": int(item["as_number"]),
        "router_id": item.get("router_id") or None,
        "auto_summary": bool(item.get("auto_summary", False)),
        "networks": nets,
        "passive_interface_default": bool(item.get("passive_interface_default", False)),
        "passive_interfaces": sorted(set(item.get("passive_interfaces") or [])),
        "no_passive_interfaces": sorted(set(item.get("no_passive_interfaces") or [])),
        "redistribute": redists,
        "default_metric": _norm_metric(item.get("default_metric")),
        "distance": norm_dist,
        "neighbors": neighbors,
    }


def _net_cmd(n: dict[str, Any]) -> str:
    if n.get("mask"):
        return f"network {n['address']} {n['mask']}"
    return f"network {n['address']}"


def _redist_cmd(r: dict[str, Any]) -> str:
    parts = ["redistribute", r["protocol"]]
    if r.get("process_id") is not None:
        parts.append(str(r["process_id"]))
    if r.get("metric"):
        m = r["metric"]
        parts.extend(
            [
                "metric",
                str(m["bandwidth"]),
                str(m["delay"]),
                str(m["reliability"]),
                str(m["load"]),
                str(m["mtu"]),
            ]
        )
    if r.get("route_map"):
        parts.extend(["route-map", r["route_map"]])
    return " ".join(parts)


def _render_proc_add(p: dict[str, Any]) -> list[str]:
    cmds = [f"router eigrp {p['as_number']}"]
    if p["router_id"]:
        cmds.append(f" eigrp router-id {p['router_id']}")
    if p["auto_summary"]:
        cmds.append(" auto-summary")
    else:
        cmds.append(" no auto-summary")
    for n in p["networks"]:
        cmds.append(f" {_net_cmd(n)}")
    if p["passive_interface_default"]:
        cmds.append(" passive-interface default")
    for iface in p["passive_interfaces"]:
        cmds.append(f" passive-interface {iface}")
    for iface in p["no_passive_interfaces"]:
        cmds.append(f" no passive-interface {iface}")
    if p["default_metric"]:
        m = p["default_metric"]
        cmds.append(
            f" default-metric {m['bandwidth']} {m['delay']} "
            f"{m['reliability']} {m['load']} {m['mtu']}"
        )
    if p["distance"]:
        cmds.append(
            f" distance eigrp {p['distance']['internal']} {p['distance']['external']}"
        )
    for r in p["redistribute"]:
        cmds.append(f" {_redist_cmd(r)}")
    for nb in p["neighbors"]:
        cmds.append(f" neighbor {nb['address']} interface {nb['interface']}")
    cmds.append("exit")
    return cmds


def _render_proc_diff(live: dict[str, Any], want: dict[str, Any]) -> list[str]:
    body: list[str] = []
    if live["router_id"] != want["router_id"]:
        if want["router_id"]:
            body.append(f" eigrp router-id {want['router_id']}")
        else:
            body.append(" no eigrp router-id")

    if live["auto_summary"] != want["auto_summary"]:
        body.append(" auto-summary" if want["auto_summary"] else " no auto-summary")

    live_nets = {_net_cmd(n) for n in live["networks"]}
    want_nets = {_net_cmd(n) for n in want["networks"]}
    for cmd in sorted(live_nets - want_nets):
        body.append(f" no {cmd}")
    for cmd in sorted(want_nets - live_nets):
        body.append(f" {cmd}")

    if live["passive_interface_default"] != want["passive_interface_default"]:
        if want["passive_interface_default"]:
            body.append(" passive-interface default")
        else:
            body.append(" no passive-interface default")

    live_pi = set(live["passive_interfaces"])
    want_pi = set(want["passive_interfaces"])
    for iface in sorted(live_pi - want_pi):
        body.append(f" no passive-interface {iface}")
    for iface in sorted(want_pi - live_pi):
        body.append(f" passive-interface {iface}")

    live_npi = set(live["no_passive_interfaces"])
    want_npi = set(want["no_passive_interfaces"])
    for iface in sorted(live_npi - want_npi):
        if want["passive_interface_default"]:
            body.append(f" passive-interface {iface}")
    for iface in sorted(want_npi - live_npi):
        body.append(f" no passive-interface {iface}")

    if live["default_metric"] != want["default_metric"]:
        if want["default_metric"]:
            m = want["default_metric"]
            body.append(
                f" default-metric {m['bandwidth']} {m['delay']} "
                f"{m['reliability']} {m['load']} {m['mtu']}"
            )
        else:
            body.append(" no default-metric")

    if live["distance"] != want["distance"]:
        if want["distance"]:
            body.append(
                f" distance eigrp {want['distance']['internal']} {want['distance']['external']}"
            )
        else:
            body.append(" no distance eigrp")

    live_r = {_redist_cmd(r): r for r in live["redistribute"]}
    want_r = {_redist_cmd(r): r for r in want["redistribute"]}
    for cmd in sorted(set(live_r) - set(want_r)):
        r = live_r[cmd]
        base = f"no redistribute {r['protocol']}"
        if r.get("process_id") is not None:
            base += f" {r['process_id']}"
        body.append(f" {base}")
    for cmd in sorted(set(want_r) - set(live_r)):
        body.append(f" {cmd}")

    live_nb = {(n["address"], n["interface"]) for n in live["neighbors"]}
    want_nb = {(n["address"], n["interface"]) for n in want["neighbors"]}
    for addr, iface in sorted(live_nb - want_nb):
        body.append(f" no neighbor {addr} interface {iface}")
    for addr, iface in sorted(want_nb - live_nb):
        body.append(f" neighbor {addr} interface {iface}")

    if not body:
        return []
    return [f"router eigrp {want['as_number']}", *body, "exit"]


def _as_list(desired: Any) -> list[dict[str, Any]]:
    if desired is None:
        return []
    if isinstance(desired, dict):
        return [desired]
    if isinstance(desired, list):
        return [x for x in desired if isinstance(x, dict)]
    return []


_METRIC_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["bandwidth", "delay", "reliability", "load", "mtu"],
    "properties": {
        "bandwidth": {"type": "integer", "minimum": 1, "maximum": 4294967295},
        "delay": {"type": "integer", "minimum": 0, "maximum": 4294967295},
        "reliability": {"type": "integer", "minimum": 0, "maximum": 255},
        "load": {"type": "integer", "minimum": 1, "maximum": 255},
        "mtu": {"type": "integer", "minimum": 1, "maximum": 65535},
    },
}

_PROC_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["as_number"],
    "properties": {
        "as_number": {"type": "integer", "minimum": 1, "maximum": 65535},
        "router_id": {"type": "string", "minLength": 1},
        "auto_summary": {"type": "boolean"},
        "networks": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["address"],
                "properties": {
                    "address": {"type": "string", "minLength": 1},
                    "mask": {"type": "string", "minLength": 1},
                },
            },
        },
        "passive_interface_default": {"type": "boolean"},
        "passive_interfaces": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "no_passive_interfaces": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "redistribute": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["protocol"],
                "properties": {
                    "protocol": {
                        "type": "string",
                        "enum": ["connected", "static", "ospf", "bgp", "rip", "isis"],
                    },
                    "process_id": {"type": "integer", "minimum": 1, "maximum": 65535},
                    "metric": _METRIC_SCHEMA,
                    "route_map": {"type": "string", "minLength": 1},
                },
            },
        },
        "default_metric": _METRIC_SCHEMA,
        "distance": {
            "type": "object",
            "additionalProperties": False,
            "required": ["internal", "external"],
            "properties": {
                "internal": {"type": "integer", "minimum": 1, "maximum": 255},
                "external": {"type": "integer", "minimum": 1, "maximum": 255},
            },
        },
        "neighbors": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["address", "interface"],
                "properties": {
                    "address": {"type": "string", "minLength": 1},
                    "interface": {"type": "string", "minLength": 1},
                },
            },
        },
        "state": {"type": "string", "enum": ["present", "absent"]},
    },
}


class RouterEigrpPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA EIGRP routing processes."""

    name = "router-eigrp"
    field_references: tuple[FieldReference, ...] = (
        FieldReference(
            target_section="route-map",
            extractor=lambda desired: RouterEigrpPlugin._extract_route_map_refs(desired),
        ),
    )
    depends_on: tuple[str, ...] = ("interface", "route-map", "prefix-list")

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA router-eigrp section",
            "oneOf": [
                _PROC_SCHEMA,
                {"type": "array", "items": _PROC_SCHEMA},
            ],
        }

    @staticmethod
    def _extract_route_map_refs(desired: Any) -> list[ExtractedReference]:
        if desired is None:
            return []
        procs = desired if isinstance(desired, list) else [desired]
        refs: list[ExtractedReference] = []
        for idx, proc in enumerate(procs):
            if not isinstance(proc, dict) or proc.get("state", "present") == "absent":
                continue
            as_num = proc.get("as_number", f"[{idx}]")
            for r_idx, red in enumerate(proc.get("redistribute") or []):
                if isinstance(red, dict):
                    rm = red.get("route_map")
                    if isinstance(rm, str) and rm.strip():
                        refs.append(
                            ExtractedReference(
                                value=rm.strip(),
                                item=f"router eigrp {as_num}",
                                field="redistribute.route_map",
                                path=f"[{idx}].redistribute[{r_idx}].route_map",
                            )
                        )
        return refs

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, (dict, list)):
            return [
                ValidationIssue(
                    section=self.name,
                    message="router-eigrp must be a mapping or list of mappings",
                )
            ]
        seen: set[int] = set()
        for idx, item in enumerate(_as_list(desired)):
            asn = item.get("as_number")
            if not isinstance(asn, int) or not (1 <= asn <= 65535):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].as_number",
                        message="as_number must be an integer 1..65535",
                    )
                )
                continue
            if asn in seen:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].as_number",
                        message=f"Duplicate EIGRP AS {asn}",
                    )
                )
            seen.add(asn)
            rid = item.get("router_id")
            if rid is not None and not is_valid_ipv4(rid):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].router_id",
                        message=f"Invalid IPv4 router_id: {rid!r}",
                    )
                )
            for n_idx, net in enumerate(item.get("networks") or []):
                if not is_valid_ipv4(net.get("address")):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].networks[{n_idx}].address",
                            message=f"Invalid IPv4 network address: {net.get('address')!r}",
                        )
                    )
                if net.get("mask") is not None and not is_valid_netmask(net.get("mask")):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].networks[{n_idx}].mask",
                            message=f"Invalid subnet mask: {net.get('mask')!r}",
                        )
                    )
            for nb_idx, nb in enumerate(item.get("neighbors") or []):
                if not is_valid_ipv4(nb.get("address")):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].neighbors[{nb_idx}].address",
                            message=f"Invalid neighbor IPv4 address: {nb.get('address')!r}",
                        )
                    )
            for r_idx, r in enumerate(item.get("redistribute") or []):
                if r.get("protocol") in ("ospf", "bgp") and r.get("process_id") is None:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].redistribute[{r_idx}].process_id",
                            message=f"redistribute {r.get('protocol')} requires process_id",
                        )
                    )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[int, dict[str, Any]]:
        return parse_router_eigrp(session.send_command("show running-config router eigrp"))

    def plan(
        self,
        desired: Any,
        current: dict[int, dict[str, Any]],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        want_procs: dict[int, dict[str, Any]] = {}
        absent_asns: set[int] = set()
        for item in _as_list(desired):
            asn = int(item["as_number"])
            if item.get("state") == "absent":
                absent_asns.add(asn)
            else:
                want_procs[asn] = _norm_proc(item)

        changes: list[Change] = []
        for asn in sorted(want_procs):
            wp = want_procs[asn]
            lp = current.get(asn)
            target = f"router eigrp {asn}"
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
                                    f"Removing EIGRP network statements from AS {asn} "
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

        del_asns = (set(current) - set(want_procs)) | (absent_asns & set(current))
        for asn in sorted(del_asns, reverse=True):
            cmd = f"no router eigrp {asn}"
            changes.append(
                self.make_change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target=f"router eigrp {asn}",
                    commands=[cmd],
                    before=_render_proc_add(current[asn]),
                    after=[],
                    phase="reverse",
                    risks=[
                        RiskFlag(
                            code="ROUTING",
                            severity=RiskSeverity.HIGH,
                            message=(
                                f"Removing EIGRP process {asn} drops all "
                                "EIGRP adjacencies and routes"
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
        for asn in sorted(current):
            p = current[asn]
            rec: dict[str, Any] = {"as_number": asn}
            if p.get("router_id"):
                rec["router_id"] = p["router_id"]
            if p.get("auto_summary"):
                rec["auto_summary"] = True
            if p.get("networks"):
                rec["networks"] = list(p["networks"])
            if p.get("passive_interface_default"):
                rec["passive_interface_default"] = True
            if p.get("passive_interfaces"):
                rec["passive_interfaces"] = list(p["passive_interfaces"])
            if p.get("no_passive_interfaces"):
                rec["no_passive_interfaces"] = list(p["no_passive_interfaces"])
            if p.get("redistribute"):
                rec["redistribute"] = list(p["redistribute"])
            if p.get("default_metric"):
                rec["default_metric"] = dict(p["default_metric"])
            if p.get("distance"):
                rec["distance"] = dict(p["distance"])
            if p.get("neighbors"):
                rec["neighbors"] = list(p["neighbors"])
            exported.append(rec)
        if len(exported) == 1:
            return exported[0], [], []
        return exported, [], []
