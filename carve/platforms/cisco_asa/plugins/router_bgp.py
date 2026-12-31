"""Tier-2 plugin for Cisco ASA BGP routing ('router bgp <ASN>').

Manages global BGP parameters and the nested 'address-family ipv4 unicast'
submode (neighbors with remote-as, description, activate, route-maps,
prefix-lists, ebgp-multihop, timers, masked MD5 password; networks;
redistribution).
"""

from __future__ import annotations

import re
from typing import Any

from carve.core.models import (
    REDACTED,
    Change,
    ChangeAction,
    ImportedSecret,
    RiskFlag,
    RiskSeverity,
    SectionApplyResult,
    SectionPlan,
    ValidationIssue,
    secret_env_var,
    secret_placeholder,
)
from carve.core.plugin import PlanContext, ValidationContext
from carve.platforms.cisco_asa.plugins._common import (
    AsaTier2Plugin,
    is_valid_ipv4,
    is_valid_netmask,
    secrets_match,
)
from carve.transport.session import SessionProtocol

_BGP_HDR_RE = re.compile(r"^router bgp\s+(\d+)$")
_NBR_REMOTE_AS_RE = re.compile(r"^neighbor\s+(\S+)\s+remote-as\s+(\d+)$")
_NBR_DESC_RE = re.compile(r"^neighbor\s+(\S+)\s+description\s+(.+)$")
_NBR_ACTIVATE_RE = re.compile(r"^neighbor\s+(\S+)\s+activate$")
_NBR_RM_RE = re.compile(r"^neighbor\s+(\S+)\s+route-map\s+(\S+)\s+(in|out)$")
_NBR_PL_RE = re.compile(r"^neighbor\s+(\S+)\s+prefix-list\s+(\S+)\s+(in|out)$")
_NBR_EBGP_RE = re.compile(r"^neighbor\s+(\S+)\s+ebgp-multihop(?:\s+(\d+))?$")
_NBR_PASS_RE = re.compile(r"^neighbor\s+(\S+)\s+password\s+(?:[08]\s+)?(.+)$")
_NBR_TIMERS_RE = re.compile(r"^neighbor\s+(\S+)\s+timers\s+(\d+\s+\d+(?:\s+\d+)?)$")
_NBR_NHS_RE = re.compile(r"^neighbor\s+(\S+)\s+next-hop-self$")
_NBR_SOFT_RE = re.compile(r"^neighbor\s+(\S+)\s+soft-reconfiguration inbound$")
_NBR_BFD_RE = re.compile(
    r"^neighbor\s+(\S+)\s+fall-over\s+bfd(?:\s+(single-hop|multi-hop))?$"
)
_BGP_NET_RE = re.compile(r"^network\s+(\S+)(?:\s+mask\s+(\S+))?(?:\s+route-map\s+(\S+))?$")
_BGP_REDIST_RE = re.compile(r"^redistribute\s+(\S+)(?:\s+route-map\s+(\S+))?$")


def _new_neighbor(addr: str) -> dict[str, Any]:
    return {
        "address": addr,
        "remote_as": None,
        "description": None,
        "activate": False,
        "ebgp_multihop": None,
        "password": None,
        "route_map_in": None,
        "route_map_out": None,
        "prefix_list_in": None,
        "prefix_list_out": None,
        "next_hop_self": False,
        "soft_reconfiguration_inbound": False,
        "fall_over_bfd": None,
        "timers": None,
    }


def parse_router_bgp(output: str) -> dict[str, Any] | None:
    """Parse 'show running-config router bgp' into a normalized dict (or None)."""
    asn: int | None = None
    in_bgp = False
    in_ipv4_af = False

    state: dict[str, Any] = {
        "asn": None,
        "router_id": None,
        "log_neighbor_changes": False,
        "timers": None,
        "ipv4_unicast": {
            "neighbors": {},
            "networks": [],
            "redistribute": [],
            "auto_summary": False,
            "synchronization": False,
        },
    }

    for raw in (output or "").splitlines():
        line = raw.rstrip()
        stripped = " ".join(line.strip().split())
        if not stripped or stripped == "!":
            if not line.startswith(" "):
                in_bgp = False
                in_ipv4_af = False
            continue

        if not line[0].isspace():
            m = _BGP_HDR_RE.match(stripped)
            if m:
                asn = int(m.group(1))
                state["asn"] = asn
                in_bgp = True
                in_ipv4_af = False
            else:
                in_bgp = False
                in_ipv4_af = False
            continue

        if not in_bgp:
            continue

        if stripped == "address-family ipv4 unicast":
            in_ipv4_af = True
            continue
        if stripped == "exit-address-family":
            in_ipv4_af = False
            continue
        if stripped.startswith("address-family "):
            in_ipv4_af = False
            continue

        if not in_ipv4_af:
            if stripped == "bgp log-neighbor-changes":
                state["log_neighbor_changes"] = True
            elif stripped.startswith("bgp router-id "):
                state["router_id"] = stripped.split()[2]
            elif stripped.startswith("timers bgp "):
                parts = stripped.split()
                if len(parts) >= 4 and parts[2].isdigit() and parts[3].isdigit():
                    state["timers"] = {"keepalive": int(parts[2]), "holdtime": int(parts[3])}
            continue

        # Inside address-family ipv4 unicast
        af = state["ipv4_unicast"]
        nbrs: dict[str, dict[str, Any]] = af["neighbors"]

        if stripped == "auto-summary":
            af["auto_summary"] = True
        elif stripped == "no auto-summary":
            af["auto_summary"] = False
        elif stripped == "synchronization":
            af["synchronization"] = True
        elif stripped == "no synchronization":
            af["synchronization"] = False
        elif m := _NBR_REMOTE_AS_RE.match(stripped):
            nbrs.setdefault(m.group(1), _new_neighbor(m.group(1)))["remote_as"] = int(m.group(2))
        elif m := _NBR_DESC_RE.match(stripped):
            nbrs.setdefault(m.group(1), _new_neighbor(m.group(1)))["description"] = m.group(2)
        elif m := _NBR_ACTIVATE_RE.match(stripped):
            nbrs.setdefault(m.group(1), _new_neighbor(m.group(1)))["activate"] = True
        elif m := _NBR_RM_RE.match(stripped):
            key = "route_map_in" if m.group(3) == "in" else "route_map_out"
            nbrs.setdefault(m.group(1), _new_neighbor(m.group(1)))[key] = m.group(2)
        elif m := _NBR_PL_RE.match(stripped):
            key = "prefix_list_in" if m.group(3) == "in" else "prefix_list_out"
            nbrs.setdefault(m.group(1), _new_neighbor(m.group(1)))[key] = m.group(2)
        elif m := _NBR_EBGP_RE.match(stripped):
            nbrs.setdefault(m.group(1), _new_neighbor(m.group(1)))["ebgp_multihop"] = (
                int(m.group(2)) if m.group(2) else 255
            )
        elif m := _NBR_PASS_RE.match(stripped):
            nbrs.setdefault(m.group(1), _new_neighbor(m.group(1)))["password"] = m.group(2)
        elif m := _NBR_TIMERS_RE.match(stripped):
            nbrs.setdefault(m.group(1), _new_neighbor(m.group(1)))["timers"] = m.group(2)
        elif m := _NBR_NHS_RE.match(stripped):
            nbrs.setdefault(m.group(1), _new_neighbor(m.group(1)))["next_hop_self"] = True
        elif m := _NBR_SOFT_RE.match(stripped):
            nbrs.setdefault(m.group(1), _new_neighbor(m.group(1)))[
                "soft_reconfiguration_inbound"
            ] = True
        elif m := _NBR_BFD_RE.match(stripped):
            nbrs.setdefault(m.group(1), _new_neighbor(m.group(1)))["fall_over_bfd"] = (
                m.group(2) if m.group(2) else True
            )
        elif m := _BGP_NET_RE.match(stripped):
            rec: dict[str, Any] = {"prefix": m.group(1)}
            if m.group(2):
                rec["mask"] = m.group(2)
            if m.group(3):
                rec["route_map"] = m.group(3)
            af["networks"].append(rec)
        elif m := _BGP_REDIST_RE.match(stripped):
            rec = {"protocol": m.group(1)}
            if m.group(2):
                rec["route_map"] = m.group(2)
            af["redistribute"].append(rec)

    if asn is None:
        return None

    state["ipv4_unicast"]["networks"].sort(key=lambda n: (n["prefix"], n.get("mask") or ""))
    state["ipv4_unicast"]["redistribute"].sort(key=lambda r: r["protocol"])
    return state


def _norm_bgp(desired: dict[str, Any]) -> dict[str, Any]:
    af_in = desired.get("ipv4_unicast") or {}
    nbrs: dict[str, dict[str, Any]] = {}
    for n in af_in.get("neighbors") or []:
        addr = str(n["address"])
        nbrs[addr] = {
            "address": addr,
            "remote_as": int(n["remote_as"]),
            "description": n.get("description"),
            "activate": bool(n.get("activate", True)),
            "ebgp_multihop": int(n["ebgp_multihop"])
            if n.get("ebgp_multihop") is not None
            else None,
            "password": n.get("password"),
            "route_map_in": n.get("route_map_in"),
            "route_map_out": n.get("route_map_out"),
            "prefix_list_in": n.get("prefix_list_in"),
            "prefix_list_out": n.get("prefix_list_out"),
            "next_hop_self": bool(n.get("next_hop_self", False)),
            "soft_reconfiguration_inbound": bool(n.get("soft_reconfiguration_inbound", False)),
            "fall_over_bfd": (
                n.get("fall_over_bfd")
                if n.get("fall_over_bfd") not in (False, None)
                else None
            ),
            "timers": str(n["timers"]).strip() if n.get("timers") else None,
        }

    nets: list[dict[str, Any]] = []
    for net in af_in.get("networks") or []:
        rec: dict[str, Any] = {"prefix": str(net["prefix"])}
        if net.get("mask"):
            rec["mask"] = str(net["mask"])
        if net.get("route_map"):
            rec["route_map"] = str(net["route_map"])
        nets.append(rec)
    nets.sort(key=lambda n: (n["prefix"], n.get("mask") or ""))

    redists: list[dict[str, Any]] = []
    for r in af_in.get("redistribute") or []:
        rec = {"protocol": str(r["protocol"])}
        if r.get("route_map"):
            rec["route_map"] = str(r["route_map"])
        redists.append(rec)
    redists.sort(key=lambda r: r["protocol"])

    timers = None
    if desired.get("timers"):
        timers = {
            "keepalive": int(desired["timers"]["keepalive"]),
            "holdtime": int(desired["timers"]["holdtime"]),
        }

    return {
        "asn": int(desired["asn"]),
        "router_id": desired.get("router_id"),
        "log_neighbor_changes": bool(desired.get("log_neighbor_changes", False)),
        "timers": timers,
        "ipv4_unicast": {
            "neighbors": nbrs,
            "networks": nets,
            "redistribute": redists,
            "auto_summary": bool(af_in.get("auto_summary", False)),
            "synchronization": bool(af_in.get("synchronization", False)),
        },
    }


def _neighbors_equal(want: dict[str, Any], live: dict[str, Any]) -> bool:
    for k in want:
        if k == "password":
            if not secrets_match(want.get("password"), live.get("password")):
                return False
        elif want.get(k) != live.get(k):
            return False
    return True


def _render_net(n: dict[str, Any]) -> str:
    cmd = f"network {n['prefix']}"
    if n.get("mask"):
        cmd += f" mask {n['mask']}"
    if n.get("route_map"):
        cmd += f" route-map {n['route_map']}"
    return cmd


def _render_redist(r: dict[str, Any]) -> str:
    cmd = f"redistribute {r['protocol']}"
    if r.get("route_map"):
        cmd += f" route-map {r['route_map']}"
    return cmd


def _render_neighbor_add(n: dict[str, Any], *, mask_secrets: bool) -> list[str]:
    a = n["address"]
    cmds = [f"  neighbor {a} remote-as {n['remote_as']}"]
    if n.get("description"):
        cmds.append(f"  neighbor {a} description {n['description']}")
    if n.get("ebgp_multihop") is not None:
        cmds.append(f"  neighbor {a} ebgp-multihop {n['ebgp_multihop']}")
    if n.get("password"):
        pw = REDACTED if mask_secrets else n["password"]
        cmds.append(f"  neighbor {a} password {pw}")
    if n.get("timers"):
        cmds.append(f"  neighbor {a} timers {n['timers']}")
    if n.get("activate"):
        cmds.append(f"  neighbor {a} activate")
    if n.get("next_hop_self"):
        cmds.append(f"  neighbor {a} next-hop-self")
    if n.get("soft_reconfiguration_inbound"):
        cmds.append(f"  neighbor {a} soft-reconfiguration inbound")
    if n.get("fall_over_bfd"):
        if isinstance(n["fall_over_bfd"], str):
            cmds.append(f"  neighbor {a} fall-over bfd {n['fall_over_bfd']}")
        else:
            cmds.append(f"  neighbor {a} fall-over bfd")
    if n.get("route_map_in"):
        cmds.append(f"  neighbor {a} route-map {n['route_map_in']} in")
    if n.get("route_map_out"):
        cmds.append(f"  neighbor {a} route-map {n['route_map_out']} out")
    if n.get("prefix_list_in"):
        cmds.append(f"  neighbor {a} prefix-list {n['prefix_list_in']} in")
    if n.get("prefix_list_out"):
        cmds.append(f"  neighbor {a} prefix-list {n['prefix_list_out']} out")
    return cmds


def _render_bgp_full(b: dict[str, Any], *, mask_secrets: bool) -> list[str]:
    cmds = [f"router bgp {b['asn']}"]
    if b.get("log_neighbor_changes"):
        cmds.append(" bgp log-neighbor-changes")
    if b.get("router_id"):
        cmds.append(f" bgp router-id {b['router_id']}")
    if b.get("timers"):
        cmds.append(f" timers bgp {b['timers']['keepalive']} {b['timers']['holdtime']}")

    af = b["ipv4_unicast"]
    af_cmds: list[str] = []
    for addr in sorted(af["neighbors"]):
        af_cmds.extend(_render_neighbor_add(af["neighbors"][addr], mask_secrets=mask_secrets))
    for net in af["networks"]:
        af_cmds.append(f"  {_render_net(net)}")
    for r in af["redistribute"]:
        af_cmds.append(f"  {_render_redist(r)}")
    if af.get("auto_summary"):
        af_cmds.append("  auto-summary")
    if af.get("synchronization"):
        af_cmds.append("  synchronization")

    if af_cmds:
        cmds.append(" address-family ipv4 unicast")
        cmds.extend(af_cmds)
        cmds.append(" exit-address-family")
    cmds.append("exit")
    return cmds


def _render_bgp_diff(
    live: dict[str, Any],
    want: dict[str, Any],
    *,
    mask_secrets: bool,
) -> tuple[list[str], bool]:
    """Return (commands, removed_neighbor_flag)."""
    top_cmds: list[str] = []
    if live["log_neighbor_changes"] != want["log_neighbor_changes"]:
        top_cmds.append(
            " bgp log-neighbor-changes"
            if want["log_neighbor_changes"]
            else " no bgp log-neighbor-changes"
        )
    if live.get("router_id") != want.get("router_id"):
        if want.get("router_id"):
            top_cmds.append(f" bgp router-id {want['router_id']}")
        elif live.get("router_id"):
            top_cmds.append(" no bgp router-id")
    if live.get("timers") != want.get("timers"):
        if want.get("timers"):
            top_cmds.append(
                f" timers bgp {want['timers']['keepalive']} {want['timers']['holdtime']}"
            )
        else:
            top_cmds.append(" no timers bgp")

    af_cmds: list[str] = []
    removed_neighbor = False
    laf = live["ipv4_unicast"]
    waf = want["ipv4_unicast"]

    lnbrs: dict[str, dict[str, Any]] = laf["neighbors"]
    wnbrs: dict[str, dict[str, Any]] = waf["neighbors"]

    for addr in sorted(set(lnbrs) - set(wnbrs)):
        af_cmds.append(f"  no neighbor {addr}")
        removed_neighbor = True

    for addr in sorted(wnbrs):
        wn = wnbrs[addr]
        ln = lnbrs.get(addr)
        if ln is None:
            af_cmds.extend(_render_neighbor_add(wn, mask_secrets=mask_secrets))
            continue
        if _neighbors_equal(wn, ln):
            continue
        if ln.get("remote_as") != wn.get("remote_as"):
            af_cmds.append(f"  no neighbor {addr}")
            af_cmds.extend(_render_neighbor_add(wn, mask_secrets=mask_secrets))
            removed_neighbor = True
            continue
        if ln.get("description") != wn.get("description"):
            if wn.get("description"):
                af_cmds.append(f"  neighbor {addr} description {wn['description']}")
            else:
                af_cmds.append(f"  no neighbor {addr} description")
        if ln.get("ebgp_multihop") != wn.get("ebgp_multihop"):
            if wn.get("ebgp_multihop") is not None:
                af_cmds.append(f"  neighbor {addr} ebgp-multihop {wn['ebgp_multihop']}")
            else:
                af_cmds.append(f"  no neighbor {addr} ebgp-multihop")
        if not secrets_match(wn.get("password"), ln.get("password")):
            if wn.get("password"):
                pw = REDACTED if mask_secrets else wn["password"]
                af_cmds.append(f"  neighbor {addr} password {pw}")
            else:
                af_cmds.append(f"  no neighbor {addr} password")
        if ln.get("timers") != wn.get("timers"):
            if wn.get("timers"):
                af_cmds.append(f"  neighbor {addr} timers {wn['timers']}")
            else:
                af_cmds.append(f"  no neighbor {addr} timers")
        if ln.get("activate") != wn.get("activate"):
            af_cmds.append(
                f"  neighbor {addr} activate"
                if wn.get("activate")
                else f"  no neighbor {addr} activate"
            )
        if ln.get("next_hop_self") != wn.get("next_hop_self"):
            af_cmds.append(
                f"  neighbor {addr} next-hop-self"
                if wn.get("next_hop_self")
                else f"  no neighbor {addr} next-hop-self"
            )
        if ln.get("soft_reconfiguration_inbound") != wn.get("soft_reconfiguration_inbound"):
            af_cmds.append(
                f"  neighbor {addr} soft-reconfiguration inbound"
                if wn.get("soft_reconfiguration_inbound")
                else f"  no neighbor {addr} soft-reconfiguration inbound"
            )
        if ln.get("fall_over_bfd") != wn.get("fall_over_bfd"):
            if wn.get("fall_over_bfd"):
                if isinstance(wn["fall_over_bfd"], str):
                    af_cmds.append(f"  neighbor {addr} fall-over bfd {wn['fall_over_bfd']}")
                else:
                    af_cmds.append(f"  neighbor {addr} fall-over bfd")
            else:
                af_cmds.append(f"  no neighbor {addr} fall-over bfd")
        for field, cli_kw, direction in (
            ("route_map_in", "route-map", "in"),
            ("route_map_out", "route-map", "out"),
            ("prefix_list_in", "prefix-list", "in"),
            ("prefix_list_out", "prefix-list", "out"),
        ):
            if ln.get(field) != wn.get(field):
                if ln.get(field):
                    af_cmds.append(f"  no neighbor {addr} {cli_kw} {ln[field]} {direction}")
                if wn.get(field):
                    af_cmds.append(f"  neighbor {addr} {cli_kw} {wn[field]} {direction}")

    # Networks
    live_nets = {(n["prefix"], n.get("mask"), n.get("route_map")): n for n in laf["networks"]}
    want_nets = {(n["prefix"], n.get("mask"), n.get("route_map")): n for n in waf["networks"]}
    for k in sorted(set(live_nets) - set(want_nets), key=lambda x: (x[0], x[1] or "")):
        af_cmds.append(f"  no {_render_net(live_nets[k])}")
    for k in sorted(set(want_nets) - set(live_nets), key=lambda x: (x[0], x[1] or "")):
        af_cmds.append(f"  {_render_net(want_nets[k])}")

    # Redistribute
    live_red = {r["protocol"]: r for r in laf["redistribute"]}
    want_red = {r["protocol"]: r for r in waf["redistribute"]}
    for proto in sorted(set(live_red) - set(want_red)):
        af_cmds.append(f"  no redistribute {proto}")
    for proto in sorted(want_red):
        if live_red.get(proto) != want_red[proto]:
            af_cmds.append(f"  {_render_redist(want_red[proto])}")

    if laf["auto_summary"] != waf["auto_summary"]:
        af_cmds.append("  auto-summary" if waf["auto_summary"] else "  no auto-summary")
    if laf["synchronization"] != waf["synchronization"]:
        af_cmds.append("  synchronization" if waf["synchronization"] else "  no synchronization")

    if not top_cmds and not af_cmds:
        return [], False

    cmds = [f"router bgp {want['asn']}", *top_cmds]
    if af_cmds:
        cmds.append(" address-family ipv4 unicast")
        cmds.extend(af_cmds)
        cmds.append(" exit-address-family")
    cmds.append("exit")
    return cmds, removed_neighbor


class RouterBgpPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA BGP routing ('router bgp <ASN>')."""

    name = "router-bgp"
    depends_on: tuple[str, ...] = ("interface", "route-map", "prefix-list")

    def __init__(self) -> None:
        super().__init__()
        self._unmasked_commands: dict[str, list[str]] = {}

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA router-bgp section",
            "type": "object",
            "additionalProperties": False,
            "required": ["asn"],
            "properties": {
                "asn": {"type": "integer", "minimum": 1, "maximum": 4294967295},
                "router_id": {"type": ["string", "null"]},
                "log_neighbor_changes": {"type": "boolean"},
                "timers": {
                    "type": ["object", "null"],
                    "additionalProperties": False,
                    "required": ["keepalive", "holdtime"],
                    "properties": {
                        "keepalive": {"type": "integer", "minimum": 0, "maximum": 65535},
                        "holdtime": {"type": "integer", "minimum": 0, "maximum": 65535},
                    },
                },
                "state": {"type": "string", "enum": ["present", "absent"]},
                "ipv4_unicast": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "neighbors": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "additionalProperties": False,
                                "required": ["address", "remote_as"],
                                "properties": {
                                    "address": {"type": "string"},
                                    "remote_as": {
                                        "type": "integer",
                                        "minimum": 1,
                                        "maximum": 4294967295,
                                    },
                                    "description": {"type": ["string", "null"]},
                                    "activate": {"type": "boolean"},
                                    "ebgp_multihop": {
                                        "type": ["integer", "null"],
                                        "minimum": 1,
                                        "maximum": 255,
                                    },
                                    "password": {"type": ["string", "null"]},
                                    "route_map_in": {"type": ["string", "null"]},
                                    "route_map_out": {"type": ["string", "null"]},
                                    "prefix_list_in": {"type": ["string", "null"]},
                                    "prefix_list_out": {"type": ["string", "null"]},
                                    "next_hop_self": {"type": "boolean"},
                                    "soft_reconfiguration_inbound": {"type": "boolean"},
                                    "fall_over_bfd": {
                                        "oneOf": [
                                            {"type": "boolean"},
                                            {"type": "string", "enum": ["single-hop", "multi-hop"]},
                                            {"type": "null"},
                                        ]
                                    },
                                    "timers": {"type": ["string", "null"]},
                                },
                            },
                        },
                        "networks": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "additionalProperties": False,
                                "required": ["prefix"],
                                "properties": {
                                    "prefix": {"type": "string"},
                                    "mask": {"type": ["string", "null"]},
                                    "route_map": {"type": ["string", "null"]},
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
                                    "route_map": {"type": ["string", "null"]},
                                },
                            },
                        },
                        "auto_summary": {"type": "boolean"},
                        "synchronization": {"type": "boolean"},
                    },
                },
            },
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, dict):
            return [ValidationIssue(section=self.name, message="router-bgp must be a mapping")]

        asn = desired.get("asn")
        if not isinstance(asn, int) or isinstance(asn, bool) or not (1 <= asn <= 4294967295):
            issues.append(
                ValidationIssue(
                    section=self.name,
                    path="asn",
                    message="asn must be an integer between 1 and 4294967295",
                )
            )
        rid = desired.get("router_id")
        if rid is not None and not is_valid_ipv4(rid):
            issues.append(
                ValidationIssue(
                    section=self.name, path="router_id", message=f"Invalid BGP router_id {rid!r}"
                )
            )

        af = desired.get("ipv4_unicast") or {}
        seen_nbrs: set[str] = set()
        for idx, n in enumerate(af.get("neighbors") or []):
            addr = n.get("address", "")
            if not is_valid_ipv4(addr):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"ipv4_unicast.neighbors[{idx}].address",
                        message=f"Invalid IPv4 neighbor address {addr!r}",
                    )
                )
            if addr in seen_nbrs:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"ipv4_unicast.neighbors[{idx}].address",
                        message=f"Duplicate BGP neighbor {addr!r}",
                    )
                )
            seen_nbrs.add(addr)

        for idx, net in enumerate(af.get("networks") or []):
            if not is_valid_ipv4(net.get("prefix")):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"ipv4_unicast.networks[{idx}].prefix",
                        message=f"Invalid IPv4 network prefix {net.get('prefix')!r}",
                    )
                )
            if net.get("mask") and not is_valid_netmask(net["mask"]):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"ipv4_unicast.networks[{idx}].mask",
                        message=f"Invalid IPv4 netmask {net['mask']!r}",
                    )
                )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any] | None:
        return parse_router_bgp(session.send_command("show running-config router bgp"))

    def plan(
        self,
        desired: Any,
        current: dict[str, Any] | None,
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        self._unmasked_commands.clear()
        changes: list[Change] = []

        if desired.get("state") == "absent":
            if current is None:
                return SectionPlan(section=self.name, tier=2, changes=[])
            cmd = f"no router bgp {current['asn']}"
            changes.append(
                self.make_change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target=f"router bgp {current['asn']}",
                    commands=[cmd],
                    before=_render_bgp_full(current, mask_secrets=True),
                    after=[],
                    phase="reverse",
                    risks=[
                        RiskFlag(
                            code="ROUTING",
                            severity=RiskSeverity.HIGH,
                            message=(
                                f"Removing BGP process AS {current['asn']} "
                                "drops all BGP sessions"
                            ),
                            section=self.name,
                            commands=[cmd],
                        )
                    ],
                )
            )
            return SectionPlan(section=self.name, tier=2, changes=changes)

        want = _norm_bgp(desired)
        target = f"router bgp {want['asn']}"

        if current is None:
            raw_cmds = _render_bgp_full(want, mask_secrets=False)
            masked_cmds = _render_bgp_full(want, mask_secrets=True)
            self._unmasked_commands[target] = raw_cmds
            changes.append(
                self.make_change(
                    action=ChangeAction.ADD,
                    section=self.name,
                    target=target,
                    commands=masked_cmds,
                    before=[],
                    after=masked_cmds,
                    phase="forward",
                )
            )
            return SectionPlan(section=self.name, tier=2, changes=changes)

        if current["asn"] != want["asn"]:
            raw_cmds = [
                f"no router bgp {current['asn']}",
                *_render_bgp_full(want, mask_secrets=False),
            ]
            masked_cmds = [
                f"no router bgp {current['asn']}",
                *_render_bgp_full(want, mask_secrets=True),
            ]
            self._unmasked_commands[target] = raw_cmds
            changes.append(
                self.make_change(
                    action=ChangeAction.UPDATE,
                    section=self.name,
                    target=target,
                    commands=masked_cmds,
                    before=_render_bgp_full(current, mask_secrets=True),
                    after=_render_bgp_full(want, mask_secrets=True),
                    phase="forward",
                    risks=[
                        RiskFlag(
                            code="ROUTING",
                            severity=RiskSeverity.HIGH,
                            message=(
                                f"Changing BGP ASN ({current['asn']} -> {want['asn']}) "
                                "tears down all BGP sessions"
                            ),
                            section=self.name,
                            commands=masked_cmds,
                        )
                    ],
                )
            )
            return SectionPlan(section=self.name, tier=2, changes=changes)

        raw_cmds, removed_nbr = _render_bgp_diff(current, want, mask_secrets=False)
        masked_cmds, _ = _render_bgp_diff(current, want, mask_secrets=True)
        if raw_cmds:
            self._unmasked_commands[target] = raw_cmds
            risks: list[RiskFlag] = []
            if removed_nbr:
                risks.append(
                    RiskFlag(
                        code="ROUTING",
                        severity=RiskSeverity.HIGH,
                        message="Removing or re-peering a BGP neighbor drops that BGP session",
                        section=self.name,
                        commands=masked_cmds,
                    )
                )
            changes.append(
                self.make_change(
                    action=ChangeAction.UPDATE,
                    section=self.name,
                    target=target,
                    commands=masked_cmds,
                    before=_render_bgp_full(current, mask_secrets=True),
                    after=_render_bgp_full(want, mask_secrets=True),
                    phase="forward",
                    risks=risks,
                )
            )

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        commands: list[str] = []
        for change in plan.changes:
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
            commands_sent=plan.commands(),
            output=output,
        )

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict) or current.get("asn") is None:
            return None, [], []
        out: dict[str, Any] = {"asn": current["asn"]}
        if current.get("router_id"):
            out["router_id"] = current["router_id"]
        if current.get("log_neighbor_changes"):
            out["log_neighbor_changes"] = True
        if current.get("timers"):
            out["timers"] = dict(current["timers"])

        af = current.get("ipv4_unicast") or {}
        af_out: dict[str, Any] = {}
        secrets: list[ImportedSecret] = []

        nbrs = af.get("neighbors") or {}
        if nbrs:
            exported_nbrs: list[dict[str, Any]] = []
            for idx, addr in enumerate(sorted(nbrs)):
                n = nbrs[addr]
                rec: dict[str, Any] = {"address": addr, "remote_as": n["remote_as"]}
                if n.get("description"):
                    rec["description"] = n["description"]
                rec["activate"] = bool(n.get("activate", False))
                if n.get("ebgp_multihop") is not None:
                    rec["ebgp_multihop"] = n["ebgp_multihop"]
                if n.get("password"):
                    ph = secret_placeholder(host, self.name, f"neighbor_{addr}_password", idx)
                    rec["password"] = ph
                    secrets.append(
                        ImportedSecret(
                            section=self.name,
                            path=f"ipv4_unicast.neighbors[{idx}].password",
                            placeholder=ph,
                            env_var=secret_env_var(ph),
                        )
                    )
                if n.get("route_map_in"):
                    rec["route_map_in"] = n["route_map_in"]
                if n.get("route_map_out"):
                    rec["route_map_out"] = n["route_map_out"]
                if n.get("prefix_list_in"):
                    rec["prefix_list_in"] = n["prefix_list_in"]
                if n.get("prefix_list_out"):
                    rec["prefix_list_out"] = n["prefix_list_out"]
                if n.get("next_hop_self"):
                    rec["next_hop_self"] = True
                if n.get("soft_reconfiguration_inbound"):
                    rec["soft_reconfiguration_inbound"] = True
                if n.get("fall_over_bfd"):
                    rec["fall_over_bfd"] = n["fall_over_bfd"]
                if n.get("timers"):
                    rec["timers"] = n["timers"]
                exported_nbrs.append(rec)
            af_out["neighbors"] = exported_nbrs
        if af.get("networks"):
            af_out["networks"] = list(af["networks"])
        if af.get("redistribute"):
            af_out["redistribute"] = list(af["redistribute"])
        if af.get("auto_summary"):
            af_out["auto_summary"] = True
        if af.get("synchronization"):
            af_out["synchronization"] = True
        if af_out:
            out["ipv4_unicast"] = af_out
        return out, secrets, []
