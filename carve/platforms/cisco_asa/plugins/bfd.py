"""Tier-2 plugin for Cisco ASA Bidirectional Forwarding Detection (BFD).

Manages:
- 'bfd-template single-hop <name>' and 'bfd-template multi-hop <name>' blocks
- Global 'bfd slow-timers <ms>'
- Global 'bfd map ipv4|ipv6 <dest-prefix> <src-prefix> <template>'
Per-interface BFD settings ('bfd interval', 'bfd template', 'bfd echo') live
on the 'interface' section, and BGP neighbor 'fall-over bfd' lives on 'router-bgp'.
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
    parse_indented_blocks,
)
from carve.transport.session import SessionProtocol

_TMPL_RE = re.compile(r"^bfd-template\s+(single-hop|multi-hop)\s+(\S+)$")
_INT_BOTH_RE = re.compile(
    r"^interval\s+(microseconds\s+)?both\s+(\d+)\s+multiplier\s+(\d+)$"
)
_INT_TXRX_RE = re.compile(
    r"^interval\s+(microseconds\s+)?min-tx\s+(\d+)\s+min-rx\s+(\d+)\s+multiplier\s+(\d+)$"
)
_AUTH_RE = re.compile(
    r"^authentication\s+(sha-1|md5|meticulous-md5|meticulous-sha-1)\s+keychain\s+(\S+)$"
)
_SLOW_RE = re.compile(r"^bfd slow-timers\s+(\d+)$")
_MAP_RE = re.compile(
    r"^bfd map\s+(ipv4|ipv6)\s+(\S+)\s+(\S+)\s+(\S+)$"
)


def parse_bfd(output: str) -> dict[str, Any]:
    """Parse 'show running-config bfd-template' + 'show running-config bfd'."""
    templates: dict[str, dict[str, Any]] = {}
    slow_timers: int | None = None
    maps: list[dict[str, Any]] = []

    for header, children in parse_indented_blocks(output, "bfd-template "):
        m = _TMPL_RE.match(header)
        if not m:
            continue
        hop, name = m.group(1), m.group(2)
        tmpl: dict[str, Any] = {
            "name": name,
            "hop": hop,
            "microseconds": False,
            "interval_both": None,
            "min_tx": None,
            "min_rx": None,
            "multiplier": None,
            "echo": False,
            "authentication": None,
        }
        for line in children:
            if m_b := _INT_BOTH_RE.match(line):
                tmpl["microseconds"] = bool(m_b.group(1))
                tmpl["interval_both"] = int(m_b.group(2))
                tmpl["multiplier"] = int(m_b.group(3))
            elif m_tr := _INT_TXRX_RE.match(line):
                tmpl["microseconds"] = bool(m_tr.group(1))
                tmpl["min_tx"] = int(m_tr.group(2))
                tmpl["min_rx"] = int(m_tr.group(3))
                tmpl["multiplier"] = int(m_tr.group(4))
            elif line == "echo":
                tmpl["echo"] = True
            elif m_a := _AUTH_RE.match(line):
                tmpl["authentication"] = {
                    "type": m_a.group(1),
                    "keychain": m_a.group(2),
                }
        templates[name] = tmpl

    for raw in (output or "").splitlines():
        line = raw.strip()
        if m_s := _SLOW_RE.match(line):
            slow_timers = int(m_s.group(1))
        elif m_m := _MAP_RE.match(line):
            maps.append(
                {
                    "family": m_m.group(1),
                    "dest_prefix": m_m.group(2),
                    "src_prefix": m_m.group(3),
                    "template": m_m.group(4),
                }
            )

    maps.sort(key=lambda x: (x["family"], x["dest_prefix"], x["src_prefix"], x["template"]))
    return {"templates": templates, "slow_timers": slow_timers, "maps": maps}


def _norm_tmpl(item: dict[str, Any]) -> dict[str, Any]:
    auth = item.get("authentication")
    both = int(item["interval_both"]) if item.get("interval_both") is not None else None
    min_tx = int(item["min_tx"]) if item.get("min_tx") is not None else both
    min_rx = int(item["min_rx"]) if item.get("min_rx") is not None else both
    return {
        "name": str(item["name"]),
        "hop": str(item.get("hop", "single-hop")),
        "microseconds": bool(item.get("microseconds", False)),
        "interval_both": None,
        "min_tx": min_tx,
        "min_rx": min_rx,
        "multiplier": int(item["multiplier"]) if item.get("multiplier") is not None else None,
        "echo": bool(item.get("echo", False)),
        "authentication": (
            {"type": str(auth["type"]), "keychain": str(auth["keychain"])}
            if auth
            else None
        ),
    }


def _interval_cmd(t: dict[str, Any]) -> str | None:
    prefix = "interval microseconds" if t["microseconds"] else "interval"
    if t["interval_both"] is not None and t["multiplier"] is not None:
        return f"{prefix} both {t['interval_both']} multiplier {t['multiplier']}"
    if t["min_tx"] is not None and t["min_rx"] is not None and t["multiplier"] is not None:
        return f"{prefix} min-tx {t['min_tx']} min-rx {t['min_rx']} multiplier {t['multiplier']}"
    return None


def _render_tmpl_add(t: dict[str, Any]) -> list[str]:
    cmds = [f"bfd-template {t['hop']} {t['name']}"]
    icmd = _interval_cmd(t)
    if icmd:
        cmds.append(f" {icmd}")
    if t["echo"]:
        cmds.append(" echo")
    if t["authentication"]:
        auth = t["authentication"]
        cmds.append(f" authentication {auth['type']} keychain {auth['keychain']}")
    cmds.append("exit")
    return cmds


def _render_tmpl_diff(live: dict[str, Any], want: dict[str, Any]) -> list[str]:
    if live["hop"] != want["hop"]:
        return [
            f"no bfd-template {live['hop']} {live['name']}",
            *_render_tmpl_add(want),
        ]
    body: list[str] = []
    l_int = _interval_cmd(live)
    w_int = _interval_cmd(want)
    if l_int != w_int:
        if w_int:
            body.append(f" {w_int}")
        elif l_int:
            body.append(" no interval")
    if live["echo"] != want["echo"]:
        body.append(" echo" if want["echo"] else " no echo")
    if live["authentication"] != want["authentication"]:
        if want["authentication"]:
            auth = want["authentication"]
            body.append(f" authentication {auth['type']} keychain {auth['keychain']}")
        else:
            body.append(" no authentication")
    if not body:
        return []
    return [f"bfd-template {want['hop']} {want['name']}", *body, "exit"]


class BfdPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA BFD templates, slow-timers, and multi-hop maps."""

    name = "bfd"
    depends_on: tuple[str, ...] = ()

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA bfd section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "slow_timers": {"type": "integer", "minimum": 1000, "maximum": 30000},
                "templates": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name", "hop"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "hop": {"type": "string", "enum": ["single-hop", "multi-hop"]},
                            "microseconds": {"type": "boolean"},
                            "interval_both": {"type": "integer", "minimum": 50, "maximum": 999000},
                            "min_tx": {"type": "integer", "minimum": 50, "maximum": 999000},
                            "min_rx": {"type": "integer", "minimum": 50, "maximum": 999000},
                            "multiplier": {"type": "integer", "minimum": 3, "maximum": 50},
                            "echo": {"type": "boolean"},
                            "authentication": {
                                "type": "object",
                                "additionalProperties": False,
                                "required": ["type", "keychain"],
                                "properties": {
                                    "type": {
                                        "type": "string",
                                        "enum": [
                                            "sha-1",
                                            "md5",
                                            "meticulous-md5",
                                            "meticulous-sha-1",
                                        ],
                                    },
                                    "keychain": {"type": "string", "minLength": 1},
                                },
                            },
                            "state": {"type": "string", "enum": ["present", "absent"]},
                        },
                    },
                },
                "maps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["family", "dest_prefix", "src_prefix", "template"],
                        "properties": {
                            "family": {"type": "string", "enum": ["ipv4", "ipv6"]},
                            "dest_prefix": {"type": "string", "minLength": 1},
                            "src_prefix": {"type": "string", "minLength": 1},
                            "template": {"type": "string", "minLength": 1},
                        },
                    },
                },
            },
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, dict):
            return [ValidationIssue(section=self.name, message="bfd must be a mapping")]

        seen: set[str] = set()
        for idx, t in enumerate(desired.get("templates") or []):
            name = t.get("name", "")
            if name in seen:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"templates[{idx}].name",
                        message=f"Duplicate BFD template {name!r}",
                    )
                )
            seen.add(name)
            has_both = t.get("interval_both") is not None
            has_txrx = t.get("min_tx") is not None or t.get("min_rx") is not None
            if has_both and has_txrx:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"templates[{idx}]",
                        message="Specify either interval_both or min_tx/min_rx, not both",
                    )
                )
            if (has_both or has_txrx) and t.get("multiplier") is None:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"templates[{idx}].multiplier",
                        message="multiplier is required when interval timers are specified",
                    )
                )
            if has_txrx and (t.get("min_tx") is None or t.get("min_rx") is None):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"templates[{idx}]",
                        message="Both min_tx and min_rx are required together",
                    )
                )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        out_t = session.send_command("show running-config bfd-template")
        out_b = session.send_command("show running-config bfd")
        return parse_bfd(f"{out_t}\n{out_b}")

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        live_tmpls: dict[str, dict[str, Any]] = dict(current.get("templates") or {})
        live_slow: int | None = current.get("slow_timers")
        live_maps: list[dict[str, Any]] = list(current.get("maps") or [])

        want_tmpls: dict[str, dict[str, Any]] = {}
        absent_tmpls: set[str] = set()
        for item in desired.get("templates") or []:
            if item.get("state") == "absent":
                absent_tmpls.add(item["name"])
            else:
                want_tmpls[item["name"]] = _norm_tmpl(item)

        changes: list[Change] = []
        for name in sorted(want_tmpls):
            wt = want_tmpls[name]
            lt = live_tmpls.get(name)
            target = f"bfd-template {wt['hop']} {name}"
            if lt is None:
                cmds = _render_tmpl_add(wt)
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
            elif lt != wt:
                cmds = _render_tmpl_diff(lt, wt)
                if cmds:
                    changes.append(
                        self.make_change(
                            action=ChangeAction.UPDATE,
                            section=self.name,
                            target=target,
                            commands=cmds,
                            before=_render_tmpl_add(lt),
                            after=_render_tmpl_add(wt),
                            phase="forward",
                        )
                    )

        want_slow = desired.get("slow_timers")
        if want_slow != live_slow:
            if want_slow is not None:
                cmd = f"bfd slow-timers {want_slow}"
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD if live_slow is None else ChangeAction.UPDATE,
                        section=self.name,
                        target="bfd slow-timers",
                        commands=[cmd],
                        before=[f"bfd slow-timers {live_slow}"] if live_slow is not None else [],
                        after=[cmd],
                        phase="forward",
                    )
                )
            elif live_slow is not None:
                cmd = "no bfd slow-timers"
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target="bfd slow-timers",
                        commands=[cmd],
                        before=[f"bfd slow-timers {live_slow}"],
                        after=[],
                        phase="reverse",
                    )
                )

        def _map_cmd(m: dict[str, Any]) -> str:
            return f"bfd map {m['family']} {m['dest_prefix']} {m['src_prefix']} {m['template']}"

        live_map_cmds = {_map_cmd(m) for m in live_maps}
        want_map_cmds = {_map_cmd(m) for m in (desired.get("maps") or [])}
        for cmd in sorted(want_map_cmds - live_map_cmds):
            changes.append(
                self.make_change(
                    action=ChangeAction.ADD,
                    section=self.name,
                    target=cmd,
                    commands=[cmd],
                    before=[],
                    after=[cmd],
                    phase="forward",
                )
            )
        for cmd in sorted(live_map_cmds - want_map_cmds):
            changes.append(
                self.make_change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target=cmd,
                    commands=[f"no {cmd}"],
                    before=[cmd],
                    after=[],
                    phase="reverse",
                )
            )

        del_tmpls = (set(live_tmpls) - set(want_tmpls)) | (absent_tmpls & set(live_tmpls))
        for name in sorted(del_tmpls, reverse=True):
            lt = live_tmpls[name]
            cmd = f"no bfd-template {lt['hop']} {name}"
            changes.append(
                self.make_change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target=f"bfd-template {lt['hop']} {name}",
                    commands=[cmd],
                    before=_render_tmpl_add(lt),
                    after=[],
                    phase="reverse",
                    risks=[
                        RiskFlag(
                            code="ROUTING",
                            severity=RiskSeverity.MEDIUM,
                            message=f"Removing BFD template '{name}' may tear down BFD sessions",
                            section=self.name,
                            commands=[cmd],
                        )
                    ],
                )
            )

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict):
            return None, [], []
        tmpls = current.get("templates") or {}
        slow = current.get("slow_timers")
        maps = current.get("maps") or []
        if not tmpls and slow is None and not maps:
            return None, [], []
        rec: dict[str, Any] = {}
        if slow is not None:
            rec["slow_timers"] = slow
        if tmpls:
            out_t: list[dict[str, Any]] = []
            for name in sorted(tmpls):
                t = tmpls[name]
                item: dict[str, Any] = {"name": t["name"], "hop": t["hop"]}
                if t.get("microseconds"):
                    item["microseconds"] = True
                if t.get("interval_both") is not None:
                    item["interval_both"] = t["interval_both"]
                if t.get("min_tx") is not None:
                    item["min_tx"] = t["min_tx"]
                if t.get("min_rx") is not None:
                    item["min_rx"] = t["min_rx"]
                if t.get("multiplier") is not None:
                    item["multiplier"] = t["multiplier"]
                if t.get("echo"):
                    item["echo"] = True
                if t.get("authentication"):
                    item["authentication"] = dict(t["authentication"])
                out_t.append(item)
            rec["templates"] = out_t
        if maps:
            rec["maps"] = [dict(m) for m in maps]
        return rec, [], []
