"""Tier-2 plugin for Cisco ASA MPF inspection and QoS policy-maps.

Manages 'policy-map [type inspect ...] <name>' blocks with nested 'class <name>'
sub-blocks supporting:
- Protocol inspection ('inspect <protocol>')
- Strict priority queueing ('priority')
- Traffic policing ('police input|output <rate> [<burst>] [conform-action ...] [exceed-action ...]')
- Traffic shaping ('shape average <mean_rate> [<burst_size>]') — hardware ASA platforms
- Connection settings ('set connection ...')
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
from carve.platforms.cisco_asa.plugins._common import AsaTier2Plugin
from carve.transport.session import SessionProtocol

_PM_RE = re.compile(r"^policy-map(?:\s+(type inspect \S+))?\s+(\S+)$")
_POLICE_RE = re.compile(
    r"^police\s+(input|output)\s+(\d+)(?:\s+(\d+))?"
    r"(?:\s+conform-action\s+(\S+))?(?:\s+exceed-action\s+(\S+))?$"
)
_SHAPE_RE = re.compile(r"^shape average\s+(\d+)(?:\s+(\d+))?$")


def parse_policy_map(output: str) -> dict[str, dict[str, Any]]:
    """Parse 'show running-config policy-map'."""
    pms: dict[str, dict[str, Any]] = {}
    cur_pm: dict[str, Any] | None = None
    cur_cls: dict[str, Any] | None = None

    for raw in (output or "").splitlines():
        if not raw.strip() or raw.strip() == "!":
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        if indent == 0:
            cur_cls = None
            m = _PM_RE.match(line)
            if m:
                pm_type = m.group(1) or None
                name = m.group(2)
                cur_pm = {
                    "name": name,
                    "type": pm_type,
                    "description": None,
                    "classes": [],
                }
                pms[name] = cur_pm
            else:
                cur_pm = None
        elif cur_pm is not None and indent == 1:
            if line.startswith("description "):
                cur_pm["description"] = line[len("description "):].strip()
                cur_cls = None
            elif line.startswith("class "):
                cls_name = line[len("class "):].strip()
                cur_cls = {
                    "name": cls_name,
                    "inspects": [],
                    "priority": False,
                    "police": [],
                    "shape_average": None,
                    "set_connection": [],
                }
                cur_pm["classes"].append(cur_cls)
            else:
                cur_cls = None
        elif cur_pm is not None and cur_cls is not None and indent >= 2:
            if line.startswith("inspect "):
                cur_cls["inspects"].append(line[len("inspect "):].strip())
            elif line == "priority":
                cur_cls["priority"] = True
            elif m_p := _POLICE_RE.match(line):
                rec: dict[str, Any] = {
                    "direction": m_p.group(1),
                    "rate": int(m_p.group(2)),
                }
                if m_p.group(3):
                    rec["burst"] = int(m_p.group(3))
                if m_p.group(4):
                    rec["conform_action"] = m_p.group(4)
                if m_p.group(5):
                    rec["exceed_action"] = m_p.group(5)
                cur_cls["police"].append(rec)
            elif m_s := _SHAPE_RE.match(line):
                sh: dict[str, Any] = {"mean_rate": int(m_s.group(1))}
                if m_s.group(2):
                    sh["burst_size"] = int(m_s.group(2))
                cur_cls["shape_average"] = sh
            elif line.startswith("set connection "):
                cur_cls["set_connection"].append(line[len("set connection "):].strip())

    return {k: _norm_pm(v) for k, v in pms.items()}


def _norm_police(item: dict[str, Any]) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "direction": str(item["direction"]),
        "rate": int(item["rate"]),
    }
    if item.get("burst") is not None:
        rec["burst"] = int(item["burst"])
    # ASA 9.20 omits default conform-action transmit and exceed-action drop
    ca = item.get("conform_action")
    if ca and str(ca) != "transmit":
        rec["conform_action"] = str(ca)
    ea = item.get("exceed_action")
    if ea and str(ea) != "drop":
        rec["exceed_action"] = str(ea)
    return rec


def _norm_cls(item: dict[str, Any]) -> dict[str, Any]:
    sh = item.get("shape_average")
    norm_sh = None
    if sh:
        norm_sh = {"mean_rate": int(sh["mean_rate"])}
        if sh.get("burst_size") is not None:
            norm_sh["burst_size"] = int(sh["burst_size"])
    police_list = sorted(
        [_norm_police(p) for p in (item.get("police") or [])],
        key=lambda x: x["direction"],
    )
    return {
        "name": str(item["name"]),
        "inspects": sorted(set(item.get("inspects") or [])),
        "priority": bool(item.get("priority", False)),
        "police": police_list,
        "shape_average": norm_sh,
        "set_connection": sorted(set(item.get("set_connection") or [])),
    }


def _norm_pm(item: dict[str, Any]) -> dict[str, Any]:
    classes: list[dict[str, Any]] = []
    for c in item.get("classes") or []:
        if isinstance(c, str):
            classes.append(_norm_cls({"name": c}))
        elif isinstance(c, dict):
            classes.append(_norm_cls(c))
    return {
        "name": str(item["name"]),
        "type": item.get("type") or None,
        "description": item.get("description") or None,
        "classes": classes,
    }


def _police_cmd(p: dict[str, Any]) -> str:
    parts = ["police", p["direction"], str(p["rate"])]
    if p.get("burst") is not None:
        parts.append(str(p["burst"]))
    if p.get("conform_action"):
        parts.extend(["conform-action", p["conform_action"]])
    if p.get("exceed_action"):
        parts.extend(["exceed-action", p["exceed_action"]])
    return " ".join(parts)


def _shape_cmd(sh: dict[str, Any]) -> str:
    if sh.get("burst_size") is not None:
        return f"shape average {sh['mean_rate']} {sh['burst_size']}"
    return f"shape average {sh['mean_rate']}"


def _pm_header(pm: dict[str, Any]) -> str:
    if pm.get("type"):
        return f"policy-map {pm['type']} {pm['name']}"
    return f"policy-map {pm['name']}"


def _render_cls_lines(c: dict[str, Any]) -> list[str]:
    cmds = [f" class {c['name']}"]
    for proto in c["inspects"]:
        cmds.append(f"  inspect {proto}")
    if c["priority"]:
        cmds.append("  priority")
    for p in c["police"]:
        cmds.append(f"  {_police_cmd(p)}")
    if c["shape_average"]:
        cmds.append(f"  {_shape_cmd(c['shape_average'])}")
    for sc in c["set_connection"]:
        cmds.append(f"  set connection {sc}")
    cmds.append(" exit")
    return cmds


def _render_pm_add(pm: dict[str, Any]) -> list[str]:
    cmds = [_pm_header(pm)]
    if pm["description"]:
        cmds.append(f" description {pm['description']}")
    for c in pm["classes"]:
        cmds.extend(_render_cls_lines(c))
    cmds.append("exit")
    return cmds


def _render_pm_diff(live: dict[str, Any], want: dict[str, Any]) -> list[str]:
    body: list[str] = []
    if live["description"] != want["description"]:
        if want["description"]:
            body.append(f" description {want['description']}")
        else:
            body.append(" no description")

    live_by = {c["name"]: c for c in live["classes"]}
    want_by = {c["name"]: c for c in want["classes"]}

    for cname in sorted(set(live_by) - set(want_by)):
        body.append(f" no class {cname}")

    for c in want["classes"]:
        cname = c["name"]
        lc = live_by.get(cname)
        if lc is None:
            body.extend(_render_cls_lines(c))
        elif lc != c:
            c_body: list[str] = []
            for proto in sorted(set(lc["inspects"]) - set(c["inspects"])):
                c_body.append(f"  no inspect {proto}")
            for proto in sorted(set(c["inspects"]) - set(lc["inspects"])):
                c_body.append(f"  inspect {proto}")

            if lc["priority"] != c["priority"]:
                c_body.append("  priority" if c["priority"] else "  no priority")

            l_pol = {p["direction"]: p for p in lc["police"]}
            w_pol = {p["direction"]: p for p in c["police"]}
            for d in sorted(set(l_pol) - set(w_pol)):
                c_body.append(f"  no {_police_cmd(l_pol[d])}")
            for d in sorted(w_pol):
                if l_pol.get(d) != w_pol[d]:
                    if d in l_pol:
                        c_body.append(f"  no {_police_cmd(l_pol[d])}")
                    c_body.append(f"  {_police_cmd(w_pol[d])}")

            if lc["shape_average"] != c["shape_average"]:
                if lc["shape_average"]:
                    c_body.append(f"  no {_shape_cmd(lc['shape_average'])}")
                if c["shape_average"]:
                    c_body.append(f"  {_shape_cmd(c['shape_average'])}")

            for sc in sorted(set(lc["set_connection"]) - set(c["set_connection"])):
                c_body.append(f"  no set connection {sc}")
            for sc in sorted(set(c["set_connection"]) - set(lc["set_connection"])):
                c_body.append(f"  set connection {sc}")

            if c_body:
                body.append(f" class {cname}")
                body.extend(c_body)
                body.append(" exit")

    if not body:
        return []
    return [_pm_header(want), *body, "exit"]


class PolicyMapPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA MPF inspection and QoS policy-maps."""

    name = "policy-map"
    depends_on: tuple[str, ...] = ("class-map",)

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA policy-map section",
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["name"],
                "properties": {
                    "name": {"type": "string", "pattern": "^[A-Za-z0-9._-]{1,64}$"},
                    "type": {"type": "string", "minLength": 1},
                    "description": {"type": "string", "maxLength": 200},
                    "classes": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["name"],
                            "properties": {
                                "name": {"type": "string", "minLength": 1},
                                "inspects": {
                                    "type": "array",
                                    "items": {"type": "string", "minLength": 1},
                                },
                                "priority": {"type": "boolean"},
                                "police": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "additionalProperties": False,
                                        "required": ["direction", "rate"],
                                        "properties": {
                                            "direction": {
                                                "type": "string",
                                                "enum": ["input", "output"],
                                            },
                                            "rate": {
                                                "type": "integer",
                                                "minimum": 8000,
                                                "maximum": 100000000000,
                                            },
                                            "burst": {
                                                "type": "integer",
                                                "minimum": 1000,
                                                "maximum": 512000000,
                                            },
                                            "conform_action": {"type": "string", "minLength": 1},
                                            "exceed_action": {"type": "string", "minLength": 1},
                                        },
                                    },
                                },
                                "shape_average": {
                                    "type": "object",
                                    "additionalProperties": False,
                                    "required": ["mean_rate"],
                                    "properties": {
                                        "mean_rate": {
                                            "type": "integer",
                                            "minimum": 64000,
                                            "maximum": 100000000000,
                                        },
                                        "burst_size": {
                                            "type": "integer",
                                            "minimum": 2048,
                                            "maximum": 512000000,
                                        },
                                    },
                                },
                                "set_connection": {
                                    "type": "array",
                                    "items": {"type": "string", "minLength": 1},
                                },
                            },
                        },
                    },
                    "state": {"type": "string", "enum": ["present", "absent"]},
                },
            },
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, list):
            return [ValidationIssue(section=self.name, message="policy-map must be a list")]

        seen: set[str] = set()
        for idx, pm in enumerate(desired):
            name = pm.get("name", "")
            if name in seen:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].name",
                        message=f"Duplicate policy-map {name!r}",
                    )
                )
            seen.add(name)
            seen_cls: set[str] = set()
            for c_idx, c in enumerate(pm.get("classes") or []):
                cname = c["name"] if isinstance(c, dict) else str(c)
                if cname in seen_cls:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}].classes[{c_idx}].name",
                            message=f"Duplicate class {cname!r} in policy-map {name!r}",
                        )
                    )
                seen_cls.add(cname)
                if isinstance(c, dict):
                    dirs: set[str] = set()
                    for p_idx, p in enumerate(c.get("police") or []):
                        d = p.get("direction")
                        if d in dirs:
                            issues.append(
                                ValidationIssue(
                                    section=self.name,
                                    path=f"[{idx}].classes[{c_idx}].police[{p_idx}].direction",
                                    message=f"Duplicate police direction {d!r} in class {cname!r}",
                                )
                            )
                        dirs.add(d)
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, dict[str, Any]]:
        return parse_policy_map(session.send_command("show running-config policy-map"))

    def plan(
        self,
        desired: Any,
        current: dict[str, dict[str, Any]],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        want_pms: dict[str, dict[str, Any]] = {}
        absent_pms: set[str] = set()
        for item in desired:
            if item.get("state") == "absent":
                absent_pms.add(item["name"])
            else:
                want_pms[item["name"]] = _norm_pm(item)

        changes: list[Change] = []
        for name in sorted(want_pms):
            wp = want_pms[name]
            lp = current.get(name)
            target = _pm_header(wp)
            if lp is None:
                cmds = _render_pm_add(wp)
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
                cmds = _render_pm_diff(lp, wp)
                if cmds:
                    changes.append(
                        self.make_change(
                            action=ChangeAction.UPDATE,
                            section=self.name,
                            target=target,
                            commands=cmds,
                            before=_render_pm_add(lp),
                            after=_render_pm_add(wp),
                            phase="forward",
                        )
                    )

        del_pms = (set(current) - set(want_pms)) | (absent_pms & set(current))
        for name in sorted(del_pms, reverse=True):
            lp = current[name]
            cmd = f"no {_pm_header(lp)}"
            changes.append(
                self.make_change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target=_pm_header(lp),
                    commands=[cmd],
                    before=_render_pm_add(lp),
                    after=[],
                    phase="reverse",
                    risks=[
                        RiskFlag(
                            code="QOS",
                            severity=RiskSeverity.MEDIUM,
                            message=(
                                f"Removing policy-map '{name}' may drop "
                                "inspection or QoS actions"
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
    ) -> tuple[list[dict[str, Any]] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict) or not current:
            return None, [], []
        out: list[dict[str, Any]] = []
        for name in sorted(current):
            pm = current[name]
            rec: dict[str, Any] = {"name": pm["name"]}
            if pm.get("type"):
                rec["type"] = pm["type"]
            if pm.get("description"):
                rec["description"] = pm["description"]
            if pm.get("classes"):
                cls_out: list[dict[str, Any]] = []
                for c in pm["classes"]:
                    crec: dict[str, Any] = {"name": c["name"]}
                    if c.get("inspects"):
                        crec["inspects"] = list(c["inspects"])
                    if c.get("priority"):
                        crec["priority"] = True
                    if c.get("police"):
                        crec["police"] = [dict(p) for p in c["police"]]
                    if c.get("shape_average"):
                        crec["shape_average"] = dict(c["shape_average"])
                    if c.get("set_connection"):
                        crec["set_connection"] = list(c["set_connection"])
                    cls_out.append(crec)
                rec["classes"] = cls_out
            out.append(rec)
        return out, [], []
