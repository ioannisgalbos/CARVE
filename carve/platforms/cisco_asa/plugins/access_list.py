"""Tier-2 plugins for Cisco ASA access-list and access-group configuration.

Implements two specialized plugins:
- AccessListPlugin ('access-list'):
  - Ordered firewall mode (default): preserves exact 1-based ACE ordering using
    'access-list <name> line <N> ...' without issuing 'clear configure access-list'
    on active ACLs.
  - Unordered VPN-filter / split-tunnel mode: set-based reconciliation where order
    does not matter.
  - Supports both canonical ASA ACE strings and structured ACE mappings.
  - Undeclared ACLs on the device are left untouched unless explicitly set to
    state: absent.
- AccessGroupPlugin ('access-group'):
  - Manages 'access-group <acl> in|out interface <nameif>' and
    'access-group <acl> global' bindings.
  - Depends on both 'access-list' and 'interface' so bindings are added after ACLs
    exist (Phase 1) and removed before ACLs are deleted (Phase 2).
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

_ACL_LINE_RE = re.compile(r"^access-list\s+(\S+)\s+(.+)$")
_ACL_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_ACCESS_GROUP_IF_RE = re.compile(r"^access-group\s+(\S+)\s+(in|out)\s+interface\s+(\S+)$")
_ACCESS_GROUP_GLOBAL_RE = re.compile(r"^access-group\s+(\S+)\s+global$")


def _normalize_space(text: str) -> str:
    return " ".join(text.strip().split())


def render_ace(entry: str | dict[str, Any]) -> str:
    """Convert a string or structured ACE dict into a canonical ASA ACE body."""
    if isinstance(entry, str):
        body = _normalize_space(entry)
        # Strip leading "access-list <name>" if user pasted full line
        if body.startswith("remark "):
            return "remark " + entry.strip()[len("remark ") :].strip()
        return body

    etype = entry.get("type", "extended")
    if etype == "remark":
        return f"remark {entry['text'].strip()}"
    if etype == "standard":
        action = entry["action"]
        network = _normalize_space(entry["network"])
        return f"standard {action} {network}"

    # extended ACE
    parts = [
        "extended",
        entry["action"],
        entry["protocol"],
        _normalize_space(entry["source"]),
    ]
    if entry.get("source_port"):
        parts.append(_normalize_space(entry["source_port"]))
    parts.append(_normalize_space(entry["destination"]))
    if entry.get("destination_port"):
        parts.append(_normalize_space(entry["destination_port"]))
    if entry.get("log"):
        log_val = entry["log"]
        if log_val is True:
            parts.append("log")
        elif isinstance(log_val, str) and log_val.strip():
            parts.append(f"log {_normalize_space(log_val)}")
    if entry.get("inactive"):
        parts.append("inactive")
    return " ".join(parts)


def parse_access_lists(output: str) -> dict[str, list[str]]:
    """Parse 'show running-config access-list' into {acl_name: [ace_body, ...]}."""
    acls: dict[str, list[str]] = {}
    for raw in (output or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("!"):
            continue
        m = _ACL_LINE_RE.match(line)
        if not m:
            continue
        name, body = m.group(1), m.group(2).strip()
        # Preserve remark spacing, normalize other ACEs
        if body.startswith("remark "):
            canonical = "remark " + body[len("remark ") :].strip()
        else:
            canonical = _normalize_space(body)
        acls.setdefault(name, []).append(canonical)
    return acls


def parse_access_groups(output: str) -> list[dict[str, Any]]:
    """Parse 'show running-config access-group' into binding dicts."""
    bindings: list[dict[str, Any]] = []
    for raw in (output or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("!"):
            continue
        m_if = _ACCESS_GROUP_IF_RE.match(line)
        if m_if:
            bindings.append(
                {
                    "access_list": m_if.group(1),
                    "direction": m_if.group(2),
                    "interface": m_if.group(3),
                    "global": False,
                }
            )
            continue
        m_gl = _ACCESS_GROUP_GLOBAL_RE.match(line)
        if m_gl:
            bindings.append(
                {
                    "access_list": m_gl.group(1),
                    "direction": None,
                    "interface": None,
                    "global": True,
                }
            )
    return bindings


def _is_subsequence(small: list[str], big: list[str]) -> bool:
    it = iter(big)
    return all(item in it for item in small)


def _lis_indices(seq: list[int]) -> set[int]:
    """Return the set of values in a longest strictly increasing subsequence."""
    if not seq:
        return set()
    tails: list[int] = []
    tail_idx: list[int] = []
    prev = [-1] * len(seq)
    for i, val in enumerate(seq):
        lo, hi = 0, len(tails)
        while lo < hi:
            mid = (lo + hi) // 2
            if tails[mid] < val:
                lo = mid + 1
            else:
                hi = mid
        if lo == len(tails):
            tails.append(val)
            tail_idx.append(i)
        else:
            tails[lo] = val
            tail_idx[lo] = i
        if lo > 0:
            prev[i] = tail_idx[lo - 1]
    keep: set[int] = set()
    k = tail_idx[-1]
    while k != -1:
        keep.add(seq[k])
        k = prev[k]
    return keep


class AccessListPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA access-lists (ordered & unordered modes)."""

    name = "access-list"
    depends_on: tuple[str, ...] = (
        "object-network",
        "object-service",
        "object-group-network",
        "object-group-service",
        "object-group-protocol",
        "object-group-icmp-type",
        "interface",
    )

    def schema(self) -> dict[str, Any]:
        ace_obj = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "type": {"type": "string", "enum": ["extended", "standard", "remark"]},
                "text": {"type": "string", "minLength": 1},
                "action": {"type": "string", "enum": ["permit", "deny"]},
                "protocol": {"type": "string", "minLength": 1},
                "source": {"type": "string", "minLength": 1},
                "source_port": {"type": "string"},
                "destination": {"type": "string", "minLength": 1},
                "destination_port": {"type": "string"},
                "network": {"type": "string", "minLength": 1},
                "log": {"type": ["boolean", "string"]},
                "inactive": {"type": "boolean"},
            },
        }
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA access-list section",
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["name"],
                "properties": {
                    "name": {"type": "string", "minLength": 1},
                    "mode": {"type": "string", "enum": ["ordered", "unordered"]},
                    "state": {"type": "string", "enum": ["present", "absent"]},
                    "entries": {
                        "type": "array",
                        "items": {"oneOf": [{"type": "string", "minLength": 1}, ace_obj]},
                    },
                },
            },
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, list):
            return [
                ValidationIssue(section=self.name, message="access-list section must be a list")
            ]

        seen_names: set[str] = set()
        for idx, acl in enumerate(desired):
            if not isinstance(acl, dict):
                issues.append(
                    ValidationIssue(section=self.name, path=f"[{idx}]", message="must be a mapping")
                )
                continue
            name = acl.get("name", "")
            if not _ACL_NAME_RE.match(name):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].name",
                        message=f"Invalid ACL name {name!r}",
                    )
                )
            if name in seen_names:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].name",
                        message=f"Duplicate ACL {name!r}",
                    )
                )
            seen_names.add(name)

            if acl.get("state", "present") == "absent":
                continue

            entries = acl.get("entries")
            if entries is None or not isinstance(entries, list):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].entries",
                        message="entries list is required when state is present",
                    )
                )
                continue

            mode = acl.get("mode", "ordered")
            for eidx, entry in enumerate(entries):
                epath = f"[{idx}].entries[{eidx}]"
                if isinstance(entry, str):
                    body = _normalize_space(entry)
                    if not (
                        body.startswith("extended ")
                        or body.startswith("standard ")
                        or body.startswith("remark ")
                    ):
                        issues.append(
                            ValidationIssue(
                                section=self.name,
                                path=epath,
                                message=(
                                    "ACE string must start with 'extended ', 'standard ', "
                                    f"or 'remark ' (got {body!r})"
                                ),
                            )
                        )
                    if mode == "unordered" and " deny " in f" {body} ":
                        issues.append(
                            ValidationIssue(
                                section=self.name,
                                path=epath,
                                severity="warning",
                                message=(
                                    "Unordered ACL contains a 'deny' ACE; "
                                    "use mode: ordered when deny order matters"
                                ),
                            )
                        )
                elif isinstance(entry, dict):
                    etype = entry.get("type", "extended")
                    if etype == "remark":
                        if not entry.get("text"):
                            issues.append(
                                ValidationIssue(
                                    section=self.name,
                                    path=epath,
                                    message="remark entry requires 'text'",
                                )
                            )
                    elif etype == "standard":
                        for req in ("action", "network"):
                            if not entry.get(req):
                                issues.append(
                                    ValidationIssue(
                                        section=self.name,
                                        path=epath,
                                        message=f"standard ACE requires {req!r}",
                                    )
                                )
                    else:
                        for req in ("action", "protocol", "source", "destination"):
                            if not entry.get(req):
                                issues.append(
                                    ValidationIssue(
                                        section=self.name,
                                        path=epath,
                                        message=f"extended ACE requires {req!r}",
                                    )
                                )
                    if mode == "unordered" and entry.get("action") == "deny":
                        issues.append(
                            ValidationIssue(
                                section=self.name,
                                path=epath,
                                severity="warning",
                                message=(
                                    "Unordered ACL contains a 'deny' ACE; "
                                    "use mode: ordered when deny order matters"
                                ),
                            )
                        )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, list[str]]:
        output = session.send_command("show running-config access-list")
        return parse_access_lists(output)

    def plan(
        self,
        desired: Any,
        current: dict[str, list[str]],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        changes: list[Change] = []
        for acl in desired:
            name = acl["name"]
            state = acl.get("state", "present")
            live = list(current.get(name, []))

            if state == "absent":
                if not live:
                    continue
                cmds = [f"clear configure access-list {name}"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"access-list {name}",
                        commands=cmds,
                        before=[f"access-list {name} {e}" for e in live],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="ACL_REMOVAL",
                                severity=RiskSeverity.HIGH,
                                message=f"Removing entire access-list {name} ({len(live)} entries)",
                                section=self.name,
                                commands=cmds,
                            )
                        ],
                    )
                )
                continue

            want = [render_ace(e) for e in (acl.get("entries") or [])]
            mode = acl.get("mode", "ordered")

            if mode == "unordered":
                changes.extend(self._plan_unordered(name, want, live))
            else:
                changes.extend(self._plan_ordered(name, want, live))

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def _plan_unordered(self, name: str, want: list[str], live: list[str]) -> list[Change]:
        want_set = set(want)
        live_set = set(live)
        to_add = [e for e in want if e not in live_set]
        to_del = [e for e in live if e not in want_set]
        changes: list[Change] = []
        if to_add:
            cmds = [f"access-list {name} {e}" for e in to_add]
            changes.append(
                self.make_change(
                    action=ChangeAction.ADD,
                    section=self.name,
                    target=f"access-list {name}",
                    commands=cmds,
                    before=[],
                    after=cmds,
                    phase="forward",
                )
            )
        if to_del:
            cmds = [f"no access-list {name} {e}" for e in to_del]
            changes.append(
                self.make_change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target=f"access-list {name}",
                    commands=cmds,
                    before=[f"access-list {name} {e}" for e in to_del],
                    after=[],
                    phase="reverse",
                    risks=[
                        RiskFlag(
                            code="REMOVAL",
                            severity=RiskSeverity.MEDIUM,
                            message=f"Removing {len(to_del)} ACE(s) from access-list {name}",
                            section=self.name,
                            commands=cmds,
                        )
                    ],
                )
            )
        return changes

    def _plan_ordered(self, name: str, want: list[str], live: list[str]) -> list[Change]:
        if want == live:
            return []

        before_lines = [f"access-list {name} {e}" for e in live]
        after_lines = [f"access-list {name} {e}" for e in want]

        # Brand new ACL
        if not live:
            cmds = list(after_lines)
            return [
                self.make_change(
                    action=ChangeAction.ADD,
                    section=self.name,
                    target=f"access-list {name}",
                    commands=cmds,
                    before=[],
                    after=after_lines,
                    phase="forward",
                )
            ]

        # Pure append at tail
        if len(live) < len(want) and want[: len(live)] == live:
            cmds = [f"access-list {name} {e}" for e in want[len(live) :]]
            return [
                self.make_change(
                    action=ChangeAction.ADD,
                    section=self.name,
                    target=f"access-list {name}",
                    commands=cmds,
                    before=before_lines,
                    after=after_lines,
                    phase="forward",
                )
            ]

        # Pure deletions (order preserved)
        if _is_subsequence(want, live):
            want_counts: dict[str, int] = {}
            for e in want:
                want_counts[e] = want_counts.get(e, 0) + 1
            to_del: list[str] = []
            for e in live:
                if want_counts.get(e, 0) > 0:
                    want_counts[e] -= 1
                else:
                    to_del.append(e)
            cmds = [f"no access-list {name} {e}" for e in to_del]
            return [
                self.make_change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target=f"access-list {name}",
                    commands=cmds,
                    before=before_lines,
                    after=after_lines,
                    phase="reverse",
                    risks=[
                        RiskFlag(
                            code="REMOVAL",
                            severity=RiskSeverity.MEDIUM,
                            message=(
                                f"Removing {len(to_del)} ACE(s) from "
                                f"ordered access-list {name}"
                            ),
                            section=self.name,
                            commands=cmds,
                        )
                    ],
                )
            ]

        # Pure insertions at specific line numbers (no deletions or reorder)
        if _is_subsequence(live, want):
            cmds: list[str] = []
            live_idx = 0
            for pos, entry in enumerate(want, start=1):
                if live_idx < len(live) and live[live_idx] == entry:
                    live_idx += 1
                else:
                    cmds.append(f"access-list {name} line {pos} {entry}")
            return [
                self.make_change(
                    action=ChangeAction.UPDATE,
                    section=self.name,
                    target=f"access-list {name}",
                    commands=cmds,
                    before=before_lines,
                    after=after_lines,
                    phase="forward",
                )
            ]

        # Mixed edits or reordering: remove stale & out-of-order entries, then insert
        # at exact 1-based line numbers without issuing 'clear configure access-list'.
        want_pos = {e: idx for idx, e in enumerate(want)}
        common_live_positions = [want_pos[e] for e in live if e in want_pos]
        kept_positions = _lis_indices(common_live_positions)
        reordered = len(kept_positions) < len(common_live_positions)

        kept_entries: set[str] = {want[p] for p in kept_positions}
        cmds = []
        for e in live:
            if e not in kept_entries:
                cmds.append(f"no access-list {name} {e}")
        for pos, entry in enumerate(want, start=1):
            if entry not in kept_entries:
                cmds.append(f"access-list {name} line {pos} {entry}")

        action = ChangeAction.REORDER if reordered else ChangeAction.UPDATE
        risks: list[RiskFlag] = []
        if reordered:
            risks.append(
                RiskFlag(
                    code="ACL_REORDER",
                    severity=RiskSeverity.HIGH,
                    message=f"Reordering ACEs in access-list {name}",
                    section=self.name,
                    commands=cmds,
                )
            )
        return [
            self.make_change(
                action=action,
                section=self.name,
                target=f"access-list {name}",
                commands=cmds,
                before=before_lines,
                after=after_lines,
                phase="forward",
                risks=risks,
            )
        ]


    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[list[dict[str, Any]] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict) or not current:
            return None, [], []
        items: list[dict[str, Any]] = []
        for name in sorted(current):
            entries = current[name]
            if not entries:
                continue
            items.append({"name": name, "mode": "ordered", "entries": list(entries)})
        return (items if items else None), [], []


def _render_access_group(binding: dict[str, Any]) -> str:
    if binding.get("global"):
        return f"access-group {binding['access_list']} global"
    return (
        f"access-group {binding['access_list']} {binding['direction']} "
        f"interface {binding['interface']}"
    )


def _binding_key(binding: dict[str, Any]) -> tuple[Any, ...]:
    if binding.get("global"):
        return ("global",)
    return ("interface", binding.get("interface"), binding.get("direction"))


class AccessGroupPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA access-group interface/global ACL bindings."""

    name = "access-group"
    depends_on: tuple[str, ...] = ("access-list", "interface")

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA access-group section",
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["access_list"],
                "properties": {
                    "access_list": {"type": "string", "minLength": 1},
                    "direction": {"type": ["string", "null"], "enum": ["in", "out", None]},
                    "interface": {"type": ["string", "null"], "minLength": 1},
                    "global": {"type": "boolean"},
                    "state": {"type": "string", "enum": ["present", "absent"]},
                },
            },
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, list):
            return [
                ValidationIssue(section=self.name, message="access-group section must be a list")
            ]

        seen_targets: set[tuple[Any, ...]] = set()
        for idx, item in enumerate(desired):
            if not isinstance(item, dict):
                issues.append(
                    ValidationIssue(section=self.name, path=f"[{idx}]", message="must be a mapping")
                )
                continue
            is_global = bool(item.get("global", False))
            if is_global:
                if item.get("interface") or item.get("direction"):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}]",
                            message="global access-group cannot specify interface or direction",
                        )
                    )
            else:
                if not item.get("interface") or item.get("direction") not in ("in", "out"):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}]",
                            message=(
                                "interface access-group requires 'interface' "
                                "and direction ('in' or 'out')"
                            ),
                        )
                    )
            key = _binding_key(item)
            if key in seen_targets:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}]",
                        message=f"Duplicate access-group target {key!r}",
                    )
                )
            seen_targets.add(key)
        return issues

    def fetch(self, session: SessionProtocol) -> list[dict[str, Any]]:
        output = session.send_command("show running-config access-group")
        return parse_access_groups(output)

    def plan(
        self,
        desired: Any,
        current: list[dict[str, Any]],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        live_by_key = {_binding_key(b): b for b in current}
        changes: list[Change] = []

        for item in desired:
            key = _binding_key(item)
            state = item.get("state", "present")
            live = live_by_key.get(key)
            target = (
                "access-group global"
                if item.get("global")
                else f"access-group {item.get('direction')} interface {item.get('interface')}"
            )

            if state == "absent":
                if live is None:
                    continue
                cmd = f"no {_render_access_group(live)}"
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=target,
                        commands=[cmd],
                        before=[_render_access_group(live)],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="ACL_UNBIND",
                                severity=RiskSeverity.HIGH,
                                message=(
                                f"Unbinding access-list {live['access_list']} "
                                f"from {target}"
                            ),
                                section=self.name,
                                commands=[cmd],
                            )
                        ],
                    )
                )
                continue

            want_line = _render_access_group(item)
            if live is None:
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=target,
                        commands=[want_line],
                        before=[],
                        after=[want_line],
                        phase="forward",
                    )
                )
            elif live["access_list"] != item["access_list"]:
                changes.append(
                    self.make_change(
                        action=ChangeAction.UPDATE,
                        section=self.name,
                        target=target,
                        commands=[want_line],
                        before=[_render_access_group(live)],
                        after=[want_line],
                        phase="forward",
                        risks=[
                            RiskFlag(
                                code="ACL_REPLACEMENT",
                                severity=RiskSeverity.HIGH,
                                message=(
                                    f"Replacing bound access-list on {target}: "
                                    f"{live['access_list']} -> {item['access_list']}"
                                ),
                                section=self.name,
                                commands=[want_line],
                            )
                        ],
                    )
                )

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[list[dict[str, Any]] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, list) or not current:
            return None, [], []
        items: list[dict[str, Any]] = []
        for entry in current:
            if not isinstance(entry, dict) or not entry.get("access_list"):
                continue
            item: dict[str, Any] = {"access_list": entry["access_list"]}
            if entry.get("global"):
                item["global"] = True
            else:
                if entry.get("direction"):
                    item["direction"] = entry["direction"]
                if entry.get("interface"):
                    item["interface"] = entry["interface"]
            items.append(item)
        return (items if items else None), [], []
