"""Tier-2 plugin for Cisco ASA NAT configuration (Manual/Twice NAT + Auto/Object NAT).

Supports all three Cisco ASA 9.x NAT evaluation sections:
1. before_auto (Section 1: manual / twice NAT, evaluated before object NAT)
2. object_nat  (Section 2: auto NAT configured inside 'object network <name>')
3. after_auto  (Section 3: manual / twice NAT, evaluated after object NAT)

Ordering in before_auto and after_auto is preserved with explicit 1-based line
numbers ('nat (src,dst) <N> ...' / 'nat (src,dst) after-auto <N> ...') and any
reordering raises a HIGH-severity NAT_REORDER risk flag.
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
    SectionPlan,
    ValidationIssue,
)
from carve.core.plugin import PlanContext, ValidationContext
from carve.core.references import ExtractedReference, FieldReference, matches_ignore_pattern
from carve.platforms.cisco_asa.plugins._common import AsaTier2Plugin
from carve.transport.session import SessionProtocol

_MANUAL_NAT_RE = re.compile(r"^nat\s+\(([^,()]+),([^,()]+)\)\s+(?:(after-auto)\s+)?(.+)$")
_OBJ_NET_RE = re.compile(r"^object\s+network\s+(\S+)$")


def _norm(text: str) -> str:
    return " ".join(text.strip().split())


def _canonical_manual_rule(rule: str | dict[str, Any], section: str) -> dict[str, str]:
    """Normalize a manual NAT rule into {source_interface, dest_interface, body, full}."""
    if isinstance(rule, str):
        m = _MANUAL_NAT_RE.match(_norm(rule))
        if not m:
            raise ValueError(f"Invalid manual NAT syntax: {rule!r}")
        src, dst, _after, body = (
            m.group(1).strip(),
            m.group(2).strip(),
            m.group(3),
            _norm(m.group(4)),
        )
        # Strip optional leading line number if user included one
        parts = body.split(" ", 1)
        if parts[0].isdigit() and len(parts) == 2:
            body = parts[1]
    else:
        src = rule["source_interface"].strip()
        dst = rule["destination_interface"].strip()
        body = _norm(rule["rule"])
    prefix = f"nat ({src},{dst}) after-auto" if section == "after_auto" else f"nat ({src},{dst})"
    return {
        "source_interface": src,
        "destination_interface": dst,
        "body": body,
        "full": f"{prefix} {body}",
    }


def _render_numbered_manual(rule: dict[str, str], section: str, line_num: int) -> str:
    src, dst, body = rule["source_interface"], rule["destination_interface"], rule["body"]
    if section == "after_auto":
        return f"nat ({src},{dst}) after-auto {line_num} {body}"
    return f"nat ({src},{dst}) {line_num} {body}"


def parse_nat(output: str) -> dict[str, Any]:
    """Parse 'show running-config nat' into before_auto, after_auto, and object_nat."""
    before_auto: list[dict[str, str]] = []
    after_auto: list[dict[str, str]] = []
    object_nat: dict[str, str] = {}

    current_object: str | None = None
    for raw in (output or "").splitlines():
        if not raw.strip() or raw.strip() == "!":
            current_object = None
            continue
        if not raw[0].isspace():
            current_object = None
            line = _norm(raw)
            m_obj = _OBJ_NET_RE.match(line)
            if m_obj:
                current_object = m_obj.group(1)
                continue
            m_nat = _MANUAL_NAT_RE.match(line)
            if m_nat:
                src = m_nat.group(1).strip()
                dst = m_nat.group(2).strip()
                is_after = bool(m_nat.group(3))
                body = _norm(m_nat.group(4))
                prefix = f"nat ({src},{dst}) after-auto" if is_after else f"nat ({src},{dst})"
                rec = {
                    "source_interface": src,
                    "destination_interface": dst,
                    "body": body,
                    "full": f"{prefix} {body}",
                }
                if is_after:
                    after_auto.append(rec)
                else:
                    before_auto.append(rec)
        elif current_object is not None:
            child = _norm(raw)
            if child.startswith("nat "):
                object_nat[current_object] = child

    return {
        "before_auto": before_auto,
        "after_auto": after_auto,
        "object_nat": object_nat,
    }


_NAT_RULE_ACL_RE = re.compile(r"\baccess-list\s+(\S+)\b")


def _extract_nat_acl_refs(desired: Any) -> list[ExtractedReference]:
    if not isinstance(desired, dict):
        return []
    out: list[ExtractedReference] = []
    for sec in ("before_auto", "after_auto"):
        for idx, rule in enumerate(desired.get(sec) or []):
            text = rule if isinstance(rule, str) else ""
            if not text:
                continue
            for m in _NAT_RULE_ACL_RE.finditer(text):
                out.append(
                    ExtractedReference(
                        value=m.group(1),
                        item=f"{sec}[{idx}]",
                        field=sec,
                        path=f"{sec}[{idx}]",
                    )
                )
    return out


def _extract_nat_object_refs(desired: Any) -> list[ExtractedReference]:
    if not isinstance(desired, dict):
        return []
    out: list[ExtractedReference] = []
    for idx, item in enumerate(desired.get("object_nat") or []):
        if not isinstance(item, dict) or item.get("state", "present") == "absent":
            continue
        obj = item.get("object")
        if isinstance(obj, str) and obj:
            out.append(
                ExtractedReference(
                    value=obj,
                    item=obj,
                    field="object",
                    path=f"object_nat[{idx}].object",
                )
            )
    return out


class NatPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA NAT (manual before/after-auto and object auto-NAT)."""

    name = "nat"
    depends_on: tuple[str, ...] = (
        "object-network",
        "object-service",
        "object-group-network",
        "object-group-service",
        "interface",
    )
    field_references = (
        FieldReference(target_section="access-list", extractor=_extract_nat_acl_refs),
        FieldReference(target_section="object-network", extractor=_extract_nat_object_refs),
    )

    def schema(self) -> dict[str, Any]:
        manual_rule_obj = {
            "type": "object",
            "additionalProperties": False,
            "required": ["source_interface", "destination_interface", "rule"],
            "properties": {
                "source_interface": {"type": "string", "minLength": 1},
                "destination_interface": {"type": "string", "minLength": 1},
                "rule": {"type": "string", "minLength": 1},
            },
        }
        manual_list = {
            "type": "array",
            "items": {"oneOf": [{"type": "string", "minLength": 1}, manual_rule_obj]},
        }
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA nat section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "before_auto": manual_list,
                "after_auto": manual_list,
                "object_nat": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["object"],
                        "properties": {
                            "object": {"type": "string", "minLength": 1},
                            "rule": {"type": "string", "minLength": 1},
                            "state": {"type": "string", "enum": ["present", "absent"]},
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
            return [ValidationIssue(section=self.name, message="nat section must be a mapping")]

        for sec in ("before_auto", "after_auto"):
            rules = desired.get(sec)
            if rules is None:
                continue
            for idx, r in enumerate(rules):
                try:
                    parsed = _canonical_manual_rule(r, sec)
                    if not (
                        parsed["body"].startswith("source ")
                        or parsed["body"].startswith("destination ")
                    ):
                        issues.append(
                            ValidationIssue(
                                section=self.name,
                                path=f"{sec}[{idx}]",
                                message=(
                                    "Manual NAT rule body must start with "
                                "'source ' or 'destination ' "
                                    f"(got {parsed['body']!r})"
                                ),
                            )
                        )
                except ValueError as exc:
                    issues.append(
                        ValidationIssue(section=self.name, path=f"{sec}[{idx}]", message=str(exc))
                    )

        seen_objs: set[str] = set()
        for idx, item in enumerate(desired.get("object_nat") or []):
            obj = item.get("object", "")
            if obj in seen_objs:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"object_nat[{idx}].object",
                        message=f"Duplicate object_nat entry for {obj!r}",
                    )
                )
            seen_objs.add(obj)
            if item.get("state", "present") == "absent":
                if context and not check_confirmation(
                    context.confirm_removals, self.name, obj, context.matched_confirmations
                ):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"object_nat[{idx}].state",
                            message=(
                                f"Removing object NAT on {obj!r} is service-affecting and "
                                f"requires confirmation (confirm_removals.nat: [{obj}] "
                                f"or --confirm nat:{obj})."
                            ),
                        )
                    )
            else:
                rule = _norm(item.get("rule") or "")
                if not rule.startswith("nat ("):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"object_nat[{idx}].rule",
                            message=f"object_nat rule must start with 'nat (' (got {rule!r})",
                        )
                    )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        output = session.send_command("show running-config nat")
        return parse_nat(output)

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        changes: list[Change] = []

        for sec in ("before_auto", "after_auto"):
            if sec not in desired or desired[sec] is None:
                continue
            want_rules = [_canonical_manual_rule(r, sec) for r in desired[sec]]
            live_rules: list[dict[str, str]] = list(current.get(sec, []))
            changes.extend(self._plan_manual_section(sec, want_rules, live_rules))

        confirmations = context.confirm_removals if context else {}
        matched = context.matched_confirmations if context else None
        unconfirmed: list[GuardedOperation] = []

        if "object_nat" in desired and desired["object_nat"] is not None:
            live_obj: dict[str, str] = dict(current.get("object_nat") or {})
            prune_unmanaged = bool(desired.get("prune_unmanaged", True))
            ignore_patterns = [p for p in (desired.get("ignore") or []) if isinstance(p, str)]
            declared_objs: set[str] = set()

            def _plan_obj_nat_removal(obj_name: str, live_rule: str, *, undeclared: bool) -> None:
                cmds = [f"object network {obj_name}", f" no {live_rule}", "exit"]
                reason = (
                    f"Removing object NAT rule '{live_rule}' on object '{obj_name}' "
                    f"({'undeclared in YAML' if undeclared else 'state: absent'}) "
                    "alters live address translation."
                )
                if not check_confirmation(confirmations, self.name, obj_name, matched):
                    unconfirmed.append(
                        GuardedOperation(
                            section=self.name,
                            item=obj_name,
                            reason=reason,
                            commands=tuple(cmds),
                        )
                    )
                    return
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"object-nat {obj_name}",
                        commands=cmds,
                        before=[f"object network {obj_name}", f" {live_rule}"],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="GUARDED_REMOVAL",
                                severity=RiskSeverity.CRITICAL,
                                message=(
                                    f"Removing auto-NAT on object network "
                                    f"{obj_name} (confirmed)"
                                ),
                                section=self.name,
                                commands=cmds,
                            )
                        ],
                    )
                )

            for item in desired["object_nat"]:
                obj = item["object"]
                declared_objs.add(obj)
                state = item.get("state", "present")
                live_rule = live_obj.get(obj)
                if state == "absent":
                    if live_rule is None:
                        continue
                    _plan_obj_nat_removal(obj, live_rule, undeclared=False)
                    continue

                want_rule = _norm(item["rule"])
                if live_rule == want_rule:
                    continue
                cmds = [f"object network {obj}", f" {want_rule}", "exit"]
                action = ChangeAction.ADD if live_rule is None else ChangeAction.UPDATE
                risks = (
                    [
                        RiskFlag(
                            code="NAT_CHANGE",
                            severity=RiskSeverity.MEDIUM,
                            message=f"Updating auto-NAT on object network {obj}",
                            section=self.name,
                            commands=cmds,
                        )
                    ]
                    if action == ChangeAction.UPDATE
                    else []
                )
                changes.append(
                    self.make_change(
                        action=action,
                        section=self.name,
                        target=f"object-nat {obj}",
                        commands=cmds,
                        before=[f"object network {obj}", f" {live_rule}"] if live_rule else [],
                        after=[f"object network {obj}", f" {want_rule}"],
                        phase="forward",
                        risks=risks,
                    )
                )

            if prune_unmanaged:
                for obj_name in sorted(live_obj):
                    if obj_name in declared_objs:
                        continue
                    if any(matches_ignore_pattern(obj_name, pat) for pat in ignore_patterns):
                        continue
                    _plan_obj_nat_removal(obj_name, live_obj[obj_name], undeclared=True)

        if unconfirmed:
            raise ConfigError(format_guarded_error([], unconfirmed))

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def _plan_manual_section(
        self,
        section: str,
        want: list[dict[str, str]],
        live: list[dict[str, str]],
    ) -> list[Change]:
        want_full = [r["full"] for r in want]
        live_full = [r["full"] for r in live]
        if want_full == live_full:
            return []

        target = f"nat {section}"
        if not live:
            cmds = [_render_numbered_manual(r, section, i) for i, r in enumerate(want, start=1)]
            return [
                self.make_change(
                    action=ChangeAction.ADD,
                    section=self.name,
                    target=target,
                    commands=cmds,
                    before=[],
                    after=want_full,
                    phase="forward",
                )
            ]

        if not want:
            cmds = [f"no {r['full']}" for r in live]
            return [
                self.make_change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target=target,
                    commands=cmds,
                    before=live_full,
                    after=[],
                    phase="reverse",
                    risks=[
                        RiskFlag(
                            code="REMOVAL",
                            severity=RiskSeverity.HIGH,
                            message=f"Removing all {len(live)} manual NAT rule(s) in {section}",
                            section=self.name,
                            commands=cmds,
                        )
                    ],
                )
            ]

        # Check pure append
        if len(live_full) < len(want_full) and want_full[: len(live_full)] == live_full:
            cmds = [
                _render_numbered_manual(r, section, i)
                for i, r in enumerate(want[len(live) :], start=len(live) + 1)
            ]
            return [
                self.make_change(
                    action=ChangeAction.ADD,
                    section=self.name,
                    target=target,
                    commands=cmds,
                    before=live_full,
                    after=want_full,
                    phase="forward",
                )
            ]

        # Detect reordering among common rules
        want_pos = {f: idx for idx, f in enumerate(want_full)}
        common_order = [want_pos[f] for f in live_full if f in want_pos]
        reordered = common_order != sorted(common_order)

        # Remove rules that are no longer desired or out of order, then insert at exact line numbers
        keep_set: set[str] = set()
        if not reordered:
            keep_set = set(live_full) & set(want_full)

        cmds: list[str] = []
        for r in live:
            if r["full"] not in keep_set:
                cmds.append(f"no {r['full']}")
        for pos, r in enumerate(want, start=1):
            if r["full"] not in keep_set:
                cmds.append(_render_numbered_manual(r, section, pos))

        action = ChangeAction.REORDER if reordered else ChangeAction.UPDATE
        risks = [
            RiskFlag(
                code="NAT_REORDER" if reordered else "NAT_CHANGE",
                severity=RiskSeverity.HIGH if reordered else RiskSeverity.MEDIUM,
                message=(
                    f"Reordering manual NAT rules in {section}"
                    if reordered
                    else f"Updating manual NAT rules in {section}"
                ),
                section=self.name,
                commands=cmds,
            )
        ]
        return [
            self.make_change(
                action=action,
                section=self.name,
                target=target,
                commands=cmds,
                before=live_full,
                after=want_full,
                phase="forward",
                risks=risks,
            )
        ]

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict):
            return None, [], []
        out: dict[str, Any] = {}
        for bucket in ("before_auto", "after_auto"):
            rules = current.get(bucket) or []
            if rules:
                out[bucket] = [
                    {
                        "source_interface": r["source_interface"],
                        "destination_interface": r["destination_interface"],
                        "rule": r["body"],
                    }
                    for r in rules
                    if isinstance(r, dict) and r.get("body")
                ]
        obj_nat = current.get("object_nat") or {}
        if obj_nat:
            out["object_nat"] = [
                {"object": obj_name, "rule": obj_nat[obj_name]}
                for obj_name in sorted(obj_nat)
                if obj_nat[obj_name]
            ]
        return (out if out else None), [], []
