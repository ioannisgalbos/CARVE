"""Tier-2 plugin for Cisco ASA Multiple Context Mode (system execution space).

Manages the system-context configuration on hardware ASA / Firepower appliances
running in multiple context mode (not supported on ASAv):
- admin-context <name>
- class <name> (resource management classes with limit-resource entries)
- context <name> (description, member, allocate-interface, config-url,
  join-failover-group)

Per-context configurations are managed as separate CARVE device targets with
'metadata.context: <context_name>', which triggers 'changeto context <name>'
on the SSH session and reuses all existing CARVE sections.

Safety design:
- Undeclared contexts and classes on the device are never auto-deleted.
- Removing a context requires 'state: absent' AND 'allow_delete: true' on the
  multi-context section (raises CRITICAL CONTEXT_REMOVAL).
- Changing admin-context raises CRITICAL ADMIN_CONTEXT_CHANGE.
- Deallocating an interface from a context raises HIGH INTERFACE_DEALLOCATION.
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
from carve.core.references import ExtractedReference, FieldReference
from carve.platforms.cisco_asa.plugins._common import AsaTier2Plugin, parse_indented_blocks
from carve.transport.session import SessionProtocol

_ADMIN_CTX_RE = re.compile(r"^admin-context\s+(\S+)$")
_LIMIT_RES_RE = re.compile(r"^limit-resource\s+(\S+)\s+(\S+)$")
_ALLOC_IF_RE = re.compile(
    r"^allocate-interface\s+(\S+)(?:\s+(\S+))?(?:\s+(visible|invisible))?$"
)


def parse_multi_context(output: str) -> dict[str, Any]:
    """Parse system-context running-config for admin-context, classes, and contexts."""
    state: dict[str, Any] = {
        "admin_context": None,
        "classes": {},
        "contexts": {},
    }
    for raw in (output or "").splitlines():
        line = raw.strip()
        if m := _ADMIN_CTX_RE.match(line):
            state["admin_context"] = m.group(1)

    for header, children in parse_indented_blocks(output, "class "):
        name = header[len("class ") :].strip()
        if not name:
            continue
        limits: dict[str, str] = {}
        for line in children:
            if m := _LIMIT_RES_RE.match(line):
                limits[m.group(1)] = m.group(2)
        state["classes"][name] = {"name": name, "limits": limits}

    for header, children in parse_indented_blocks(output, "context "):
        name = header[len("context ") :].strip()
        if not name:
            continue
        ctx: dict[str, Any] = {
            "name": name,
            "description": None,
            "member": None,
            "allocate_interfaces": [],
            "config_url": None,
            "join_failover_group": None,
        }
        for line in children:
            if line.startswith("description "):
                ctx["description"] = line[len("description ") :].strip()
            elif line.startswith("member "):
                ctx["member"] = line[len("member ") :].strip()
            elif line.startswith("config-url "):
                ctx["config_url"] = line[len("config-url ") :].strip()
            elif line.startswith("join-failover-group "):
                val = line[len("join-failover-group ") :].strip()
                if val.isdigit():
                    ctx["join_failover_group"] = int(val)
            elif m := _ALLOC_IF_RE.match(line):
                phys = m.group(1)
                second = m.group(2)
                third = m.group(3)
                mapped: str | None = None
                visibility: str | None = None
                if second in ("visible", "invisible") and third is None:
                    visibility = second
                else:
                    mapped = second
                    visibility = third
                entry: dict[str, Any] = {"physical": phys}
                if mapped:
                    entry["mapped"] = mapped
                if visibility:
                    entry["visibility"] = visibility
                ctx["allocate_interfaces"].append(entry)
        state["contexts"][name] = ctx
    return state


def _alloc_cmd(entry: dict[str, Any]) -> str:
    cmd = f"allocate-interface {entry['physical']}"
    if entry.get("mapped"):
        cmd += f" {entry['mapped']}"
    if entry.get("visibility"):
        cmd += f" {entry['visibility']}"
    return cmd


class MultiContextPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA system-context multi-context configuration."""

    name = "multi-context"
    depends_on: tuple[str, ...] = ("interface",)
    field_references: tuple[FieldReference, ...] = (
        FieldReference(
            target_section="interface",
            target_field="name",
            extractor=lambda desired: MultiContextPlugin._extract_allocated_interface_refs(desired),
        ),
    )

    @staticmethod
    def _extract_allocated_interface_refs(desired: Any) -> list[ExtractedReference]:
        if not isinstance(desired, dict):
            return []
        refs: list[ExtractedReference] = []
        for c_idx, ctx in enumerate(desired.get("contexts") or []):
            if not isinstance(ctx, dict) or ctx.get("state", "present") == "absent":
                continue
            ctx_name = str(ctx.get("name") or f"contexts[{c_idx}]")
            for a_idx, alloc in enumerate(ctx.get("allocate_interfaces") or []):
                if not isinstance(alloc, dict):
                    continue
                phys = alloc.get("physical")
                if isinstance(phys, str) and phys:
                    refs.append(
                        ExtractedReference(
                            value=phys,
                            item=ctx_name,
                            field="allocate_interfaces",
                            path=f"contexts[{c_idx}].allocate_interfaces[{a_idx}].physical",
                        )
                    )
        return refs

    def __init__(self) -> None:
        super().__init__()
        self._allow_delete = False
        self._pending_deletes: list[str] = []

    def schema(self) -> dict[str, Any]:
        alloc_schema = {
            "type": "object",
            "additionalProperties": False,
            "required": ["physical"],
            "properties": {
                "physical": {"type": "string", "minLength": 1},
                "mapped": {"type": ["string", "null"]},
                "visibility": {"type": ["string", "null"], "enum": ["visible", "invisible", None]},
            },
        }
        class_schema = {
            "type": "object",
            "additionalProperties": False,
            "required": ["name"],
            "properties": {
                "name": {"type": "string", "minLength": 1},
                "state": {"type": "string", "enum": ["present", "absent"]},
                "limits": {
                    "type": "object",
                    "additionalProperties": {"type": ["string", "integer"]},
                },
            },
        }
        context_schema = {
            "type": "object",
            "additionalProperties": False,
            "required": ["name"],
            "properties": {
                "name": {"type": "string", "minLength": 1},
                "state": {"type": "string", "enum": ["present", "absent"]},
                "description": {"type": ["string", "null"]},
                "member": {"type": ["string", "null"]},
                "allocate_interfaces": {"type": "array", "items": alloc_schema},
                "config_url": {"type": ["string", "null"]},
                "join_failover_group": {"type": ["integer", "null"], "enum": [1, 2, None]},
            },
        }
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA multi-context section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "admin_context": {"type": ["string", "null"], "minLength": 1},
                "allow_delete": {"type": "boolean", "default": False},
                "classes": {"type": "array", "items": class_schema},
                "contexts": {"type": "array", "items": context_schema},
                "confirm_remove": {"type": "array", "items": {"type": "string"}},
            },
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, dict):
            return [
                ValidationIssue(
                    section=self.name, message="multi-context section must be a mapping"
                )
            ]
        seen_classes: set[str] = set()
        for idx, cls_item in enumerate(desired.get("classes") or []):
            name = cls_item.get("name")
            if not name or any(ch.isspace() for ch in str(name)):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        message="Resource class name must be a non-empty token without spaces",
                        path=f"classes[{idx}].name",
                    )
                )
            elif name in seen_classes:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        message=f"Duplicate resource class {name!r}",
                        path=f"classes[{idx}].name",
                    )
                )
            else:
                seen_classes.add(name)

        seen_ctxs: set[str] = set()
        for idx, ctx_item in enumerate(desired.get("contexts") or []):
            name = ctx_item.get("name")
            if not name or any(ch.isspace() for ch in str(name)):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        message="Context name must be a non-empty token without spaces",
                        path=f"contexts[{idx}].name",
                    )
                )
            elif name in seen_ctxs:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        message=f"Duplicate context {name!r}",
                        path=f"contexts[{idx}].name",
                    )
                )
            else:
                seen_ctxs.add(name)
            if ctx_item.get("state", "present") == "present" and not ctx_item.get("config_url"):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        message=(
                            f"Context {name!r} should declare config_url (e.g. disk0:/{name}.cfg)"
                        ),
                        severity="warning",
                        path=f"contexts[{idx}].config_url",
                    )
                )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        output = session.send_command("show running-config")
        return parse_multi_context(output)

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        confirmations = context.confirm_removals if context else {}
        matched = context.matched_confirmations if context else None
        self._allow_delete = bool(desired.get("allow_delete", False))
        self._pending_deletes = []
        changes: list[Change] = []
        unconfirmed: list[GuardedOperation] = []

        live_classes: dict[str, dict[str, Any]] = current.get("classes") or {}
        live_contexts: dict[str, dict[str, Any]] = current.get("contexts") or {}

        # 1. Resource classes first (contexts reference them via 'member')
        for cls_item in desired.get("classes") or []:
            name = cls_item["name"]
            state = cls_item.get("state", "present")
            live = live_classes.get(name)
            if state == "absent":
                if live is not None:
                    cmd = f"no class {name}"
                    if not check_confirmation(confirmations, self.name, name, matched):
                        unconfirmed.append(
                            GuardedOperation(
                                section=self.name,
                                item=name,
                                reason=(
                                    f"Removing resource class {name!r} resets resource limits "
                                    "for member contexts."
                                ),
                                commands=(cmd,),
                            )
                        )
                    changes.append(
                        self.make_change(
                            action=ChangeAction.DELETE,
                            section=self.name,
                            target=f"class {name}",
                            commands=[cmd],
                            before=[f"class {name}"],
                            after=[],
                            phase="reverse",
                        )
                    )
                continue

            desired_limits = {str(k): str(v) for k, v in (cls_item.get("limits") or {}).items()}
            live_limits = dict((live or {}).get("limits") or {})
            sub_cmds: list[str] = []
            for res_name in sorted(live_limits):
                if res_name not in desired_limits:
                    sub_cmds.append(f" no limit-resource {res_name}")
            for res_name, des_val in sorted(desired_limits.items()):
                if live_limits.get(res_name) != des_val:
                    sub_cmds.append(f" limit-resource {res_name} {des_val}")

            if live is None or sub_cmds:
                cmds = [f"class {name}", *sub_cmds, "exit"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD if live is None else ChangeAction.UPDATE,
                        section=self.name,
                        target=f"class {name}",
                        commands=cmds,
                        before=[f"class {name}"] if live else [],
                        after=cmds,
                        phase="forward",
                    )
                )

        # 2. Security contexts
        for ctx_item in desired.get("contexts") or []:
            name = ctx_item["name"]
            state = ctx_item.get("state", "present")
            live = live_contexts.get(name)
            if state == "absent":
                if live is not None:
                    cmd = f"no context {name}"
                    if not check_confirmation(confirmations, self.name, name, matched):
                        unconfirmed.append(
                            GuardedOperation(
                                section=self.name,
                                item=name,
                                reason=(
                                    f"Deleting security context {name!r} terminates all traffic "
                                    "and sessions in that context."
                                ),
                                commands=(cmd,),
                            )
                        )
                    self._pending_deletes.append(name)
                    note = "" if self._allow_delete else " (blocked until allow_delete: true)"
                    changes.append(
                        self.make_change(
                            action=ChangeAction.DELETE,
                            section=self.name,
                            target=f"context {name}",
                            commands=[cmd],
                            before=[f"context {name}"],
                            after=[],
                            phase="reverse",
                            risks=[
                                RiskFlag(
                                    code="CONTEXT_REMOVAL",
                                    severity=RiskSeverity.CRITICAL,
                                    message=(
                                        f"Deleting security context {name!r} terminates all "
                                        f"traffic and sessions in that context{note}"
                                    ),
                                    section=self.name,
                                    commands=[cmd],
                                )
                            ],
                        )
                    )
                continue

            sub_cmds = []
            risks: list[RiskFlag] = []
            live_ctx = live or {}

            if "description" in ctx_item and ctx_item["description"] != live_ctx.get("description"):
                if ctx_item["description"]:
                    sub_cmds.append(f" description {ctx_item['description']}")
                elif live_ctx.get("description"):
                    sub_cmds.append(" no description")

            if "member" in ctx_item and ctx_item["member"] != live_ctx.get("member"):
                if ctx_item["member"]:
                    sub_cmds.append(f" member {ctx_item['member']}")
                elif live_ctx.get("member"):
                    sub_cmds.append(f" no member {live_ctx['member']}")

            if "allocate_interfaces" in ctx_item:
                des_allocs = [_alloc_cmd(a) for a in (ctx_item.get("allocate_interfaces") or [])]
                live_allocs = [_alloc_cmd(a) for a in (live_ctx.get("allocate_interfaces") or [])]
                for old_cmd in live_allocs:
                    if old_cmd not in des_allocs:
                        phys = old_cmd.split()[1]
                        rem = f" no allocate-interface {phys}"
                        sub_cmds.append(rem)
                        risks.append(
                            RiskFlag(
                                code="INTERFACE_DEALLOCATION",
                                severity=RiskSeverity.HIGH,
                                message=(
                                    f"Removing interface {phys} from context {name!r} disrupts "
                                    "traffic on that interface"
                                ),
                                section=self.name,
                                commands=[f"context {name}", rem],
                            )
                        )
                for new_cmd in des_allocs:
                    if new_cmd not in live_allocs:
                        sub_cmds.append(f" {new_cmd}")

            if "config_url" in ctx_item and ctx_item["config_url"] != live_ctx.get("config_url"):
                if ctx_item["config_url"]:
                    sub_cmds.append(f" config-url {ctx_item['config_url']}")

            if "join_failover_group" in ctx_item and ctx_item[
                "join_failover_group"
            ] != live_ctx.get("join_failover_group"):
                if ctx_item["join_failover_group"] is not None:
                    sub_cmds.append(f" join-failover-group {ctx_item['join_failover_group']}")
                elif live_ctx.get("join_failover_group") is not None:
                    sub_cmds.append(" no join-failover-group")

            if live is None or sub_cmds:
                cmds = [f"context {name}", *sub_cmds, "exit"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD if live is None else ChangeAction.UPDATE,
                        section=self.name,
                        target=f"context {name}",
                        commands=cmds,
                        before=[f"context {name}"] if live else [],
                        after=cmds,
                        phase="forward",
                        risks=risks,
                    )
                )

        # 3. admin-context
        if desired.get("admin_context") and desired["admin_context"] != current.get(
            "admin_context"
        ):
            cmd = f"admin-context {desired['admin_context']}"
            changes.append(
                self.make_change(
                    action=ChangeAction.UPDATE,
                    section=self.name,
                    target="admin-context",
                    commands=[cmd],
                    before=(
                        [f"admin-context {current['admin_context']}"]
                        if current.get("admin_context")
                        else []
                    ),
                    after=[cmd],
                    phase="forward",
                    risks=[
                        RiskFlag(
                            code="ADMIN_CONTEXT_CHANGE",
                            severity=RiskSeverity.CRITICAL,
                            message=(
                                f"Changing admin-context to {desired['admin_context']!r} "
                                "changes which context provides system management access"
                            ),
                            section=self.name,
                            commands=[cmd],
                        )
                    ],
                )
            )

        if not changes:
            return self.empty_plan(self.name)
        if unconfirmed:
            raise ConfigError(format_guarded_error([], unconfirmed))

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        if self._pending_deletes and not self._allow_delete:
            return SectionApplyResult(
                section=plan.section,
                phase=plan.phase,
                success=False,
                commands_sent=[],
                error=(
                    f"Refusing to delete security context(s) {self._pending_deletes}: "
                    "set 'allow_delete: true' under multi-context to confirm context removal."
                ),
            )
        return super().apply(plan, session)

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict):
            return None, [], []
        has_any = bool(
            current.get("admin_context")
            or current.get("classes")
            or current.get("contexts")
        )
        if not has_any:
            return None, [], []
        out: dict[str, Any] = {}
        if current.get("admin_context"):
            out["admin_context"] = current["admin_context"]
        if current.get("classes"):
            out["classes"] = [
                {
                    "name": c["name"],
                    **({"limits": dict(c["limits"])} if c.get("limits") else {}),
                }
                for _, c in sorted(current["classes"].items())
            ]
        if current.get("contexts"):
            ctxs = []
            for _, ctx in sorted(current["contexts"].items()):
                entry: dict[str, Any] = {"name": ctx["name"]}
                if ctx.get("description"):
                    entry["description"] = ctx["description"]
                if ctx.get("member"):
                    entry["member"] = ctx["member"]
                if ctx.get("allocate_interfaces"):
                    entry["allocate_interfaces"] = [dict(a) for a in ctx["allocate_interfaces"]]
                if ctx.get("config_url"):
                    entry["config_url"] = ctx["config_url"]
                if ctx.get("join_failover_group") is not None:
                    entry["join_failover_group"] = ctx["join_failover_group"]
                ctxs.append(entry)
            out["contexts"] = ctxs
        return out, [], []
