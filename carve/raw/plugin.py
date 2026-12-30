"""Platform-neutral Tier-0 Raw-CLI Base Layer plugin.

Manages any running-config line or parent/child block that is not owned by a
Tier-1 declarative spec or Tier-2 specialized plugin.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal

from carve.core.models import (
    Change,
    ChangeAction,
    ImportedSecret,
    RiskFlag,
    RiskSeverity,
    SectionApplyResult,
    SectionPlan,
    SectionVerifyResult,
    ValidationIssue,
)
from carve.core.plugin import BaseSectionPlugin, PlanContext, ValidationContext
from carve.raw.profile import RawPlatformProfile
from carve.raw.tree import ConfigNode, ConfigTree, parse_config_tree
from carve.transport.session import SessionProtocol

_ENV_SANITIZE_RE = re.compile(r"[^A-Za-z0-9]+")
_ASA_MASK_RE = re.compile(r"^\*{3,}$")


def _raw_secret_placeholder(host: str, section: str, key: str) -> tuple[str, str]:
    parts = [p for p in (host, section, key) if p]
    env_var = "CARVE_" + "_".join(_ENV_SANITIZE_RE.sub("_", p).strip("_").upper() for p in parts)
    return f"{{{{ secret:{env_var} }}}}", env_var


@dataclass
class _DesiredBlock:
    parent: str
    children: list[str | _DesiredBlock] = field(default_factory=list)

    def render(self, indent_unit: str = " ", depth: int = 0) -> list[str]:
        prefix = indent_unit * depth
        out = [f"{prefix}{self.parent}"]
        for child in self.children:
            if isinstance(child, str):
                out.append(f"{indent_unit * (depth + 1)}{child}")
            else:
                out.extend(child.render(indent_unit=indent_unit, depth=depth + 1))
        return out

    def all_lines(self) -> list[str]:
        out = [self.parent]
        for child in self.children:
            if isinstance(child, str):
                out.append(child)
            else:
                out.extend(child.all_lines())
        return out


def _parse_desired_block(raw: dict[str, Any]) -> _DesiredBlock:
    parent = str(raw["parent"]).strip()
    children: list[str | _DesiredBlock] = []
    for item in raw.get("children") or []:
        if isinstance(item, str):
            children.append(item.strip())
        elif isinstance(item, dict):
            children.append(_parse_desired_block(item))
    return _DesiredBlock(parent=parent, children=children)


class RawCliPlugin(BaseSectionPlugin):
    """Tier-0 generic raw-CLI base layer section plugin."""

    name = "raw"
    tier: Literal[0, 1, 2] = 0
    depends_on: tuple[str, ...] = ()

    def __init__(self, profile: RawPlatformProfile) -> None:
        self.profile = profile
        self.platform = profile.platform
        self._unmasked_commands: dict[tuple[str, str], list[str]] = {}

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": f"{self.platform} raw CLI base layer",
            "description": (
                "Generic raw CLI lines and owned parent/child blocks for configuration "
                "sections without a dedicated Tier-1 spec or Tier-2 plugin."
            ),
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "lines": {
                    "type": "array",
                    "description": (
                        "Top-level single-line CLI commands to ensure are present. "
                        "Unrelated top-level lines on the device are left untouched."
                    ),
                    "items": {"type": "string", "minLength": 1},
                },
                "blocks": {
                    "type": "array",
                    "description": (
                        "Parent configuration blocks whose children CARVE owns. "
                        "Missing children are added and extra children inside each "
                        "declared parent are removed (negated)."
                    ),
                    "items": {"$ref": "#/$defs/raw_block"},
                },
                "absent": {
                    "type": "array",
                    "description": (
                        "Top-level CLI lines or parent headers to ensure are absent "
                        "(negated if present on the device)."
                    ),
                    "items": {"type": "string", "minLength": 1},
                },
            },
            "$defs": {
                "raw_block": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["parent"],
                    "properties": {
                        "parent": {"type": "string", "minLength": 1},
                        "children": {
                            "type": "array",
                            "default": [],
                            "items": {
                                "anyOf": [
                                    {"type": "string", "minLength": 1},
                                    {"$ref": "#/$defs/raw_block"},
                                ]
                            },
                        },
                    },
                }
            },
        }

    # ---------------------------------------------------------------- validate
    def validate(
        self, desired: Any, context: ValidationContext
    ) -> list[ValidationIssue]:
        if not isinstance(desired, dict):
            return []

        issues: list[ValidationIssue] = []
        declared_present: set[str] = set()

        for idx, line in enumerate(desired.get("lines") or []):
            if not isinstance(line, str):
                continue
            stripped = line.strip()
            path = f"lines[{idx}]"
            if not stripped:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=path,
                        message="Raw CLI line must not be blank.",
                    )
                )
                continue
            if self.profile.is_ephemeral(stripped):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=path,
                        message=f"Line {stripped!r} is an ephemeral/non-config line.",
                    )
                )
                continue
            owner = self.profile.owner_of(stripped)
            if owner is not None:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=path,
                        message=(
                            f"Line {self.profile.mask_line(stripped)!r} is owned by "
                            f"section {owner!r}; manage it in the {owner!r} section "
                            "instead of 'raw'."
                        ),
                    )
                )
            declared_present.add(stripped)

        for idx, blk in enumerate(desired.get("blocks") or []):
            if not isinstance(blk, dict) or not isinstance(blk.get("parent"), str):
                continue
            parent = blk["parent"].strip()
            path = f"blocks[{idx}].parent"
            if not parent:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=path,
                        message="Raw block parent must not be blank.",
                    )
                )
                continue
            if self.profile.is_ephemeral(parent):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=path,
                        message=f"Block parent {parent!r} is an ephemeral/non-config line.",
                    )
                )
                continue
            owner = self.profile.owner_of(parent)
            if owner is not None:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=path,
                        message=(
                            f"Block parent {self.profile.mask_line(parent)!r} is owned by "
                            f"section {owner!r}; manage it in the {owner!r} section "
                            "instead of 'raw'."
                        ),
                    )
                )
            declared_present.add(parent)

        for idx, line in enumerate(desired.get("absent") or []):
            if not isinstance(line, str):
                continue
            stripped = line.strip()
            path = f"absent[{idx}]"
            if not stripped:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=path,
                        message="Raw absent line must not be blank.",
                    )
                )
                continue
            owner = self.profile.owner_of(stripped)
            if owner is not None:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=path,
                        message=(
                            f"Absent line {self.profile.mask_line(stripped)!r} is owned by "
                            f"section {owner!r}; manage it in the {owner!r} section "
                            "instead of 'raw'."
                        ),
                    )
                )
            if stripped in declared_present:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=path,
                        message=(
                            f"Line {self.profile.mask_line(stripped)!r} is declared in both "
                            "present (lines/blocks) and absent."
                        ),
                    )
                )

        return issues

    # ---------------------------------------------------------------- fetch
    def fetch(self, session: SessionProtocol) -> ConfigTree:
        output = session.send_command(self.profile.show_command)
        return parse_config_tree(
            output, ephemeral_patterns=self.profile.ephemeral_patterns
        )

    def _live_secret_equivalent(self, desired_line: str, live_line: str) -> bool:
        """Return True if live_line is the ASA-masked (*****) form of desired_line."""
        found = self.profile.extract_secret_token(live_line)
        if found is None or not _ASA_MASK_RE.match(found[1]):
            return False
        return self.profile.mask_line(live_line) == self.profile.mask_line(desired_line)

    def _has_line(self, desired_line: str, live_lines: set[str]) -> bool:
        if desired_line in live_lines:
            return True
        return any(self._live_secret_equivalent(desired_line, lv) for lv in live_lines)

    # ---------------------------------------------------------------- plan
    def _render_add_block(self, block: _DesiredBlock, depth: int = 0) -> list[str]:
        ind = self.profile.indent_unit
        cmds = [f"{ind * depth}{block.parent}"]
        for child in block.children:
            if isinstance(child, str):
                cmds.append(f"{ind * (depth + 1)}{child}")
            else:
                cmds.extend(self._render_add_block(child, depth=depth + 1))
        cmds.append(f"{ind * depth}{self.profile.exit_command}")
        return cmds

    def _diff_block_children(
        self, desired: _DesiredBlock, current: ConfigNode, depth: int = 0
    ) -> list[str]:
        """Compute inner CLI commands (excluding outer parent/exit) to reconcile children."""
        ind = self.profile.indent_unit
        cur_map = current.child_map()
        desired_keys: set[str] = set()
        cmds: list[str] = []

        add_cmds: list[str] = []
        for child in desired.children:
            if isinstance(child, str):
                matched_live = (
                    child
                    if child in cur_map
                    else next(
                        (k for k in cur_map if self._live_secret_equivalent(child, k)),
                        None,
                    )
                )
                desired_keys.add(matched_live or child)
                if matched_live is None:
                    add_cmds.append(f"{ind * (depth + 1)}{child}")
            else:
                desired_keys.add(child.parent)
                cur_sub = cur_map.get(child.parent)
                if cur_sub is None:
                    add_cmds.extend(self._render_add_block(child, depth=depth + 1))
                else:
                    nested = self._diff_block_children(child, cur_sub, depth=depth + 1)
                    if nested:
                        add_cmds.append(f"{ind * (depth + 1)}{child.parent}")
                        add_cmds.extend(nested)
                        add_cmds.append(f"{ind * (depth + 1)}{self.profile.exit_command}")

        # Remove extra children before adding replacements so single-value
        # submode commands (e.g. ASA crypto ikev2 policy encryption) do not
        # fail when negating the replaced value.
        for cur_child in current.children:
            if cur_child.line not in desired_keys:
                neg = self.profile.negate(cur_child.line)
                cmds.append(f"{ind * (depth + 1)}{neg}")

        cmds.extend(add_cmds)
        return cmds

    def _mgmt_risk(
        self,
        target: str,
        raw_lines: list[str],
        masked_cmds: list[str],
        *,
        is_delete: bool = False,
    ) -> list[RiskFlag]:
        risks: list[RiskFlag] = []
        if self.profile.touches_mgmt_access(raw_lines):
            risks.append(
                RiskFlag(
                    code="MGMT_ACCESS",
                    severity=RiskSeverity.HIGH,
                    message=f"Raw CLI change touches management access: {target}",
                    section=self.name,
                    commands=masked_cmds,
                )
            )
        elif is_delete:
            risks.append(
                RiskFlag(
                    code="REMOVAL",
                    severity=RiskSeverity.MEDIUM,
                    message=f"Removing raw CLI configuration: {target}",
                    section=self.name,
                    commands=masked_cmds,
                )
            )
        return risks

    def plan(
        self, desired: Any, current: ConfigTree, context: PlanContext
    ) -> SectionPlan:
        self._unmasked_commands = {}
        if not isinstance(desired, dict):
            return SectionPlan(section=self.name, tier=self.tier, changes=[])

        tree = current if isinstance(current, ConfigTree) else ConfigTree()
        root_lines = tree.root_lines()
        changes: list[Change] = []

        # 1. Top-level lines (add if missing; never remove unrelated top-level lines)
        for raw_line in desired.get("lines") or []:
            line = str(raw_line).strip()
            if not line or self._has_line(line, root_lines):
                continue
            masked_line = self.profile.mask_line(line)
            masked_cmds = [masked_line]
            self._unmasked_commands[("forward", masked_line)] = [line]
            risks = self._mgmt_risk(masked_line, [line], masked_cmds)
            changes.append(
                Change(
                    action=ChangeAction.ADD,
                    section=self.name,
                    target=masked_line,
                    commands=masked_cmds,
                    before=[],
                    after=[masked_line],
                    phase="forward",
                    risks=risks,
                )
            )

        # 2. Owned parent/child blocks
        for raw_blk in desired.get("blocks") or []:
            blk = _parse_desired_block(raw_blk)
            cur_node = tree.merged_root(blk.parent)
            target = self.profile.mask_line(blk.parent)

            if cur_node is None:
                actual_cmds = self._render_add_block(blk, depth=0)
                masked_cmds = [self.profile.mask_line(c) for c in actual_cmds]
                after_lines = [
                    self.profile.mask_line(ln)
                    for ln in blk.render(indent_unit=self.profile.indent_unit)
                ]
                self._unmasked_commands[("forward", target)] = actual_cmds
                risks = self._mgmt_risk(target, blk.all_lines(), masked_cmds)
                changes.append(
                    Change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=target,
                        commands=masked_cmds,
                        before=[],
                        after=after_lines,
                        phase="forward",
                        risks=risks,
                    )
                )
            else:
                inner_cmds = self._diff_block_children(blk, cur_node, depth=0)
                if not inner_cmds:
                    continue
                actual_cmds = [blk.parent, *inner_cmds, self.profile.exit_command]
                masked_cmds = [self.profile.mask_line(c) for c in actual_cmds]
                before_lines = [
                    self.profile.mask_line(ln)
                    for ln in cur_node.render(indent_unit=self.profile.indent_unit)
                ]
                after_lines = [
                    self.profile.mask_line(ln)
                    for ln in blk.render(indent_unit=self.profile.indent_unit)
                ]
                self._unmasked_commands[("forward", target)] = actual_cmds
                check_lines = [blk.parent, *inner_cmds, *blk.all_lines()]
                risks = self._mgmt_risk(target, check_lines, masked_cmds)
                changes.append(
                    Change(
                        action=ChangeAction.UPDATE,
                        section=self.name,
                        target=target,
                        commands=masked_cmds,
                        before=before_lines,
                        after=after_lines,
                        phase="forward",
                        risks=risks,
                    )
                )

        # 3. Explicitly absent top-level lines or parent blocks
        for raw_line in desired.get("absent") or []:
            line = str(raw_line).strip()
            if not line:
                continue
            cur_node = tree.merged_root(line)
            if cur_node is None:
                continue
            neg_cmd = self.profile.negate(line)
            target = self.profile.mask_line(line)
            masked_cmds = [self.profile.mask_line(neg_cmd)]
            before_lines = [
                self.profile.mask_line(ln)
                for ln in cur_node.render(indent_unit=self.profile.indent_unit)
            ]
            self._unmasked_commands[("reverse", target)] = [neg_cmd]
            check_lines = [line, neg_cmd, *cur_node.iter_lines()]
            risks = self._mgmt_risk(target, check_lines, masked_cmds, is_delete=True)
            changes.append(
                Change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target=target,
                    commands=masked_cmds,
                    before=before_lines,
                    after=[],
                    phase="reverse",
                    risks=risks,
                )
            )

        return SectionPlan(section=self.name, tier=self.tier, changes=changes)

    # ---------------------------------------------------------------- apply
    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        masked_commands = plan.commands()
        actual_commands: list[str] = []
        for change in plan.changes:
            key = (change.phase, change.target)
            actual_commands.extend(self._unmasked_commands.get(key, change.commands))
        try:
            output = session.send_config(actual_commands) if actual_commands else ""
        except Exception as exc:  # noqa: BLE001
            return SectionApplyResult(
                section=plan.section,
                phase=plan.phase,
                success=False,
                commands_sent=masked_commands,
                error=self.profile.mask_text(str(exc)),
            )
        return SectionApplyResult(
            section=plan.section,
            phase=plan.phase,
            commands_sent=masked_commands,
            output=self.profile.mask_text(output),
        )

    # ---------------------------------------------------------------- verify
    def verify(self, desired: Any, session: SessionProtocol) -> SectionVerifyResult:
        current = self.fetch(session)
        drift_plan = self.plan(desired, current, PlanContext())
        return SectionVerifyResult(
            section=self.name,
            in_sync=not drift_plan.has_changes,
            drift=drift_plan.changes,
        )

    # ---------------------------------------------------------------- export
    def _export_line(
        self,
        line: str,
        *,
        host: str,
        path: str,
        secret_counter: list[int],
        secrets: list[ImportedSecret],
    ) -> str:
        found = self.profile.extract_secret_token(line)
        if found is None:
            return line
        prefix, secret_val = found
        idx = secret_counter[0]
        secret_counter[0] += 1
        ph, env_var = _raw_secret_placeholder(host, self.name, f"secret_{idx}")
        secrets.append(
            ImportedSecret(
                section=self.name,
                path=path,
                placeholder=ph,
                env_var=env_var,
            )
        )
        return line.replace(f"{prefix}{secret_val}", f"{prefix}{ph}", 1)

    def _export_node(
        self,
        node: ConfigNode,
        *,
        host: str,
        path: str,
        secret_counter: list[int],
        secrets: list[ImportedSecret],
    ) -> dict[str, Any]:
        parent = self._export_line(
            node.line,
            host=host,
            path=f"{path}.parent",
            secret_counter=secret_counter,
            secrets=secrets,
        )
        children: list[str | dict[str, Any]] = []
        for idx, child in enumerate(node.children):
            cpath = f"{path}.children[{idx}]"
            if child.children:
                children.append(
                    self._export_node(
                        child,
                        host=host,
                        path=cpath,
                        secret_counter=secret_counter,
                        secrets=secrets,
                    )
                )
            else:
                children.append(
                    self._export_line(
                        child.line,
                        host=host,
                        path=cpath,
                        secret_counter=secret_counter,
                        secrets=secrets,
                    )
                )
        return {"parent": parent, "children": children}

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, ConfigTree):
            return None, [], []

        lines: list[str] = []
        blocks: list[dict[str, Any]] = []
        secrets: list[ImportedSecret] = []
        secret_counter = [0]

        for root in current.roots:
            if self.profile.owner_of(root.line) is not None:
                continue
            if root.children:
                blocks.append(
                    self._export_node(
                        root,
                        host=host,
                        path=f"blocks[{len(blocks)}]",
                        secret_counter=secret_counter,
                        secrets=secrets,
                    )
                )
            else:
                lines.append(
                    self._export_line(
                        root.line,
                        host=host,
                        path=f"lines[{len(lines)}]",
                        secret_counter=secret_counter,
                        secrets=secrets,
                    )
                )

        if not lines and not blocks:
            return None, [], []

        exported: dict[str, Any] = {}
        if lines:
            exported["lines"] = lines
        if blocks:
            exported["blocks"] = blocks
        return exported, secrets, []
