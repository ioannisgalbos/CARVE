"""Tier-1 generic spec-driven SectionPlugin implementation."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from carve.core.models import (
    Change,
    ChangeAction,
    ImportedSecret,
    RiskFlag,
    SectionApplyResult,
    SectionPlan,
    SectionVerifyResult,
    ValidationIssue,
    secret_env_var,
    secret_placeholder,
)
from carve.core.plugin import BaseSectionPlugin, PlanContext, ValidationContext
from carve.core.references import ExtractedReference, FieldReference, extract_declared_names
from carve.generic.parser import parse_running_config
from carve.generic.renderer import (
    is_masked_secret,
    normalize_record,
    record_identity,
    records_equal,
    render_command,
    render_negate,
)
from carve.generic.spec import (
    BlockSpec,
    CommandSpec,
    FieldSpec,
    Tier1Spec,
    generate_json_schema,
    validate_field_value,
    version_in_range,
)
from carve.transport.session import SessionProtocol


class SpecDrivenPlugin(BaseSectionPlugin):
    """Turns any valid Tier-1 YAML spec into a full CARVE SectionPlugin."""

    tier = 1

    def __init__(self, spec: Tier1Spec) -> None:
        self.spec = spec
        self.name = spec.section
        self.platform = spec.platform
        self.depends_on = tuple(spec.depends_on)
        self._schema_cache: dict[str, Any] | None = None
        self._unmasked_commands: dict[tuple[str, str], list[str]] = {}

    def schema(self) -> dict[str, Any]:
        if self._schema_cache is None:
            self._schema_cache = generate_json_schema(self.spec)
        return self._schema_cache


    def declared_references(self) -> tuple[FieldReference, ...]:
        """Expose Tier-1 spec references rules to the cross-section reference registry."""
        refs: list[FieldReference] = []
        spec = self.spec

        # Flat commands
        for cmd in spec.commands:
            for fname, fspec in cmd.fields.items():
                if not fspec.references or "." not in fspec.references:
                    continue
                target_sec, target_fld = fspec.references.split(".", 1)

                def _make_cmd_ext(c=cmd, fn=fname):
                    def _ext(desired: Any) -> list[ExtractedReference]:
                        norm_cmds, _ = self._normalize_desired(desired)
                        out: list[ExtractedReference] = []
                        for idx, rec in enumerate(norm_cmds.get(c.id, [])):
                            val = rec.get(fn)
                            if isinstance(val, str) and val:
                                pfx = f"{c.key}[{idx}].{fn}" if c.repeatable else f"{c.key}.{fn}"
                                item_lbl = f"{c.key}[{idx}]" if c.repeatable else c.key
                                out.append(
                                    ExtractedReference(
                                        value=val, item=item_lbl, field=fn, path=pfx
                                    )
                                )
                        return out
                    return _ext

                refs.append(
                    FieldReference(
                        target_section=target_sec,
                        target_field=target_fld,
                        extractor=_make_cmd_ext(),
                    )
                )

        # Hierarchical blocks
        if spec.block is not None:
            blk = spec.block
            for child in blk.children:
                for fname, fspec in child.fields.items():
                    if not fspec.references or "." not in fspec.references:
                        continue
                    target_sec, target_fld = fspec.references.split(".", 1)

                    def _make_blk_ext(ch=child, fn=fname):
                        def _ext(desired: Any) -> list[ExtractedReference]:
                            _, norm_blocks = self._normalize_desired(desired)
                            out: list[ExtractedReference] = []
                            for idx, b in enumerate(norm_blocks):
                                parent = b["parent"]
                                p_name = parent.get("name") or f"[{idx}]"
                                if "sequence" in parent:
                                    item_lbl = f"{p_name} seq {parent['sequence']}"
                                else:
                                    item_lbl = str(p_name)
                                for cidx, crec in enumerate(b["children"].get(ch.id, [])):
                                    val = crec.get(fn)
                                    if isinstance(val, str) and val:
                                        if ch.repeatable:
                                            path = f"[{idx}].{ch.key}[{cidx}].{fn}"
                                        else:
                                            path = f"[{idx}].{ch.key}.{fn}"
                                        out.append(
                                            ExtractedReference(
                                                value=val,
                                                item=item_lbl,
                                                field=ch.key,
                                                path=path,
                                            )
                                        )
                            return out
                        return _ext

                    refs.append(
                        FieldReference(
                            target_section=target_sec,
                            target_field=target_fld,
                            extractor=_make_blk_ext(),
                        )
                    )

        return tuple(refs)

    # ------------------------------------------------------------ validate
    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        asa_version = (
            context.device.metadata.asa_version
            if context and context.device and context.device.metadata
            else None
        )
        ok, msg = version_in_range(
            asa_version, self.spec.min_asa_version, self.spec.max_asa_version
        )
        if not ok and msg:
            issues.append(ValidationIssue(section=self.name, message=f"Section {self.name}: {msg}"))

        norm_cmds, norm_blocks = self._normalize_desired(desired)

        for cmd in self.spec.commands:
            records = norm_cmds.get(cmd.id, [])
            if not records:
                continue
            ok_c, msg_c = version_in_range(asa_version, cmd.min_asa_version, cmd.max_asa_version)
            if not ok_c and msg_c:
                issues.append(
                    ValidationIssue(section=self.name, path=cmd.key, message=f"{cmd.key}: {msg_c}")
                )
            for idx, rec in enumerate(records):
                prefix = f"{cmd.key}[{idx}]" if cmd.repeatable else cmd.key
                self._validate_record_fields(
                    rec, cmd.fields, prefix, asa_version, context, issues
                )

        if self.spec.block is not None:
            block = self.spec.block
            parent_fields = block.all_parent_fields()
            seen_ids: set[tuple[Any, ...]] = set()
            parent_cmd = block.parent.model_copy(update={"fields": parent_fields})
            for idx, blk in enumerate(norm_blocks):
                prefix = f"[{idx}]"
                self._validate_record_fields(
                    blk["parent"], parent_fields, prefix, asa_version, context, issues
                )
                ident = record_identity(parent_cmd, blk["parent"])
                if ident in seen_ids:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=prefix,
                            message=f"Duplicate block identity {ident!r}",
                        )
                    )
                seen_ids.add(ident)
                group_counts: dict[str, int] = {}
                total_children = 0
                for child in block.children:
                    child_recs = blk["children"].get(child.id, [])
                    if child_recs:
                        total_children += len(child_recs)
                        if child.group:
                            group_counts[child.group] = group_counts.get(child.group, 0) + 1
                        ok_ch, msg_ch = version_in_range(
                            asa_version, child.min_asa_version, child.max_asa_version
                        )
                        if not ok_ch and msg_ch:
                            issues.append(
                                ValidationIssue(
                                    section=self.name,
                                    path=f"{prefix}.{child.key}",
                                    message=f"{child.key}: {msg_ch}",
                                )
                            )
                        for cidx, crec in enumerate(child_recs):
                            cpath = (
                                f"{prefix}.{child.key}[{cidx}]"
                                if child.repeatable
                                else f"{prefix}.{child.key}"
                            )
                            self._validate_record_fields(
                                crec, child.fields, cpath, asa_version, context, issues
                            )
                if block.rules:
                    grp = block.rules.exactly_one_of_group
                    if grp and group_counts.get(grp, 0) != 1:
                        group_keys = [c.key for c in block.children if c.group == grp]
                        issues.append(
                            ValidationIssue(
                                section=self.name,
                                path=prefix,
                                message=(
                                    f"Must specify exactly one of {group_keys} "
                                    f"(found {group_counts.get(grp, 0)})"
                                ),
                            )
                        )
                    if block.rules.at_least_one_child and total_children == 0:
                        issues.append(
                            ValidationIssue(
                                section=self.name,
                                path=prefix,
                                message="Block must define at least one child entry",
                            )
                        )
        return issues

    def _validate_record_fields(
        self,
        record: Mapping[str, Any],
        fields: Mapping[str, FieldSpec],
        path_prefix: str,
        asa_version: str | None,
        context: ValidationContext,
        issues: list[ValidationIssue],
    ) -> None:
        for fname, fspec in fields.items():
            if fname not in record:
                continue
            val = record[fname]
            fpath = f"{path_prefix}.{fname}"
            ok_f, msg_f = version_in_range(
                asa_version, fspec.min_asa_version, fspec.max_asa_version
            )
            if not ok_f and msg_f:
                issues.append(
                    ValidationIssue(section=self.name, path=fpath, message=f"{fname}: {msg_f}")
                )
            err = validate_field_value(val, fspec)
            if err:
                issues.append(
                    ValidationIssue(section=self.name, path=fpath, message=f"{fname}: {err}")
                )
            if fspec.references and isinstance(val, str):
                self._check_reference(val, fspec.references, fpath, context, issues)

    def _check_reference(
        self,
        value: str,
        reference: str,
        path: str,
        context: ValidationContext,
        issues: list[ValidationIssue],
    ) -> None:
        if not context or not context.sections or "." not in reference:
            return
        target_section, target_field = reference.split(".", 1)
        if target_section == "access-list":
            return  # Checked centrally via carve.core.references.validate_cross_references
        if target_section not in context.sections:
            return
        target_data = context.sections.get(target_section)
        known = extract_declared_names(target_section, target_data, target_field=target_field)
        if not known and not isinstance(target_data, list):
            return
        if value not in known:
            issues.append(
                ValidationIssue(
                    section=self.name,
                    path=path,
                    message=f"Reference {value!r} not found in {target_section}.{target_field}",
                )
            )

    # --------------------------------------------------------------- fetch
    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        output = session.send_command(self.spec.show_command)
        return parse_running_config(self.spec, output)

    # ---------------------------------------------------------------- plan
    def plan(
        self, desired: Any, current: Any, context: PlanContext | None = None
    ) -> SectionPlan:
        if desired is None:
            return SectionPlan(section=self.name, tier=self.tier, changes=[])

        cur = current or {"commands": {}, "blocks": []}
        cur_cmds: dict[str, list[dict[str, Any]]] = cur.get("commands") or {}
        cur_blocks: list[dict[str, Any]] = cur.get("blocks") or []
        des_cmds, des_blocks = self._normalize_desired(desired)

        changes: list[Change] = []
        for cmd in self.spec.commands:
            changes.extend(
                self._diff_flat_command(cmd, des_cmds.get(cmd.id, []), cur_cmds.get(cmd.id, []))
            )
        if self.spec.block is not None:
            changes.extend(self._diff_blocks(self.spec.block, des_blocks, cur_blocks))

        return SectionPlan(section=self.name, tier=self.tier, changes=changes)

    def _risks_for(self, action: ChangeAction, target: str, commands: list[str]) -> list[RiskFlag]:
        flags: list[RiskFlag] = []
        for rule in self.spec.risks:
            if rule.action == "any" or rule.action == action.value:
                flags.append(
                    RiskFlag(
                        code=rule.code,
                        severity=rule.severity,
                        message=rule.message.format(target=target, section=self.name),
                        section=self.name,
                        commands=list(commands),
                    )
                )
        return flags

    def _record_change(
        self,
        action: ChangeAction,
        target: str,
        masked_cmds: list[str],
        unmasked_cmds: list[str],
        before: list[str],
        after: list[str],
    ) -> Change:
        phase = "reverse" if action == ChangeAction.DELETE else "forward"
        if masked_cmds != unmasked_cmds:
            self._unmasked_commands[(phase, target)] = list(unmasked_cmds)
        return Change(
            action=action,
            section=self.name,
            target=target,
            commands=masked_cmds,
            before=before,
            after=after,
            phase=phase,
            risks=self._risks_for(action, target, masked_cmds),
        )

    def _diff_flat_command(
        self,
        cmd: CommandSpec,
        desired_recs: list[dict[str, Any]],
        current_recs: list[dict[str, Any]],
    ) -> list[Change]:
        changes: list[Change] = []
        if cmd.is_boolean_toggle:
            des_on = any(r.get("enabled") for r in desired_recs)
            cur_on = any(r.get("enabled") for r in current_recs)
            if des_on and not cur_on:
                line = render_command(cmd, {"enabled": True})
                changes.append(
                    self._record_change(ChangeAction.ADD, line, [line], [line], [], [line])
                )
            elif not des_on and cur_on:
                line = render_command(cmd, {"enabled": True})
                neg = render_negate(cmd, {"enabled": True})
                changes.append(
                    self._record_change(ChangeAction.DELETE, line, [neg], [neg], [line], [])
                )
            return changes

        des_by_id: dict[tuple[Any, ...], dict[str, Any]] = {
            record_identity(cmd, r): r for r in desired_recs
        }
        cur_by_id: dict[tuple[Any, ...], dict[str, Any]] = {
            record_identity(cmd, r): r for r in current_recs
        }

        for ident, drec in des_by_id.items():
            crec = cur_by_id.get(ident)
            masked = render_command(cmd, drec, mask_secrets=True)
            unmasked = render_command(cmd, drec, mask_secrets=False)
            if crec is None:
                changes.append(
                    self._record_change(
                        ChangeAction.ADD, masked, [masked], [unmasked], [], [masked]
                    )
                )
            elif not records_equal(cmd, drec, crec):
                cur_masked = render_command(cmd, crec, mask_secrets=True)
                changes.append(
                    self._record_change(
                        ChangeAction.UPDATE,
                        masked,
                        [masked],
                        [unmasked],
                        [cur_masked],
                        [masked],
                    )
                )

        for ident, crec in cur_by_id.items():
            if ident not in des_by_id:
                cur_masked = render_command(cmd, crec, mask_secrets=True)
                if cmd.device_default:
                    if all(crec.get(k) == v for k, v in cmd.device_default.items()):
                        continue
                    default_rec = {**crec, **cmd.device_default}
                    reset_masked = render_command(cmd, default_rec, mask_secrets=True)
                    reset_unmasked = render_command(cmd, default_rec, mask_secrets=False)
                    changes.append(
                        self._record_change(
                            ChangeAction.DELETE,
                            cur_masked,
                            [reset_masked],
                            [reset_unmasked],
                            [cur_masked],
                            [reset_masked],
                        )
                    )
                    continue
                neg_masked = render_negate(cmd, crec, mask_secrets=True)
                neg_unmasked = render_negate(cmd, crec, mask_secrets=False)
                changes.append(
                    self._record_change(
                        ChangeAction.DELETE,
                        cur_masked,
                        [neg_masked],
                        [neg_unmasked],
                        [cur_masked],
                        [],
                    )
                )

        return changes

    def _render_block_lines(
        self, block: BlockSpec, blk: Mapping[str, Any], *, mask_secrets: bool
    ) -> list[str]:
        parent_cmd = block.parent.model_copy(update={"fields": block.all_parent_fields()})
        lines = [render_command(parent_cmd, blk["parent"], mask_secrets=mask_secrets)]
        for child in block.children:
            for crec in blk["children"].get(child.id, []):
                if child.is_boolean_toggle and not crec.get("enabled"):
                    continue
                lines.append(
                    render_command(child, crec, mask_secrets=mask_secrets, indent=block.indent)
                )
        return lines

    def _diff_blocks(
        self,
        block: BlockSpec,
        desired_blocks: list[dict[str, Any]],
        current_blocks: list[dict[str, Any]],
    ) -> list[Change]:
        changes: list[Change] = []
        parent_cmd = block.parent.model_copy(update={"fields": block.all_parent_fields()})
        des_by_id = {record_identity(parent_cmd, b["parent"]): b for b in desired_blocks}
        cur_by_id = {record_identity(parent_cmd, b["parent"]): b for b in current_blocks}

        for ident, dblk in des_by_id.items():
            cblk = cur_by_id.get(ident)
            target = render_command(parent_cmd, dblk["parent"], mask_secrets=True)
            if cblk is None:
                masked = self._render_block_lines(block, dblk, mask_secrets=True)
                unmasked = self._render_block_lines(block, dblk, mask_secrets=False)
                changes.append(
                    self._record_change(ChangeAction.ADD, target, masked, unmasked, [], masked)
                )
                continue

            # Existing block: diff children in-place
            add_masked: list[str] = []
            add_unmasked: list[str] = []
            rem_masked: list[str] = []
            rem_unmasked: list[str] = []
            replaced_groups: set[str] = set()

            for child in block.children:
                d_list = dblk["children"].get(child.id, [])
                c_list = cblk["children"].get(child.id, [])
                if not child.repeatable and child.group and d_list:
                    if not c_list or not records_equal(child, d_list[0], c_list[0]):
                        replaced_groups.add(child.group)

            for child in block.children:
                d_list = dblk["children"].get(child.id, [])
                c_list = cblk["children"].get(child.id, [])
                if child.is_boolean_toggle:
                    d_on = any(r.get("enabled") for r in d_list)
                    c_on = any(r.get("enabled") for r in c_list)
                    if d_on and not c_on:
                        line = render_command(child, {"enabled": True}, indent=block.indent)
                        add_masked.append(line)
                        add_unmasked.append(line)
                    elif not d_on and c_on:
                        neg = render_negate(child, {"enabled": True}, indent=block.indent)
                        rem_masked.append(neg)
                        rem_unmasked.append(neg)
                    continue

                if child.repeatable:
                    d_map = {record_identity(child, r): r for r in d_list}
                    c_map = {record_identity(child, r): r for r in c_list}
                    for cid, drec in d_map.items():
                        crec = c_map.get(cid)
                        if crec is None or not records_equal(child, drec, crec):
                            add_masked.append(
                                render_command(
                                    child, drec, mask_secrets=True, indent=block.indent
                                )
                            )
                            add_unmasked.append(
                                render_command(
                                    child, drec, mask_secrets=False, indent=block.indent
                                )
                            )
                    for cid, crec in c_map.items():
                        if cid not in d_map:
                            rem_masked.append(
                                render_negate(
                                    child, crec, mask_secrets=True, indent=block.indent
                                )
                            )
                            rem_unmasked.append(
                                render_negate(
                                    child, crec, mask_secrets=False, indent=block.indent
                                )
                            )
                else:
                    drec = d_list[0] if d_list else None
                    crec = c_list[0] if c_list else None
                    if drec is not None and (crec is None or not records_equal(child, drec, crec)):
                        add_masked.append(
                            render_command(child, drec, mask_secrets=True, indent=block.indent)
                        )
                        add_unmasked.append(
                            render_command(child, drec, mask_secrets=False, indent=block.indent)
                        )
                    elif drec is None and crec is not None:
                        if child.group and child.group in replaced_groups:
                            continue
                        rem_masked.append(
                            render_negate(child, crec, mask_secrets=True, indent=block.indent)
                        )
                        rem_unmasked.append(
                            render_negate(child, crec, mask_secrets=False, indent=block.indent)
                        )

            parent_changed = not records_equal(parent_cmd, dblk["parent"], cblk["parent"])
            if parent_changed or add_masked or rem_masked:
                parent_masked = render_command(parent_cmd, dblk["parent"], mask_secrets=True)
                parent_unmasked = render_command(parent_cmd, dblk["parent"], mask_secrets=False)
                cmds_masked = [parent_masked, *rem_masked, *add_masked]
                cmds_unmasked = [parent_unmasked, *rem_unmasked, *add_unmasked]
                before = self._render_block_lines(block, cblk, mask_secrets=True)
                after = self._render_block_lines(block, dblk, mask_secrets=True)
                changes.append(
                    self._record_change(
                        ChangeAction.UPDATE, target, cmds_masked, cmds_unmasked, before, after
                    )
                )

        for ident, cblk in cur_by_id.items():
            if ident not in des_by_id:
                target = render_command(parent_cmd, cblk["parent"], mask_secrets=True)
                neg_masked = render_negate(parent_cmd, cblk["parent"], mask_secrets=True)
                neg_unmasked = render_negate(parent_cmd, cblk["parent"], mask_secrets=False)
                before = self._render_block_lines(block, cblk, mask_secrets=True)
                changes.append(
                    self._record_change(
                        ChangeAction.DELETE, target, [neg_masked], [neg_unmasked], before, []
                    )
                )

        return changes

    # --------------------------------------------------------------- apply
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
                error=str(exc),
            )
        return SectionApplyResult(
            section=plan.section,
            phase=plan.phase,
            commands_sent=masked_commands,
            output=output,
        )

    # -------------------------------------------------------------- verify
    def verify(self, desired: Any, session: SessionProtocol) -> SectionVerifyResult:
        current = self.fetch(session)
        sp = self.plan(desired, current, PlanContext())
        drift = [c for c in sp.changes if c.action != ChangeAction.NOOP]
        return SectionVerifyResult(section=self.name, in_sync=not drift, drift=drift)

    # ----------------------------------------------------------- normalize
    def _normalize_desired(
        self, desired: Any
    ) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
        norm_cmds: dict[str, list[dict[str, Any]]] = {c.id: [] for c in self.spec.commands}
        norm_blocks: list[dict[str, Any]] = []

        if self.spec.effective_root_type == "list":
            items = desired if isinstance(desired, list) else []
            if self.spec.mode == "hierarchical_block" and self.spec.block is not None:
                norm_blocks = [
                    self._normalize_block_item(self.spec.block, item)
                    for item in items
                    if isinstance(item, Mapping)
                ]
            elif self.spec.commands:
                cmd = self.spec.commands[0]
                norm_cmds[cmd.id] = [normalize_record(cmd, item) for item in items]
            return norm_cmds, norm_blocks

        if not isinstance(desired, Mapping):
            return norm_cmds, norm_blocks

        for cmd in self.spec.commands:
            raw = desired.get(cmd.key)
            if raw is None:
                continue
            if cmd.repeatable:
                if isinstance(raw, list):
                    norm_cmds[cmd.id] = [normalize_record(cmd, item) for item in raw]
            else:
                rec = normalize_record(cmd, raw)
                if not cmd.is_boolean_toggle or rec.get("enabled"):
                    norm_cmds[cmd.id] = [rec]

        if self.spec.block is not None:
            block_key = self.spec.block.yaml_key or "items"
            raw_blocks = desired.get(block_key)
            if isinstance(raw_blocks, list):
                norm_blocks = [
                    self._normalize_block_item(self.spec.block, item)
                    for item in raw_blocks
                    if isinstance(item, Mapping)
                ]

        return norm_cmds, norm_blocks

    @staticmethod
    def _normalize_block_item(block: BlockSpec, item: Mapping[str, Any]) -> dict[str, Any]:
        parent_cmd = block.parent.model_copy(update={"fields": block.all_parent_fields()})
        parent_rec = normalize_record(parent_cmd, item)
        children: dict[str, list[dict[str, Any]]] = {}
        for child in block.children:
            raw = item.get(child.key)
            if raw is None:
                children[child.id] = []
                continue
            if child.repeatable:
                children[child.id] = (
                    [normalize_record(child, entry) for entry in raw]
                    if isinstance(raw, list)
                    else []
                )
            else:
                rec = normalize_record(child, raw)
                if child.is_boolean_toggle and not rec.get("enabled"):
                    children[child.id] = []
                else:
                    children[child.id] = [rec]
        return {"parent": parent_rec, "children": children}



    # ---------------------------------------------------------- export_state
    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[Any | None, list[ImportedSecret], list[str]]:
        """Reverse-export parsed live state into schema-valid YAML desired state."""
        if not isinstance(current, Mapping):
            return None, [], []

        cur_cmds: Mapping[str, list[dict[str, Any]]] = current.get("commands") or {}
        cur_blocks: list[dict[str, Any]] = list(current.get("blocks") or [])
        secrets: list[ImportedSecret] = []
        warnings: list[str] = []

        if self.spec.effective_root_type == "list":
            if self.spec.mode == "hierarchical_block" and self.spec.block is not None:
                items = [
                    self._export_block(self.spec.block, blk, idx, host, secrets)
                    for idx, blk in enumerate(cur_blocks)
                ]
                return (items if items else None), secrets, warnings
            if self.spec.commands:
                cmd = self.spec.commands[0]
                recs = cur_cmds.get(cmd.id, [])
                exported = [
                    self._export_record(cmd, rec, f"[{idx}]", host, secrets, idx=idx)
                    for idx, rec in enumerate(recs)
                ]
                return (exported if exported else None), secrets, warnings
            return None, secrets, warnings

        result: dict[str, Any] = {}
        for cmd in self.spec.commands:
            recs = cur_cmds.get(cmd.id, [])
            if not recs:
                continue
            if cmd.is_boolean_toggle:
                if any(r.get("enabled") for r in recs):
                    result[cmd.key] = True
            elif cmd.repeatable:
                result[cmd.key] = [
                    self._export_record(
                        cmd, rec, f"{cmd.key}[{idx}]", host, secrets, idx=idx
                    )
                    for idx, rec in enumerate(recs)
                ]
            else:
                result[cmd.key] = self._export_record(
                    cmd, recs[0], cmd.key, host, secrets
                )

        if self.spec.block is not None and cur_blocks:
            block_key = self.spec.block.yaml_key or "items"
            result[block_key] = [
                self._export_block(
                    self.spec.block, blk, idx, host, secrets, prefix=f"{block_key}[{idx}]"
                )
                for idx, blk in enumerate(cur_blocks)
            ]

        return (result if result else None), secrets, warnings

    def _export_record(
        self,
        cmd: CommandSpec,
        rec: Mapping[str, Any],
        path: str,
        host: str,
        secrets: list[ImportedSecret],
        *,
        idx: int | None = None,
    ) -> Any:
        if cmd.is_boolean_toggle:
            return bool(rec.get("enabled", True))
        out: dict[str, Any] = {}
        for fname, fspec in cmd.fields.items():
            if fname not in rec or rec[fname] is None:
                continue
            val = rec[fname]
            if fspec.secret or is_masked_secret(val):
                placeholder = secret_placeholder(host, self.name, fname, idx)
                secrets.append(
                    ImportedSecret(
                        section=self.name,
                        path=f"{path}.{fname}",
                        placeholder=placeholder,
                        env_var=secret_env_var(placeholder),
                    )
                )
                val = placeholder
            out[fname] = val
        if (
            cmd.single_field_name is not None
            and len(out) == 1
            and cmd.single_field_name in out
        ):
            return out[cmd.single_field_name]
        return out

    def _export_block(
        self,
        block: BlockSpec,
        blk: Mapping[str, Any],
        idx: int,
        host: str,
        secrets: list[ImportedSecret],
        *,
        prefix: str | None = None,
    ) -> dict[str, Any]:
        path_prefix = prefix or f"[{idx}]"
        parent_fields = block.all_parent_fields()
        parent_rec: Mapping[str, Any] = blk.get("parent") or {}
        item: dict[str, Any] = {}
        for fname, fspec in parent_fields.items():
            if fname not in parent_rec or parent_rec[fname] is None:
                continue
            val = parent_rec[fname]
            if fspec.secret or is_masked_secret(val):
                placeholder = secret_placeholder(host, self.name, fname, idx)
                secrets.append(
                    ImportedSecret(
                        section=self.name,
                        path=f"{path_prefix}.{fname}",
                        placeholder=placeholder,
                        env_var=secret_env_var(placeholder),
                    )
                )
                val = placeholder
            item[fname] = val

        children_map: Mapping[str, list[dict[str, Any]]] = blk.get("children") or {}
        for child in block.children:
            crecs = children_map.get(child.id, [])
            if not crecs:
                continue
            if child.is_boolean_toggle:
                if any(r.get("enabled") for r in crecs):
                    item[child.key] = True
            elif child.repeatable:
                item[child.key] = [
                    self._export_record(
                        child,
                        crec,
                        f"{path_prefix}.{child.key}[{cidx}]",
                        host,
                        secrets,
                        idx=cidx,
                    )
                    for cidx, crec in enumerate(crecs)
                ]
            else:
                item[child.key] = self._export_record(
                    child, crecs[0], f"{path_prefix}.{child.key}", host, secrets, idx=idx
                )
        return item


# Alias matching the README architecture diagram
GenericSectionPlugin = SpecDrivenPlugin
