"""Tier-2 plugin for Cisco ASA Dynamic Access Policies (DAP).

Manages both:
1. disk0:/dap.xml via SCP (session.file_transfer(..., direction="put"))
2. 'dynamic-access-policy-record <name>' CLI blocks

Validates dap.xml XML syntax offline before connecting to the ASA.
"""

from __future__ import annotations

import hashlib
import re
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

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
from carve.core.references import (
    ExtractedReference,
    FieldReference,
    matches_ignore_pattern,
)
from carve.platforms.cisco_asa.plugins._common import AsaTier2Plugin, parse_indented_blocks
from carve.transport.session import SessionProtocol


def _norm(text: str) -> str:
    return " ".join(text.strip().split())


def _canonical_xml(content: str) -> str:
    """Normalize XML whitespace for deterministic comparison."""
    lines = [ln.strip() for ln in (content or "").strip().splitlines() if ln.strip()]
    return "\n".join(lines)


def _sha256_short(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def parse_dap_records(output: str) -> dict[str, list[str]]:
    """Parse 'show running-config dynamic-access-policy-record'."""
    records: dict[str, list[str]] = {}
    for header, children in parse_indented_blocks(output, "dynamic-access-policy-record "):
        name = header[len("dynamic-access-policy-record ") :].strip()
        if name:
            records[name] = [_norm(c) for c in children]
    return records


def _resolve_desired_xml(desired: dict[str, Any]) -> str | None:
    if desired.get("dap_xml_content") is not None:
        return str(desired["dap_xml_content"])
    local_file = desired.get("dap_xml_file")
    if local_file:
        p = Path(local_file)
        if p.exists():
            return p.read_text(encoding="utf-8")
    return None


def _build_record_lines(rec: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    if rec.get("description"):
        lines.append(f"description {rec['description']}")
    if rec.get("priority") is not None:
        lines.append(f"priority {rec['priority']}")
    if rec.get("action"):
        lines.append(f"action {rec['action']}")
    if rec.get("user_message"):
        lines.append(f"user-message {rec['user_message']}")
    for acl in rec.get("network_acls") or []:
        lines.append(f"network-acl {acl}")
    for extra in rec.get("attributes") or []:
        lines.append(_norm(extra))
    return lines


_BUILTIN_DAP_RECORDS = frozenset({"DfltAccessPolicy"})
_DAP_ATTR_ACL_RE = re.compile(r"^network-acl\s+(\S+)$")


def _extract_dap_acl_refs(desired: Any) -> list[ExtractedReference]:
    if not isinstance(desired, dict):
        return []
    out: list[ExtractedReference] = []
    for idx, rec in enumerate(desired.get("records") or []):
        if not isinstance(rec, dict) or rec.get("state", "present") == "absent":
            continue
        rname = str(rec.get("name") or f"records[{idx}]")
        for aidx, acl in enumerate(rec.get("network_acls") or []):
            if isinstance(acl, str) and acl:
                out.append(
                    ExtractedReference(
                        value=acl,
                        item=rname,
                        field="network_acls",
                        path=f"records[{idx}].network_acls[{aidx}]",
                    )
                )
        for lidx, attr in enumerate(rec.get("attributes") or []):
            if not isinstance(attr, str):
                continue
            m = _DAP_ATTR_ACL_RE.match(attr.strip())
            if m:
                out.append(
                    ExtractedReference(
                        value=m.group(1),
                        item=rname,
                        field="attributes",
                        path=f"records[{idx}].attributes[{lidx}]",
                    )
                )
    return out


class DapPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA Dynamic Access Policies (CLI + disk0:/dap.xml)."""

    name = "dap"
    depends_on: tuple[str, ...] = ("access-list", "group-policy", "tunnel-group")
    field_references = (
        FieldReference(target_section="access-list", extractor=_extract_dap_acl_refs),
    )

    def __init__(self) -> None:
        super().__init__()
        self._pending_xml: str | None = None
        self._pending_xml_file: str | None = None

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA dap section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "prune_unmanaged": {"type": "boolean", "default": True},
                "ignore": {"type": "array", "items": {"type": "string", "minLength": 1}},
                "dap_xml_file": {"type": "string", "minLength": 1},
                "dap_xml_content": {"type": "string", "minLength": 1},
                "records": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "state": {"type": "string", "enum": ["present", "absent"]},
                            "description": {"type": "string"},
                            "priority": {"type": "integer", "minimum": 0},
                            "action": {
                                "type": "string",
                                "enum": ["continue", "terminate", "quarantine"],
                            },
                            "user_message": {"type": "string"},
                            "network_acls": {"type": "array", "items": {"type": "string"}},
                            "attributes": {"type": "array", "items": {"type": "string"}},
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
            return [ValidationIssue(section=self.name, message="dap section must be a mapping")]

        if desired.get("dap_xml_file") and desired.get("dap_xml_content"):
            issues.append(
                ValidationIssue(
                    section=self.name,
                    message="Specify only one of 'dap_xml_file' or 'dap_xml_content'",
                )
            )
        xml_content = desired.get("dap_xml_content")
        if desired.get("dap_xml_file"):
            p = Path(desired["dap_xml_file"])
            if not p.exists():
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path="dap_xml_file",
                        message=f"DAP XML file not found: {p}",
                    )
                )
            else:
                xml_content = p.read_text(encoding="utf-8")

        if xml_content is not None:
            try:
                ET.fromstring(xml_content)
            except ET.ParseError as exc:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path="dap_xml_content",
                        message=f"Invalid dap.xml XML syntax: {exc}",
                    )
                )

        seen: set[str] = set()
        for idx, rec in enumerate(desired.get("records") or []):
            name = rec.get("name", "")
            if name in seen:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"records[{idx}].name",
                        message=f"Duplicate DAP record {name!r}",
                    )
                )
            seen.add(name)
            if rec.get("state", "present") == "absent" and name in _BUILTIN_DAP_RECORDS:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"records[{idx}].name",
                        message=f"Cannot delete built-in DAP record {name!r}",
                    )
                )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        cli_out = session.send_command("show running-config dynamic-access-policy-record")
        records = parse_dap_records(cli_out)
        # Read disk0:/dap.xml without raising if file does not yet exist
        xml_out = session.send_command("more disk0:/dap.xml", check=False)
        if not xml_out or "%Error" in xml_out or "ERROR:" in xml_out:
            xml_live = ""
        else:
            xml_live = xml_out
        return {"records": records, "dap_xml": xml_live}

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        self._pending_xml = None
        self._pending_xml_file = None
        changes: list[Change] = []

        # 1. Check disk0:/dap.xml
        want_xml = _resolve_desired_xml(desired)
        live_xml = current.get("dap_xml") or ""
        if want_xml is not None:
            want_canon = _canonical_xml(want_xml)
            live_canon = _canonical_xml(live_xml)
            if want_canon != live_canon:
                self._pending_xml = want_xml
                self._pending_xml_file = desired.get("dap_xml_file")
                action = ChangeAction.ADD if not live_canon else ChangeAction.UPDATE
                cmd = f"! scp dap.xml -> disk0:/dap.xml (sha256:{_sha256_short(want_canon)})"
                changes.append(
                    self.make_change(
                        action=action,
                        section=self.name,
                        target="disk0:/dap.xml",
                        commands=[cmd],
                        before=[f"sha256:{_sha256_short(live_canon)}"] if live_canon else [],
                        after=[f"sha256:{_sha256_short(want_canon)}"],
                        phase="forward",
                        risks=[
                            RiskFlag(
                                code="SCP_TRANSFER",
                                severity=RiskSeverity.LOW,
                                message="Uploading disk0:/dap.xml via SCP",
                                section=self.name,
                                commands=[cmd],
                            )
                        ],
                    )
                )

        # 2. Check dynamic-access-policy-record CLI blocks
        prune_unmanaged = bool(desired.get("prune_unmanaged", True))
        ignore_patterns = [p for p in (desired.get("ignore") or []) if isinstance(p, str)]
        live_records: dict[str, list[str]] = dict(current.get("records") or {})
        declared_names: set[str] = set()
        for rec in desired.get("records") or []:
            name = rec["name"]
            declared_names.add(name)
            state = rec.get("state", "present")
            live = live_records.get(name)

            if state == "absent":
                if live is None:
                    continue
                cmds = [f"no dynamic-access-policy-record {name}"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"dynamic-access-policy-record {name}",
                        commands=cmds,
                        before=[f"dynamic-access-policy-record {name}", *[f" {c}" for c in live]],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="REMOVAL",
                                severity=RiskSeverity.MEDIUM,
                                message=f"Removing DAP record {name}",
                                section=self.name,
                                commands=cmds,
                            )
                        ],
                    )
                )
                continue

            want_lines = _build_record_lines(rec)
            if live is None:
                cmds = [
                    f"dynamic-access-policy-record {name}",
                    *[f" {ln}" for ln in want_lines],
                    "exit",
                ]
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=f"dynamic-access-policy-record {name}",
                        commands=cmds,
                        before=[],
                        after=cmds[:-1],
                        phase="forward",
                    )
                )
            elif set(want_lines) != set(live):
                sub_cmds: list[str] = []
                for old in live:
                    if old not in want_lines:
                        sub_cmds.append(f" no {old}")
                for new in want_lines:
                    if new not in live:
                        sub_cmds.append(f" {new}")
                cmds = [f"dynamic-access-policy-record {name}", *sub_cmds, "exit"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.UPDATE,
                        section=self.name,
                        target=f"dynamic-access-policy-record {name}",
                        commands=cmds,
                        before=[f"dynamic-access-policy-record {name}", *[f" {c}" for c in live]],
                        after=[
                            f"dynamic-access-policy-record {name}",
                            *[f" {c}" for c in want_lines],
                        ],
                        phase="forward",
                    )
                )

        if prune_unmanaged and ("records" in desired or (
            not desired.get("dap_xml_file") and not desired.get("dap_xml_content")
        )):
            for name in sorted(live_records):
                if name in declared_names or name in _BUILTIN_DAP_RECORDS:
                    continue
                if any(matches_ignore_pattern(name, pat) for pat in ignore_patterns):
                    continue
                live = live_records[name]
                cmds = [f"no dynamic-access-policy-record {name}"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"dynamic-access-policy-record {name}",
                        commands=cmds,
                        before=[f"dynamic-access-policy-record {name}", *[f" {c}" for c in live]],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="REMOVAL",
                                severity=RiskSeverity.HIGH,
                                message=f"Removing undeclared DAP record {name}",
                                section=self.name,
                                commands=cmds,
                            )
                        ],
                    )
                )

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        cli_cmds: list[str] = []
        needs_scp = False
        for change in plan.changes:
            if change.target == "disk0:/dap.xml":
                needs_scp = True
            else:
                cli_cmds.extend(change.commands)

        try:
            if needs_scp:
                if self._pending_xml_file:
                    session.file_transfer(
                        source_file=self._pending_xml_file,
                        dest_file="dap.xml",
                        direction="put",
                    )
                elif self._pending_xml is not None:
                    with tempfile.NamedTemporaryFile(
                        mode="w", suffix=".xml", encoding="utf-8", delete=True
                    ) as tmp:
                        tmp.write(self._pending_xml)
                        tmp.flush()
                        session.file_transfer(
                            source_file=tmp.name,
                            dest_file="dap.xml",
                            direction="put",
                        )
            output = session.send_config(cli_cmds) if cli_cmds else ""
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
        if not isinstance(current, dict):
            return None, [], []
        out: dict[str, Any] = {}
        records = current.get("records") or {}
        if records:
            rec_list: list[dict[str, Any]] = []
            for name in sorted(records):
                attrs = list(records[name] or [])
                entry: dict[str, Any] = {"name": name}
                if attrs:
                    entry["attributes"] = attrs
                rec_list.append(entry)
            if rec_list:
                out["records"] = rec_list
        xml_live = (current.get("dap_xml") or "").strip()
        if xml_live:
            out["dap_xml_content"] = xml_live
        return (out if out else None), [], []
