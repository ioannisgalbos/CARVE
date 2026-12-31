"""Tier-2 plugin for Cisco ASA WebVPN / AnyConnect configuration.

Manages the 'webvpn' block (enabled interfaces, AnyConnect images, AnyConnect
profiles, tunnel-group-list, certificate-group-map) and stages missing local
profile/image files onto disk0: via SCP before referencing them in CLI.
"""

from __future__ import annotations

import re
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
from carve.core.references import ExtractedReference, FieldReference
from carve.platforms.cisco_asa.plugins._common import AsaTier2Plugin, parse_indented_blocks
from carve.transport.session import SessionProtocol

_IMAGE_RE = re.compile(r"^anyconnect\s+image\s+(\S+)(?:\s+(\d+))?$")
_PROFILE_RE = re.compile(r"^anyconnect\s+profiles\s+(\S+)\s+(\S+)$")
_CERT_MAP_RE = re.compile(r"^certificate-group-map\s+(\S+)\s+(\d+)\s+(\S+)$")


def _norm(text: str) -> str:
    return " ".join(text.strip().split())


def _disk_basename(path: str) -> str:
    return path.split(":/")[-1].lstrip("/")


def parse_webvpn(output: str) -> dict[str, Any]:
    """Parse 'show running-config webvpn' into structured state."""
    state: dict[str, Any] = {
        "enable_interfaces": [],
        "anyconnect_enable": False,
        "tunnel_group_list_enable": False,
        "anyconnect_images": [],
        "anyconnect_profiles": [],
        "certificate_group_maps": [],
        "extra_lines": [],
    }
    blocks = parse_indented_blocks(output, "webvpn")
    for header, children in blocks:
        if header.strip() != "webvpn":
            continue
        for raw in children:
            line = _norm(raw)
            if line.startswith("enable "):
                iface = line[len("enable ") :].strip()
                if iface not in state["enable_interfaces"]:
                    state["enable_interfaces"].append(iface)
            elif line == "anyconnect enable":
                state["anyconnect_enable"] = True
            elif line == "tunnel-group-list enable":
                state["tunnel_group_list_enable"] = True
            elif m_img := _IMAGE_RE.match(line):
                state["anyconnect_images"].append(
                    {
                        "path": m_img.group(1),
                        "order": int(m_img.group(2)) if m_img.group(2) else 1,
                    }
                )
            elif m_prof := _PROFILE_RE.match(line):
                state["anyconnect_profiles"].append(
                    {"name": m_prof.group(1), "path": m_prof.group(2)}
                )
            elif m_cm := _CERT_MAP_RE.match(line):
                state["certificate_group_maps"].append(
                    {
                        "cert_map": m_cm.group(1),
                        "priority": int(m_cm.group(2)),
                        "tunnel_group": m_cm.group(3),
                    }
                )
            else:
                state["extra_lines"].append(line)
    return state


def _extract_webvpn_tg_refs(desired: Any) -> list[ExtractedReference]:
    if not isinstance(desired, dict):
        return []
    out: list[ExtractedReference] = []
    for idx, item in enumerate(desired.get("certificate_group_maps") or []):
        if not isinstance(item, dict):
            continue
        tg = item.get("tunnel_group")
        if isinstance(tg, str) and tg:
            out.append(
                ExtractedReference(
                    value=tg,
                    item=str(item.get("cert_map") or f"certificate_group_maps[{idx}]"),
                    field="tunnel_group",
                    path=f"certificate_group_maps[{idx}].tunnel_group",
                )
            )
    return out


class WebvpnPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA WebVPN and AnyConnect."""

    name = "webvpn"
    depends_on: tuple[str, ...] = ("interface", "tunnel-group", "cert-map", "group-policy")
    field_references = (
        FieldReference(target_section="tunnel-group", extractor=_extract_webvpn_tg_refs),
    )

    def __init__(self) -> None:
        super().__init__()
        self._pending_uploads: list[tuple[str, str]] = []

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA webvpn section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "enable_interfaces": {"type": "array", "items": {"type": "string"}},
                "anyconnect_enable": {"type": "boolean"},
                "tunnel_group_list_enable": {"type": "boolean"},
                "anyconnect_images": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["path"],
                        "properties": {
                            "path": {"type": "string", "minLength": 1},
                            "order": {"type": "integer", "minimum": 1},
                            "local_path": {"type": "string"},
                        },
                    },
                },
                "anyconnect_profiles": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name", "path"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "path": {"type": "string", "minLength": 1},
                            "local_path": {"type": "string"},
                        },
                    },
                },
                "certificate_group_maps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["cert_map", "priority", "tunnel_group"],
                        "properties": {
                            "cert_map": {"type": "string", "minLength": 1},
                            "priority": {"type": "integer", "minimum": 1, "maximum": 65535},
                            "tunnel_group": {"type": "string", "minLength": 1},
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
            return [ValidationIssue(section=self.name, message="webvpn section must be a mapping")]

        for field in ("anyconnect_images", "anyconnect_profiles"):
            for idx, item in enumerate(desired.get(field) or []):
                path = item.get("path", "")
                if not (path.startswith("disk0:/") or path.startswith("flash:/")):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"{field}[{idx}].path",
                            message=(
                                "ASA file path must start with 'disk0:/' "
                                f"or 'flash:/' (got {path!r})"
                            ),
                        )
                    )
                local_path = item.get("local_path")
                if local_path and not Path(local_path).exists():
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"{field}[{idx}].local_path",
                            message=f"Local file not found for SCP staging: {local_path}",
                        )
                    )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        webvpn_out = session.send_command("show running-config webvpn")
        state = parse_webvpn(webvpn_out)
        dir_out = session.send_command("dir disk0:", check=False)
        state["disk_listing"] = dir_out or ""
        return state

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        self._pending_uploads.clear()
        changes: list[Change] = []
        disk_listing = current.get("disk_listing") or ""

        # Stage any local files not yet present on disk0:
        for field in ("anyconnect_images", "anyconnect_profiles"):
            for item in desired.get(field) or []:
                local_path = item.get("local_path")
                if not local_path:
                    continue
                remote_name = _disk_basename(item["path"])
                if remote_name not in disk_listing:
                    self._pending_uploads.append((local_path, remote_name))
                    cmd = f"! scp {local_path} -> {item['path']}"
                    changes.append(
                        self.make_change(
                            action=ChangeAction.ADD,
                            section=self.name,
                            target=item["path"],
                            commands=[cmd],
                            before=[],
                            after=[item["path"]],
                            phase="forward",
                            risks=[
                                RiskFlag(
                                    code="SCP_TRANSFER",
                                    severity=RiskSeverity.LOW,
                                    message=f"Staging {remote_name} to disk0: via SCP",
                                    section=self.name,
                                    commands=[cmd],
                                )
                            ],
                        )
                    )

        # Compute webvpn CLI delta
        sub_cmds: list[str] = []
        if "enable_interfaces" in desired:
            want_if = set(desired["enable_interfaces"] or [])
            live_if = set(current.get("enable_interfaces") or [])
            for iface in sorted(want_if - live_if):
                sub_cmds.append(f" enable {iface}")
            for iface in sorted(live_if - want_if):
                sub_cmds.append(f" no enable {iface}")

        if "anyconnect_images" in desired:
            want_imgs = [
                (i["path"], int(i.get("order", idx + 1)))
                for idx, i in enumerate(desired["anyconnect_images"] or [])
            ]
            live_imgs = [
                (i["path"], int(i.get("order", 1)))
                for i in (current.get("anyconnect_images") or [])
            ]
            for path, order in live_imgs:
                if (path, order) not in want_imgs:
                    sub_cmds.append(f" no anyconnect image {path} {order}")
            for path, order in want_imgs:
                if (path, order) not in live_imgs:
                    sub_cmds.append(f" anyconnect image {path} {order}")

        if "anyconnect_profiles" in desired:
            want_profs = [(p["name"], p["path"]) for p in (desired["anyconnect_profiles"] or [])]
            live_profs = [
                (p["name"], p["path"]) for p in (current.get("anyconnect_profiles") or [])
            ]
            for name, path in live_profs:
                if (name, path) not in want_profs:
                    sub_cmds.append(f" no anyconnect profiles {name} {path}")
            for name, path in want_profs:
                if (name, path) not in live_profs:
                    sub_cmds.append(f" anyconnect profiles {name} {path}")

        if "anyconnect_enable" in desired:
            want_ac = bool(desired["anyconnect_enable"])
            if want_ac != bool(current.get("anyconnect_enable")):
                sub_cmds.append(" anyconnect enable" if want_ac else " no anyconnect enable")

        if "tunnel_group_list_enable" in desired:
            want_tgl = bool(desired["tunnel_group_list_enable"])
            if want_tgl != bool(current.get("tunnel_group_list_enable")):
                sub_cmds.append(
                    " tunnel-group-list enable" if want_tgl else " no tunnel-group-list enable"
                )

        if "certificate_group_maps" in desired:
            want_cm = [
                (c["cert_map"], int(c["priority"]), c["tunnel_group"])
                for c in (desired["certificate_group_maps"] or [])
            ]
            live_cm = [
                (c["cert_map"], int(c["priority"]), c["tunnel_group"])
                for c in (current.get("certificate_group_maps") or [])
            ]
            for cm, prio, tg in live_cm:
                if (cm, prio, tg) not in want_cm:
                    sub_cmds.append(f" no certificate-group-map {cm} {prio} {tg}")
            for cm, prio, tg in want_cm:
                if (cm, prio, tg) not in live_cm:
                    sub_cmds.append(f" certificate-group-map {cm} {prio} {tg}")

        if sub_cmds:
            cmds = ["webvpn", *sub_cmds, "exit"]
            is_new = not current.get("enable_interfaces") and not current.get("anyconnect_enable")
            changes.append(
                self.make_change(
                    action=ChangeAction.ADD if is_new else ChangeAction.UPDATE,
                    section=self.name,
                    target="webvpn",
                    commands=cmds,
                    before=[],
                    after=cmds[:-1],
                    phase="forward",
                    risks=[
                        RiskFlag(
                            code="VPN_ACCESS",
                            severity=RiskSeverity.MEDIUM,
                            message="Modifying WebVPN / AnyConnect configuration",
                            section=self.name,
                            commands=cmds,
                        )
                    ],
                )
            )

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        cli_cmds: list[str] = []
        for change in plan.changes:
            if not any(cmd.startswith("! scp ") for cmd in change.commands):
                cli_cmds.extend(change.commands)
        try:
            for local_path, remote_name in self._pending_uploads:
                session.file_transfer(
                    source_file=local_path,
                    dest_file=remote_name,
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
        if current.get("enable_interfaces"):
            out["enable_interfaces"] = list(current["enable_interfaces"])
        if current.get("anyconnect_enable"):
            out["anyconnect_enable"] = True
        if current.get("tunnel_group_list_enable"):
            out["tunnel_group_list_enable"] = True
        if current.get("anyconnect_images"):
            out["anyconnect_images"] = [dict(img) for img in current["anyconnect_images"]]
        if current.get("anyconnect_profiles"):
            out["anyconnect_profiles"] = [dict(p) for p in current["anyconnect_profiles"]]
        if current.get("certificate_group_maps"):
            out["certificate_group_maps"] = [
                dict(m) for m in current["certificate_group_maps"]
            ]
        return (out if out else None), [], []
