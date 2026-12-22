"""Tier-2 plugin for Cisco ASA boot-image and ASDM image selection.

Manages ordered 'boot system <path>' entries and optional 'asdm image <path>'.
Every boot-image change raises a HIGH-severity 'REQUIRES_RELOAD' risk flag.
CARVE never automatically reloads the device.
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

_IMAGE_PATH_RE = re.compile(r"^(?:disk0|disk1|flash|bootflash):/\S+$")


def _norm(text: str) -> str:
    return " ".join(text.strip().split())


def parse_boot_config(output: str) -> dict[str, Any]:
    """Parse 'show running-config boot' and 'show running-config asdm'."""
    boot_system: list[str] = []
    asdm_image: str | None = None
    for raw in (output or "").splitlines():
        line = _norm(raw)
        if line.startswith("boot system "):
            path = line[len("boot system ") :].strip()
            if path:
                boot_system.append(path)
        elif line.startswith("asdm image "):
            asdm_image = line[len("asdm image ") :].strip()
    return {"boot_system": boot_system, "asdm_image": asdm_image}


class BootImagePlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA boot system and ASDM image selection."""

    name = "boot-image"
    depends_on: tuple[str, ...] = ()

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA boot-image section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "boot_system": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                },
                "asdm_image": {"type": ["string", "null"]},
            },
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, dict):
            return [
                ValidationIssue(section=self.name, message="boot-image section must be a mapping")
            ]

        for idx, path in enumerate(desired.get("boot_system") or []):
            if not _IMAGE_PATH_RE.match(path):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"boot_system[{idx}]",
                        message=(
                            f"Invalid ASA image path {path!r} "
                            "(expected disk0:/... or flash:/...)"
                        ),
                    )
                )
        asdm = desired.get("asdm_image")
        if asdm and not _IMAGE_PATH_RE.match(asdm):
            issues.append(
                ValidationIssue(
                    section=self.name,
                    path="asdm_image",
                    message=f"Invalid ASDM image path {asdm!r} (expected disk0:/... or flash:/...)",
                )
            )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        boot_out = session.send_command("show running-config boot")
        asdm_out = session.send_command("show running-config asdm", check=False)
        return parse_boot_config(f"{boot_out}\n{asdm_out}")

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        changes: list[Change] = []

        if "boot_system" in desired and desired["boot_system"] is not None:
            want_boot = list(desired["boot_system"])
            live_boot = list(current.get("boot_system") or [])
            if want_boot != live_boot:
                cmds: list[str] = [f"no boot system {p}" for p in live_boot]
                cmds.extend(f"boot system {p}" for p in want_boot)
                reordered = set(want_boot) == set(live_boot)
                action = (
                    ChangeAction.REORDER
                    if reordered
                    else (ChangeAction.ADD if not live_boot else ChangeAction.UPDATE)
                )
                changes.append(
                    self.make_change(
                        action=action,
                        section=self.name,
                        target="boot system",
                        commands=cmds,
                        before=[f"boot system {p}" for p in live_boot],
                        after=[f"boot system {p}" for p in want_boot],
                        phase="forward",
                        risks=[
                            RiskFlag(
                                code="REQUIRES_RELOAD",
                                severity=RiskSeverity.HIGH,
                                message=(
                                "Changing boot system image(s) requires "
                                "a device reload to take effect"
                            ),
                                section=self.name,
                                commands=cmds,
                            )
                        ],
                    )
                )

        if "asdm_image" in desired:
            want_asdm = desired["asdm_image"]
            live_asdm = current.get("asdm_image")
            if want_asdm != live_asdm:
                if want_asdm:
                    cmd = f"asdm image {want_asdm}"
                    changes.append(
                        self.make_change(
                            action=ChangeAction.ADD if not live_asdm else ChangeAction.UPDATE,
                            section=self.name,
                            target="asdm image",
                            commands=[cmd],
                            before=[f"asdm image {live_asdm}"] if live_asdm else [],
                            after=[cmd],
                            phase="forward",
                        )
                    )
                elif live_asdm:
                    cmd = f"no asdm image {live_asdm}"
                    changes.append(
                        self.make_change(
                            action=ChangeAction.DELETE,
                            section=self.name,
                            target="asdm image",
                            commands=[cmd],
                            before=[f"asdm image {live_asdm}"],
                            after=[],
                            phase="reverse",
                        )
                    )

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict):
            return None, [], []
        out: dict[str, Any] = {}
        if current.get("boot_system"):
            out["boot_system"] = list(current["boot_system"])
        if current.get("asdm_image"):
            out["asdm_image"] = current["asdm_image"]
        return (out if out else None), [], []
