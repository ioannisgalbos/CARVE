"""Tier-2 plugin for Cisco ASA firewall mode and security context mode.

Safety design:
- VERIFY-ONLY BY DEFAULT.
- Switching firewall mode ('firewall transparent' / 'no firewall transparent')
  immediately wipes the entire running configuration with no prompt and drops
  SSH/ASDM management sessions.
- Switching context mode ('mode multiple' / 'mode single') converts the running
  config into system + admin.cfg (not preserving startup-config), initiates an
  immediate reload, and requires regenerating the RSA key pair from console
  before SSH can be re-established.
- By default ('allow_mode_switch: false'), CARVE verifies the live device mode
  against YAML and refuses to apply changes on a mismatch, raising a CRITICAL
  MODE_MISMATCH risk flag.
- Mode switches are only emitted for apply behind 'allow_mode_switch: true',
  and still carry CRITICAL DESTRUCTIVE_MODE_SWITCH / REQUIRES_RELOAD risk flags.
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
    ChangeAction,
    ImportedSecret,
    RiskFlag,
    RiskSeverity,
    SectionApplyResult,
    SectionPlan,
    ValidationIssue,
)
from carve.core.plugin import PlanContext, ValidationContext
from carve.platforms.cisco_asa.plugins._common import AsaTier2Plugin
from carve.transport.session import SessionProtocol

_FIREWALL_MODE_RE = re.compile(r"Firewall mode:\s*(Router|Transparent)", re.IGNORECASE)
_CONTEXT_MODE_RE = re.compile(r"Security context mode:\s*(single|multiple)", re.IGNORECASE)


def parse_device_mode(
    show_firewall: str = "",
    show_mode: str = "",
    running_config: str = "",
) -> dict[str, Any]:
    """Parse 'show firewall', 'show mode', or running-config hints into mode state."""
    firewall_mode: str | None = None
    context_mode: str | None = None

    if m := _FIREWALL_MODE_RE.search(show_firewall or ""):
        raw = m.group(1).lower()
        firewall_mode = "routed" if raw == "router" else "transparent"
    elif running_config:
        for line in running_config.splitlines():
            stripped = line.strip()
            if stripped == "firewall transparent":
                firewall_mode = "transparent"
                break
        if firewall_mode is None:
            firewall_mode = "routed"

    if m := _CONTEXT_MODE_RE.search(show_mode or ""):
        context_mode = m.group(1).lower()
    elif running_config:
        if any(
            line.strip().startswith(("admin-context ", "context "))
            for line in running_config.splitlines()
        ):
            context_mode = "multiple"
        else:
            context_mode = "single"

    return {
        "firewall_mode": firewall_mode,
        "context_mode": context_mode,
    }


class DeviceModePlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA firewall mode and context mode (verify-only by default)."""

    name = "device-mode"
    depends_on: tuple[str, ...] = ()

    def __init__(self) -> None:
        super().__init__()
        self._allow_mode_switch = False
        self._mismatches: list[str] = []

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA device-mode section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "firewall_mode": {
                    "type": "string",
                    "enum": ["routed", "transparent"],
                },
                "context_mode": {
                    "type": "string",
                    "enum": ["single", "multiple"],
                },
                "allow_mode_switch": {
                    "type": "boolean",
                    "default": False,
                },
                "confirm_remove": {"type": "array", "items": {"type": "string"}},
            },
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, dict):
            return [
                ValidationIssue(section=self.name, message="device-mode section must be a mapping")
            ]
        fw = desired.get("firewall_mode")
        if fw is not None and fw not in ("routed", "transparent"):
            issues.append(
                ValidationIssue(
                    section=self.name,
                    message="firewall_mode must be 'routed' or 'transparent'",
                    path="firewall_mode",
                )
            )
        cm = desired.get("context_mode")
        if cm is not None and cm not in ("single", "multiple"):
            issues.append(
                ValidationIssue(
                    section=self.name,
                    message="context_mode must be 'single' or 'multiple'",
                    path="context_mode",
                )
            )
        if fw is None and cm is None:
            issues.append(
                ValidationIssue(
                    section=self.name,
                    message=(
                        "device-mode must declare at least one of firewall_mode or context_mode"
                    ),
                )
            )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        show_fw = session.send_command("show firewall", check=False)
        show_mode = session.send_command("show mode", check=False)
        running = ""
        if not _FIREWALL_MODE_RE.search(show_fw or "") or not _CONTEXT_MODE_RE.search(
            show_mode or ""
        ):
            running = session.send_command("show running-config", check=False)
        return parse_device_mode(show_fw, show_mode, running)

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
        self._allow_mode_switch = bool(desired.get("allow_mode_switch", False))
        self._mismatches = []
        unconfirmed: list[GuardedOperation] = []

        commands: list[str] = []
        before: list[str] = []
        after: list[str] = []
        risks: list[RiskFlag] = []

        desired_fw = desired.get("firewall_mode")
        live_fw = current.get("firewall_mode")
        if desired_fw is not None and desired_fw != live_fw:
            cmd = (
                "firewall transparent"
                if desired_fw == "transparent"
                else "no firewall transparent"
            )
            commands.append(cmd)
            before.append(f"firewall_mode: {live_fw or 'unknown'}")
            after.append(f"firewall_mode: {desired_fw}")
            self._mismatches.append(f"firewall_mode is {live_fw!r}, expected {desired_fw!r}")
            if self._allow_mode_switch:
                if not check_confirmation(confirmations, self.name, "firewall_mode", matched):
                    unconfirmed.append(
                        GuardedOperation(
                            section=self.name,
                            item="firewall_mode",
                            reason=(
                                f"Switching firewall mode from {live_fw!r} to {desired_fw!r} "
                                "wipes the entire running configuration immediately."
                            ),
                            commands=(cmd,),
                        )
                    )
                risks.append(
                    RiskFlag(
                        code="DESTRUCTIVE_MODE_SWITCH",
                        severity=RiskSeverity.CRITICAL,
                        message=(
                            f"Switching firewall mode from {live_fw!r} to {desired_fw!r} "
                            "IMMEDIATELY clears the running configuration with no prompt and "
                            "disconnects SSH. Execute from console after taking a backup."
                        ),
                        section=self.name,
                        commands=[cmd],
                    )
                )
            else:
                risks.append(
                    RiskFlag(
                        code="MODE_MISMATCH",
                        severity=RiskSeverity.CRITICAL,
                        message=(
                            f"Firewall mode mismatch: live device is {live_fw!r}, YAML declares "
                            f"{desired_fw!r}. Verify-only by default; set allow_mode_switch: true "
                            "only for a planned console-backed mode conversion."
                        ),
                        section=self.name,
                        commands=[cmd],
                    )
                )

        desired_cm = desired.get("context_mode")
        live_cm = current.get("context_mode")
        if desired_cm is not None and desired_cm != live_cm:
            cmd = "mode multiple" if desired_cm == "multiple" else "mode single"
            commands.append(cmd)
            before.append(f"context_mode: {live_cm or 'unknown'}")
            after.append(f"context_mode: {desired_cm}")
            self._mismatches.append(f"context_mode is {live_cm!r}, expected {desired_cm!r}")
            if self._allow_mode_switch:
                if not check_confirmation(confirmations, self.name, "context_mode", matched):
                    unconfirmed.append(
                        GuardedOperation(
                            section=self.name,
                            item="context_mode",
                            reason=(
                                f"Switching context mode from {live_cm!r} to {desired_cm!r} "
                                "converts config and triggers an immediate reload."
                            ),
                            commands=(cmd,),
                        )
                    )
                risks.append(
                    RiskFlag(
                        code="REQUIRES_RELOAD",
                        severity=RiskSeverity.CRITICAL,
                        message=(
                            f"Switching context mode from {live_cm!r} to {desired_cm!r} converts "
                            "the configuration, initiates an immediate RELOAD, and requires "
                            "regenerating the RSA key pair from console before SSH works again."
                        ),
                        section=self.name,
                        commands=[cmd],
                    )
                )
            else:
                risks.append(
                    RiskFlag(
                        code="MODE_MISMATCH",
                        severity=RiskSeverity.CRITICAL,
                        message=(
                            f"Context mode mismatch: live device is {live_cm!r}, YAML declares "
                            f"{desired_cm!r}. Verify-only by default; set allow_mode_switch: true "
                            "only for a planned console-backed mode conversion."
                        ),
                        section=self.name,
                        commands=[cmd],
                    )
                )

        if unconfirmed:
            raise ConfigError(format_guarded_error([], unconfirmed))

        if not commands:
            return self.empty_plan(self.name)

        change = self.make_change(
            action=ChangeAction.UPDATE,
            section=self.name,
            target="device-mode",
            commands=commands,
            before=before,
            after=after,
            phase="forward",
            risks=risks,
        )
        return SectionPlan(section=self.name, tier=2, changes=[change])

    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        if not self._allow_mode_switch:
            detail = "; ".join(self._mismatches) or "device mode does not match YAML"
            return SectionApplyResult(
                section=plan.section,
                phase=plan.phase,
                success=False,
                commands_sent=[],
                error=(
                    f"Section 'device-mode' is verify-only by default ({detail}). "
                    "Mode switches clear the running config or reload the appliance. "
                    "See docs/platforms/cisco-asa-modes-ha.md before setting "
                    "'allow_mode_switch: true'."
                ),
            )
        commands = plan.commands()
        if not commands:
            return SectionApplyResult(section=plan.section, phase=plan.phase)
        outputs: list[str] = []
        try:
            for cmd in commands:
                if cmd.startswith("mode "):
                    session.config_mode()
                    out = session.send_command_timing(cmd, read_timeout=30.0, check=False)
                    if "Proceed with change mode" in out:
                        out += session.send_command_timing("", read_timeout=30.0, check=False)
                    if "Convert the system configuration" in out:
                        out += session.send_command_timing("", read_timeout=30.0, check=False)
                    outputs.append(out)
                else:
                    outputs.append(session.send_config([cmd]))
        except Exception as exc:  # noqa: BLE001
            return SectionApplyResult(
                section=plan.section,
                phase=plan.phase,
                success=False,
                commands_sent=commands,
                error=str(exc),
            )
        return SectionApplyResult(
            section=plan.section,
            phase=plan.phase,
            commands_sent=commands,
            output="\n".join(outputs),
        )

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict):
            return None, [], []
        out: dict[str, Any] = {}
        if current.get("firewall_mode") in ("routed", "transparent"):
            out["firewall_mode"] = current["firewall_mode"]
        if current.get("context_mode") in ("single", "multiple"):
            out["context_mode"] = current["context_mode"]
        return (out or None), [], []
