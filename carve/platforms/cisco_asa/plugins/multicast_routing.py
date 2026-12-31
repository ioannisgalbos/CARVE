"""Tier-2 plugin for Cisco ASA global multicast routing and PIM configuration.

Manages:
- Global 'multicast-routing' enable/disable
- Global 'pim rp-address', 'pim accept-register', 'pim spt-threshold',
  and 'pim old-register-checksum'
Per-interface PIM and IGMP settings live on the 'interface' section.
"""

from __future__ import annotations

import re
from typing import Any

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
from carve.platforms.cisco_asa.plugins._common import (
    AsaTier2Plugin,
    is_valid_ipv4,
)
from carve.transport.session import SessionProtocol

_RP_RE = re.compile(
    r"^pim rp-address\s+(\S+)(?:\s+(?!bidir\b)(\S+))?(?:\s+(bidir))?$"
)
_ACCEPT_REG_RE = re.compile(r"^pim accept-register list\s+(\S+)$")
_SPT_RE = re.compile(
    r"^pim spt-threshold infinity(?:\s+group-list\s+(\S+))?$"
)


def parse_multicast_routing(output: str) -> dict[str, Any]:
    """Parse 'show running-config multicast-routing' + 'show running-config pim'."""
    state: dict[str, Any] = {
        "enabled": False,
        "pim_rp_addresses": [],
        "pim_accept_register": None,
        "pim_spt_threshold_infinity": False,
        "pim_spt_threshold_group_list": None,
        "pim_old_register_checksum": False,
    }
    for raw in (output or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("!"):
            continue
        if line == "multicast-routing":
            state["enabled"] = True
        elif line == "no multicast-routing":
            state["enabled"] = False
        elif m := _RP_RE.match(line):
            rp: dict[str, Any] = {"address": m.group(1)}
            if m.group(2):
                rp["access_list"] = m.group(2)
            if m.group(3):
                rp["bidir"] = True
            state["pim_rp_addresses"].append(rp)
        elif m := _ACCEPT_REG_RE.match(line):
            state["pim_accept_register"] = m.group(1)
        elif m := _SPT_RE.match(line):
            state["pim_spt_threshold_infinity"] = True
            if m.group(1):
                state["pim_spt_threshold_group_list"] = m.group(1)
        elif line == "pim old-register-checksum":
            state["pim_old_register_checksum"] = True
    return _norm_state(state)


def _norm_state(item: dict[str, Any]) -> dict[str, Any]:
    rps: list[dict[str, Any]] = []
    for rp in item.get("pim_rp_addresses") or []:
        rec: dict[str, Any] = {"address": str(rp["address"])}
        if rp.get("access_list"):
            rec["access_list"] = str(rp["access_list"])
        if rp.get("bidir"):
            rec["bidir"] = True
        rps.append(rec)
    rps.sort(key=lambda x: (x["address"], x.get("access_list", ""), bool(x.get("bidir"))))
    return {
        "enabled": bool(item.get("enabled", False)),
        "pim_rp_addresses": rps,
        "pim_accept_register": item.get("pim_accept_register") or None,
        "pim_spt_threshold_infinity": bool(item.get("pim_spt_threshold_infinity", False)),
        "pim_spt_threshold_group_list": item.get("pim_spt_threshold_group_list") or None,
        "pim_old_register_checksum": bool(item.get("pim_old_register_checksum", False)),
    }


def _rp_cmd(rp: dict[str, Any]) -> str:
    parts = ["pim rp-address", rp["address"]]
    if rp.get("access_list"):
        parts.append(rp["access_list"])
    if rp.get("bidir"):
        parts.append("bidir")
    return " ".join(parts)


def _render_state(s: dict[str, Any]) -> list[str]:
    cmds: list[str] = []
    if s["enabled"]:
        cmds.append("multicast-routing")
    for rp in s["pim_rp_addresses"]:
        cmds.append(_rp_cmd(rp))
    if s["pim_accept_register"]:
        cmds.append(f"pim accept-register list {s['pim_accept_register']}")
    if s["pim_spt_threshold_infinity"]:
        cmd = "pim spt-threshold infinity"
        if s["pim_spt_threshold_group_list"]:
            cmd += f" group-list {s['pim_spt_threshold_group_list']}"
        cmds.append(cmd)
    if s["pim_old_register_checksum"]:
        cmds.append("pim old-register-checksum")
    return cmds


class MulticastRoutingPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA global multicast-routing and PIM."""

    name = "multicast-routing"
    depends_on: tuple[str, ...] = ("interface", "access-list")

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA multicast-routing section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "enabled": {"type": "boolean"},
                "pim_rp_addresses": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["address"],
                        "properties": {
                            "address": {"type": "string", "minLength": 1},
                            "access_list": {"type": "string", "minLength": 1},
                            "bidir": {"type": "boolean"},
                        },
                    },
                },
                "pim_accept_register": {"type": "string", "minLength": 1},
                "pim_spt_threshold_infinity": {"type": "boolean"},
                "pim_spt_threshold_group_list": {"type": "string", "minLength": 1},
                "pim_old_register_checksum": {"type": "boolean"},
            },
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, dict):
            return [
                ValidationIssue(
                    section=self.name,
                    message="multicast-routing must be a mapping",
                )
            ]
        for idx, rp in enumerate(desired.get("pim_rp_addresses") or []):
            if not is_valid_ipv4(rp.get("address")):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"pim_rp_addresses[{idx}].address",
                        message=f"Invalid RP IPv4 address: {rp.get('address')!r}",
                    )
                )
        if desired.get("pim_spt_threshold_group_list") and not desired.get(
            "pim_spt_threshold_infinity"
        ):
            issues.append(
                ValidationIssue(
                    section=self.name,
                    path="pim_spt_threshold_group_list",
                    message=(
                        "pim_spt_threshold_group_list requires "
                        "pim_spt_threshold_infinity: true"
                    ),
                )
            )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        out_mr = session.send_command("show running-config multicast-routing")
        out_pim = session.send_command("show running-config pim")
        return parse_multicast_routing(f"{out_mr}\n{out_pim}")

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        want = _norm_state(desired)
        live = _norm_state(current or {})
        if want == live:
            return self.empty_plan(self.name)

        cmds: list[str] = []
        risks: list[RiskFlag] = []

        if not live["enabled"] and want["enabled"]:
            cmds.append("multicast-routing")

        live_rps = {_rp_cmd(rp) for rp in live["pim_rp_addresses"]}
        want_rps = {_rp_cmd(rp) for rp in want["pim_rp_addresses"]}
        for cmd in sorted(live_rps - want_rps):
            cmds.append(f"no {cmd}")
            risks.append(
                RiskFlag(
                    code="MULTICAST",
                    severity=RiskSeverity.HIGH,
                    message=f"Removing PIM RP '{cmd}' may disrupt multicast forwarding",
                    section=self.name,
                    commands=[f"no {cmd}"],
                )
            )
        for cmd in sorted(want_rps - live_rps):
            cmds.append(cmd)

        if live["pim_accept_register"] != want["pim_accept_register"]:
            if live["pim_accept_register"]:
                cmds.append(f"no pim accept-register list {live['pim_accept_register']}")
            if want["pim_accept_register"]:
                cmds.append(f"pim accept-register list {want['pim_accept_register']}")

        if (
            live["pim_spt_threshold_infinity"] != want["pim_spt_threshold_infinity"]
            or live["pim_spt_threshold_group_list"] != want["pim_spt_threshold_group_list"]
        ):
            if live["pim_spt_threshold_infinity"]:
                old = "no pim spt-threshold infinity"
                if live["pim_spt_threshold_group_list"]:
                    old += f" group-list {live['pim_spt_threshold_group_list']}"
                cmds.append(old)
            if want["pim_spt_threshold_infinity"]:
                new = "pim spt-threshold infinity"
                if want["pim_spt_threshold_group_list"]:
                    new += f" group-list {want['pim_spt_threshold_group_list']}"
                cmds.append(new)

        if live["pim_old_register_checksum"] != want["pim_old_register_checksum"]:
            cmds.append(
                "pim old-register-checksum"
                if want["pim_old_register_checksum"]
                else "no pim old-register-checksum"
            )

        if live["enabled"] and not want["enabled"]:
            cmds.append("no multicast-routing")
            risks.append(
                RiskFlag(
                    code="MULTICAST",
                    severity=RiskSeverity.HIGH,
                    message="Disabling multicast-routing drops all multicast forwarding",
                    section=self.name,
                    commands=["no multicast-routing"],
                )
            )

        action = (
            ChangeAction.ADD
            if not _render_state(live)
            else ChangeAction.DELETE
            if not _render_state(want)
            else ChangeAction.UPDATE
        )
        return SectionPlan(
            section=self.name,
            tier=2,
            changes=[
                self.make_change(
                    action=action,
                    section=self.name,
                    target="multicast-routing",
                    commands=cmds,
                    before=_render_state(live),
                    after=_render_state(want),
                    phase="reverse" if action == ChangeAction.DELETE else "forward",
                    risks=risks,
                )
            ],
        )

    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        commands = plan.commands()
        if not commands:
            return SectionApplyResult(
                section=plan.section, phase=plan.phase, success=True, commands_sent=[]
            )
        try:
            # ASA 9.20 prints a benign WARNING about explicit zones when enabling
            # multicast-routing; check for real ERROR/% Invalid lines instead.
            output = session.send_config(commands, check=False)
        except Exception as exc:  # noqa: BLE001
            return SectionApplyResult(
                section=plan.section,
                phase=plan.phase,
                success=False,
                commands_sent=commands,
                error=str(exc),
            )
        err_lines = [
            ln.strip()
            for ln in (output or "").splitlines()
            if ln.strip().startswith(("ERROR:", "% Invalid", "% Incomplete", "% Ambiguous"))
        ]
        if err_lines:
            return SectionApplyResult(
                section=plan.section,
                phase=plan.phase,
                success=False,
                commands_sent=commands,
                output=output,
                error="; ".join(err_lines),
            )
        return SectionApplyResult(
            section=plan.section,
            phase=plan.phase,
            success=True,
            commands_sent=commands,
            output=output,
        )

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict):
            return None, [], []
        norm = _norm_state(current)
        if not _render_state(norm):
            return None, [], []
        rec: dict[str, Any] = {}
        if norm["enabled"]:
            rec["enabled"] = True
        if norm["pim_rp_addresses"]:
            rec["pim_rp_addresses"] = list(norm["pim_rp_addresses"])
        if norm["pim_accept_register"]:
            rec["pim_accept_register"] = norm["pim_accept_register"]
        if norm["pim_spt_threshold_infinity"]:
            rec["pim_spt_threshold_infinity"] = True
            if norm["pim_spt_threshold_group_list"]:
                rec["pim_spt_threshold_group_list"] = norm["pim_spt_threshold_group_list"]
        if norm["pim_old_register_checksum"]:
            rec["pim_old_register_checksum"] = True
        return rec, [], []
