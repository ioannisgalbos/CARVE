"""Tier-2 plugin for Cisco ASA High Availability (Failover) configuration.

Safety design:
- High-risk HA section: PLAN-ONLY BY DEFAULT.
- Every failover change emits a CRITICAL 'FAILOVER_CHANGE' risk flag.
- Unless 'allow_apply: true' is explicitly set in the failover YAML, apply()
  refuses to execute failover CLI commands on the device.
- Masks 'failover key' in plans and handles ASA '*****' comparison.
"""

from __future__ import annotations

import re
from typing import Any

from carve.core.models import (
    REDACTED,
    ChangeAction,
    ImportedSecret,
    RiskFlag,
    RiskSeverity,
    SectionApplyResult,
    SectionPlan,
    ValidationIssue,
    secret_env_var,
    secret_placeholder,
)
from carve.core.plugin import PlanContext, ValidationContext
from carve.platforms.cisco_asa.plugins._common import (
    AsaTier2Plugin,
    is_valid_ipv4,
    is_valid_netmask,
    secrets_match,
)
from carve.transport.session import SessionProtocol

_LAN_IF_RE = re.compile(r"^failover\s+lan\s+interface\s+(\S+)\s+(\S+)$")
_LINK_IF_RE = re.compile(r"^failover\s+link\s+(\S+)\s+(\S+)$")
_IF_IP_RE = re.compile(r"^failover\s+interface\s+ip\s+(\S+)\s+(\S+)\s+(\S+)\s+standby\s+(\S+)$")
_KEY_RE = re.compile(r"^failover\s+key\s+(?:hex\s+)?(\S+)$")


def _norm(text: str) -> str:
    return " ".join(text.strip().split())


def parse_failover(output: str) -> dict[str, Any]:
    """Parse 'show running-config failover' into structured HA state."""
    state: dict[str, Any] = {
        "enabled": False,
        "lan_unit": None,
        "lan_interface": None,
        "link_interface": None,
        "key": None,
        "interface_ips": {},
    }
    for raw in (output or "").splitlines():
        line = _norm(raw)
        if not line or line.startswith("!"):
            continue
        if line == "failover":
            state["enabled"] = True
        elif line == "no failover":
            state["enabled"] = False
        elif line.startswith("failover lan unit "):
            state["lan_unit"] = line[len("failover lan unit ") :].strip()
        elif m := _LAN_IF_RE.match(line):
            state["lan_interface"] = {"logical_name": m.group(1), "interface": m.group(2)}
        elif m := _LINK_IF_RE.match(line):
            state["link_interface"] = {"logical_name": m.group(1), "interface": m.group(2)}
        elif m := _KEY_RE.match(line):
            state["key"] = m.group(1)
        elif m := _IF_IP_RE.match(line):
            state["interface_ips"][m.group(1)] = {
                "logical_name": m.group(1),
                "active_ip": m.group(2),
                "netmask": m.group(3),
                "standby_ip": m.group(4),
            }
    return state


class FailoverPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA HA Failover (plan-only by default)."""

    name = "failover"
    depends_on: tuple[str, ...] = ("interface",)

    def __init__(self) -> None:
        super().__init__()
        self._allow_apply = False
        self._unmasked_commands: list[str] = []

    def schema(self) -> dict[str, Any]:
        if_link = {
            "type": "object",
            "additionalProperties": False,
            "required": ["logical_name", "interface"],
            "properties": {
                "logical_name": {"type": "string", "minLength": 1},
                "interface": {"type": "string", "minLength": 1},
            },
        }
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA failover section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "enabled": {"type": "boolean"},
                "allow_apply": {"type": "boolean"},
                "lan_unit": {"type": "string", "enum": ["primary", "secondary"]},
                "lan_interface": if_link,
                "link_interface": if_link,
                "key": {"type": "string", "minLength": 1},
                "interface_ips": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["logical_name", "active_ip", "netmask", "standby_ip"],
                        "properties": {
                            "logical_name": {"type": "string", "minLength": 1},
                            "active_ip": {"type": "string"},
                            "netmask": {"type": "string"},
                            "standby_ip": {"type": "string"},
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
            return [
                ValidationIssue(section=self.name, message="failover section must be a mapping")
            ]

        for idx, item in enumerate(desired.get("interface_ips") or []):
            for field in ("active_ip", "standby_ip"):
                val = item.get(field)
                if not is_valid_ipv4(val):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"interface_ips[{idx}].{field}",
                            message=f"Invalid IPv4 address {val!r}",
                        )
                    )
            mask = item.get("netmask")
            if not is_valid_netmask(mask):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"interface_ips[{idx}].netmask",
                        message=f"Invalid IPv4 netmask {mask!r}",
                    )
                )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        output = session.send_command("show running-config failover")
        return parse_failover(output)

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        self._allow_apply = bool(desired.get("allow_apply", False))
        self._unmasked_commands = []

        raw_cmds: list[str] = []
        masked_cmds: list[str] = []

        if "lan_unit" in desired and desired["lan_unit"] != current.get("lan_unit"):
            cmd = f"failover lan unit {desired['lan_unit']}"
            raw_cmds.append(cmd)
            masked_cmds.append(cmd)

        if "lan_interface" in desired and desired["lan_interface"] != current.get("lan_interface"):
            li = desired["lan_interface"]
            cmd = f"failover lan interface {li['logical_name']} {li['interface']}"
            raw_cmds.append(cmd)
            masked_cmds.append(cmd)

        if "link_interface" in desired and desired["link_interface"] != current.get(
            "link_interface"
        ):
            lk = desired["link_interface"]
            cmd = f"failover link {lk['logical_name']} {lk['interface']}"
            raw_cmds.append(cmd)
            masked_cmds.append(cmd)

        if "key" in desired and not secrets_match(desired["key"], current.get("key")):
            raw_cmds.append(f"failover key {desired['key']}")
            masked_cmds.append(f"failover key {REDACTED}")

        if "interface_ips" in desired:
            live_ips: dict[str, dict[str, str]] = current.get("interface_ips") or {}
            for item in desired.get("interface_ips") or []:
                lname = item["logical_name"]
                if live_ips.get(lname) != item:
                    cmd = (
                        f"failover interface ip {lname} {item['active_ip']} "
                        f"{item['netmask']} standby {item['standby_ip']}"
                    )
                    raw_cmds.append(cmd)
                    masked_cmds.append(cmd)

        if "enabled" in desired and bool(desired["enabled"]) != bool(current.get("enabled")):
            cmd = "failover" if desired["enabled"] else "no failover"
            raw_cmds.append(cmd)
            masked_cmds.append(cmd)

        if not raw_cmds:
            return self.empty_plan(self.name)

        self._unmasked_commands = raw_cmds
        action = (
            ChangeAction.ADD
            if not current.get("enabled") and desired.get("enabled")
            else ChangeAction.UPDATE
        )
        note = (
            "" if self._allow_apply else " (plan-only by default; set allow_apply: true to apply)"
        )
        change = self.make_change(
            action=action,
            section=self.name,
            target="failover",
            commands=masked_cmds,
            before=[],
            after=masked_cmds,
            phase="forward",
            risks=[
                RiskFlag(
                    code="FAILOVER_CHANGE",
                    severity=RiskSeverity.CRITICAL,
                    message=f"Modifying ASA High Availability failover settings{note}",
                    section=self.name,
                    commands=masked_cmds,
                )
            ],
        )
        return SectionPlan(section=self.name, tier=2, changes=[change])

    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        if not self._allow_apply:
            return SectionApplyResult(
                section=plan.section,
                phase=plan.phase,
                success=False,
                commands_sent=[],
                error=(
                    "Section 'failover' is plan-only by default due to high HA impact. "
                    "Review the plan carefully and set 'allow_apply: true' in YAML to apply."
                ),
            )
        commands = self._unmasked_commands or plan.commands()
        try:
            output = session.send_config(commands) if commands else ""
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
        has_any = bool(
            current.get("enabled")
            or current.get("lan_unit")
            or current.get("lan_interface")
            or current.get("link_interface")
            or current.get("key")
            or current.get("interface_ips")
        )
        if not has_any:
            return None, [], []
        out: dict[str, Any] = {}
        secrets: list[ImportedSecret] = []
        if current.get("enabled"):
            out["enabled"] = True
        if current.get("lan_unit"):
            out["lan_unit"] = current["lan_unit"]
        if current.get("lan_interface"):
            out["lan_interface"] = dict(current["lan_interface"])
        if current.get("link_interface"):
            out["link_interface"] = dict(current["link_interface"])
        if current.get("key"):
            placeholder = secret_placeholder(host, self.name, "key")
            out["key"] = placeholder
            secrets.append(
                ImportedSecret(
                    section=self.name,
                    path="key",
                    placeholder=placeholder,
                    env_var=secret_env_var(placeholder),
                )
            )
        if current.get("interface_ips"):
            out["interface_ips"] = [
                dict(current["interface_ips"][k])
                for k in sorted(current["interface_ips"])
            ]
        return out, secrets, []
