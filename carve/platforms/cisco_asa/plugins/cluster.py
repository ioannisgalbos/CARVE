"""Tier-2 plugin for Cisco ASA Clustering ('cluster group').

Safety design:
- PLAN-ONLY BY DEFAULT (matching FailoverPlugin).
- Every cluster configuration change emits a CRITICAL risk flag.
- Changing cluster-interface, changing local-unit/group, disabling clustering,
  or removing the cluster group raises CRITICAL CLUSTER_DISRUPTION because it
  clears non-cluster interface config or ejects the node from the cluster.
- Unless 'allow_apply: true' is explicitly set in YAML, apply() refuses to run.
- Masks 'key' in plans, handles ASA '*****' comparison, and imports keys as
  secret placeholders.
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
from carve.core.references import ExtractedReference, FieldReference
from carve.platforms.cisco_asa.plugins._common import (
    AsaTier2Plugin,
    is_valid_ipv4,
    is_valid_netmask,
    parse_indented_blocks,
    secrets_match,
)
from carve.transport.session import SessionProtocol

_CCL_RE = re.compile(r"^cluster-interface\s+(\S+)\s+ip\s+(\S+)\s+(\S+)$")
_HOLDTIME_RE = re.compile(r"^health-check\s+holdtime\s+([0-9]+(?:\.[0-9]+)?)$")


def parse_cluster(output: str) -> dict[str, Any]:
    """Parse 'show running-config cluster' into structured cluster group state."""
    state: dict[str, Any] = {
        "group": None,
        "local_unit": None,
        "cluster_interface": None,
        "priority": None,
        "key": None,
        "site_id": None,
        "health_check_holdtime": None,
        "enabled": False,
    }
    blocks = parse_indented_blocks(output, "cluster group ")
    if not blocks:
        return state
    header, children = blocks[0]
    state["group"] = header[len("cluster group ") :].strip()
    for line in children:
        if line == "enable":
            state["enabled"] = True
        elif line == "no enable":
            state["enabled"] = False
        elif line.startswith("local-unit "):
            state["local_unit"] = line[len("local-unit ") :].strip()
        elif m := _CCL_RE.match(line):
            state["cluster_interface"] = {
                "interface": m.group(1),
                "ip": m.group(2),
                "netmask": m.group(3),
            }
        elif line.startswith("priority "):
            val = line[len("priority ") :].strip()
            if val.isdigit():
                state["priority"] = int(val)
        elif line.startswith("key "):
            state["key"] = line[len("key ") :].strip()
        elif line.startswith("site-id "):
            val = line[len("site-id ") :].strip()
            if val.isdigit():
                state["site_id"] = int(val)
        elif m := _HOLDTIME_RE.match(line):
            state["health_check_holdtime"] = float(m.group(1))
    return state


class ClusterPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA Clustering (plan-only by default)."""

    name = "cluster"
    depends_on: tuple[str, ...] = ("interface", "vxlan")
    field_references: tuple[FieldReference, ...] = (
        FieldReference(
            target_section="interface",
            target_field="name",
            extractor=lambda desired: ClusterPlugin._extract_interface_refs(desired),
        ),
    )

    @staticmethod
    def _extract_interface_refs(desired: Any) -> list[ExtractedReference]:
        if not isinstance(desired, dict) or desired.get("state", "present") == "absent":
            return []
        ccl = desired.get("cluster_interface")
        if not isinstance(ccl, dict):
            return []
        iface = ccl.get("interface")
        if isinstance(iface, str) and iface:
            return [
                ExtractedReference(
                    value=iface,
                    item=str(desired.get("group") or "cluster"),
                    field="cluster_interface.interface",
                    path="cluster_interface.interface",
                )
            ]
        return []

    def __init__(self) -> None:
        super().__init__()
        self._allow_apply = False
        self._unmasked_commands: list[str] = []

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA cluster section",
            "type": "object",
            "additionalProperties": False,
            "required": ["group"],
            "properties": {
                "group": {"type": "string", "minLength": 1, "maxLength": 38},
                "state": {"type": "string", "enum": ["present", "absent"]},
                "local_unit": {"type": ["string", "null"], "minLength": 1, "maxLength": 38},
                "cluster_interface": {
                    "type": ["object", "null"],
                    "additionalProperties": False,
                    "required": ["interface", "ip", "netmask"],
                    "properties": {
                        "interface": {"type": "string", "minLength": 1},
                        "ip": {"type": "string", "minLength": 1},
                        "netmask": {"type": "string", "minLength": 1},
                    },
                },
                "priority": {"type": ["integer", "null"], "minimum": 1, "maximum": 100},
                "key": {"type": ["string", "null"], "minLength": 1},
                "site_id": {"type": ["integer", "null"], "minimum": 1, "maximum": 8},
                "health_check_holdtime": {
                    "type": ["number", "null"],
                    "minimum": 0.3,
                    "maximum": 45.0,
                },
                "enabled": {"type": "boolean"},
                "allow_apply": {"type": "boolean", "default": False},
                "confirm_remove": {"type": "array", "items": {"type": "string"}},
            },
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, dict):
            return [ValidationIssue(section=self.name, message="cluster section must be a mapping")]
        group = desired.get("group")
        if not group or any(ch.isspace() for ch in str(group)):
            issues.append(
                ValidationIssue(
                    section=self.name,
                    message="cluster group name must be a non-empty token without spaces",
                    path="group",
                )
            )
        ccl = desired.get("cluster_interface")
        if isinstance(ccl, dict):
            iface = str(ccl.get("interface") or "")
            if iface.lower().startswith("management") or "." in iface:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        message=(
                            f"cluster_interface {iface!r} cannot be a Management interface or "
                            "subinterface on ASA"
                        ),
                        path="cluster_interface.interface",
                    )
                )
            if not is_valid_ipv4(ccl.get("ip")):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        message=f"Invalid IPv4 address {ccl.get('ip')!r} for cluster_interface",
                        path="cluster_interface.ip",
                    )
                )
            if not is_valid_netmask(ccl.get("netmask")):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        message=f"Invalid netmask {ccl.get('netmask')!r} for cluster_interface",
                        path="cluster_interface.netmask",
                    )
                )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        output = session.send_command("show running-config cluster")
        return parse_cluster(output)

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
        note = (
            "" if self._allow_apply else " (plan-only by default; set allow_apply: true to apply)"
        )

        group = desired["group"]
        live_group = current.get("group")

        confirmations = context.confirm_removals if context else {}
        matched = context.matched_confirmations if context else None

        if desired.get("state") == "absent":
            if live_group != group:
                return self.empty_plan(self.name)
            cmd = f"no cluster group {group}"
            if not check_confirmation(confirmations, self.name, group, matched):
                raise ConfigError(
                    format_guarded_error(
                        [],
                        [
                            GuardedOperation(
                                section=self.name,
                                item=group,
                                reason=(
                                    f"Removing cluster group {group!r} ejects this unit from "
                                    "the ASA cluster."
                                ),
                                commands=(cmd,),
                            )
                        ],
                    )
                )
            self._unmasked_commands = [cmd]
            change = self.make_change(
                action=ChangeAction.DELETE,
                section=self.name,
                target=f"cluster group {group}",
                commands=[cmd],
                before=[f"cluster group {group}"],
                after=[],
                phase="reverse",
                risks=[
                    RiskFlag(
                        code="CLUSTER_DISRUPTION",
                        severity=RiskSeverity.CRITICAL,
                        message=(
                            f"Removing cluster group {group!r} ejects this unit from the cluster"
                            f"{note}"
                        ),
                        section=self.name,
                        commands=[cmd],
                    )
                ],
            )
            return SectionPlan(section=self.name, tier=2, changes=[change])

        raw_sub: list[str] = []
        masked_sub: list[str] = []
        disruptive = False

        if live_group and live_group != group:
            disruptive = True

        if "local_unit" in desired and desired["local_unit"] != current.get("local_unit"):
            if desired["local_unit"]:
                cmd = f" local-unit {desired['local_unit']}"
                raw_sub.append(cmd)
                masked_sub.append(cmd)
                if current.get("local_unit"):
                    disruptive = True

        if "cluster_interface" in desired and desired["cluster_interface"] != current.get(
            "cluster_interface"
        ):
            ccl = desired["cluster_interface"]
            if ccl:
                cmd = f" cluster-interface {ccl['interface']} ip {ccl['ip']} {ccl['netmask']}"
                raw_sub.append(cmd)
                masked_sub.append(cmd)
                disruptive = True

        if "priority" in desired and desired["priority"] != current.get("priority"):
            if desired["priority"] is not None:
                cmd = f" priority {desired['priority']}"
                raw_sub.append(cmd)
                masked_sub.append(cmd)

        if "site_id" in desired and desired["site_id"] != current.get("site_id"):
            if desired["site_id"] is not None:
                cmd = f" site-id {desired['site_id']}"
                raw_sub.append(cmd)
                masked_sub.append(cmd)
            elif current.get("site_id") is not None:
                raw_sub.append(" no site-id")
                masked_sub.append(" no site-id")

        if "health_check_holdtime" in desired and desired["health_check_holdtime"] != current.get(
            "health_check_holdtime"
        ):
            if desired["health_check_holdtime"] is not None:
                val = desired["health_check_holdtime"]
                rendered = f"{val:g}"
                cmd = f" health-check holdtime {rendered}"
                raw_sub.append(cmd)
                masked_sub.append(cmd)

        if "key" in desired and not secrets_match(desired["key"], current.get("key")):
            if desired["key"]:
                raw_sub.append(f" key {desired['key']}")
                masked_sub.append(f" key {REDACTED}")
                disruptive = True

        if "enabled" in desired and bool(desired["enabled"]) != bool(current.get("enabled")):
            if not desired["enabled"] and current.get("enabled"):
                if not check_confirmation(confirmations, self.name, group, matched):
                    raise ConfigError(
                        format_guarded_error(
                            [],
                            [
                                GuardedOperation(
                                    section=self.name,
                                    item=group,
                                    reason=(
                                        f"Disabling cluster group {group!r} ejects this unit "
                                        "from the active ASA cluster."
                                    ),
                                    commands=(f"cluster group {group}", " no enable", "exit"),
                                )
                            ],
                        )
                    )
            cmd = " enable" if desired["enabled"] else " no enable"
            raw_sub.append(cmd)
            masked_sub.append(cmd)
            disruptive = True

        if live_group == group and not raw_sub:
            return self.empty_plan(self.name)

        raw_cmds = [f"cluster group {group}", *raw_sub, "exit"]
        masked_cmds = [f"cluster group {group}", *masked_sub, "exit"]
        self._unmasked_commands = raw_cmds

        risk_code = "CLUSTER_DISRUPTION" if disruptive else "CLUSTER_CHANGE"
        risk_msg = (
            f"Disruptive ASA cluster change on group {group!r} (may clear cluster-interface "
            f"config, overwrite data-node config on join, or eject this node){note}"
            if disruptive
            else f"Modifying ASA cluster group {group!r}{note}"
        )
        change = self.make_change(
            action=ChangeAction.ADD if live_group is None else ChangeAction.UPDATE,
            section=self.name,
            target=f"cluster group {group}",
            commands=masked_cmds,
            before=[f"cluster group {live_group}"] if live_group else [],
            after=masked_cmds,
            phase="forward",
            risks=[
                RiskFlag(
                    code=risk_code,
                    severity=RiskSeverity.CRITICAL,
                    message=risk_msg,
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
                    "Section 'cluster' is plan-only by default due to CRITICAL HA impact. "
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
        if not isinstance(current, dict) or not current.get("group"):
            return None, [], []
        out: dict[str, Any] = {"group": current["group"]}
        secrets: list[ImportedSecret] = []
        if current.get("local_unit"):
            out["local_unit"] = current["local_unit"]
        if current.get("cluster_interface"):
            out["cluster_interface"] = dict(current["cluster_interface"])
        if current.get("priority") is not None:
            out["priority"] = current["priority"]
        if current.get("site_id") is not None:
            out["site_id"] = current["site_id"]
        if current.get("health_check_holdtime") is not None:
            out["health_check_holdtime"] = current["health_check_holdtime"]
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
        out["enabled"] = bool(current.get("enabled"))
        return out, secrets, []
