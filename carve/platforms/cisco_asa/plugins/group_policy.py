"""Tier-2 plugin for Cisco ASA group-policy configuration.

Manages 'group-policy <name> internal|external' and its 'attributes' block
(including nested 'webvpn' attributes). Protects built-in DfltGrpPolicy from
accidental removal and deletes policies in Phase 2 (reverse) via
'clear configure group-policy <name>' after tunnel-groups and DAP records.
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
from carve.core.references import ExtractedReference, FieldReference
from carve.platforms.cisco_asa.plugins._common import AsaTier2Plugin, is_valid_ipv4
from carve.transport.session import SessionProtocol

_GP_TYPE_RE = re.compile(r"^group-policy\s+(\S+)\s+(internal|external)$")
_GP_ATTR_RE = re.compile(r"^group-policy\s+(\S+)\s+attributes$")
_BUILTIN_POLICIES = frozenset({"DfltGrpPolicy"})


def _norm(text: str) -> str:
    return " ".join(text.strip().split())


def parse_group_policies(output: str) -> dict[str, dict[str, Any]]:
    """Parse 'show running-config group-policy' into a dict keyed by policy name."""
    policies: dict[str, dict[str, Any]] = {}
    current_name: str | None = None
    in_webvpn = False

    for raw in (output or "").splitlines():
        if not raw.strip() or raw.strip() == "!":
            current_name = None
            in_webvpn = False
            continue
        if not raw[0].isspace():
            current_name = None
            in_webvpn = False
            line = _norm(raw)
            m_type = _GP_TYPE_RE.match(line)
            if m_type:
                name, ptype = m_type.group(1), m_type.group(2)
                pol = policies.setdefault(
                    name, {"name": name, "type": ptype, "attributes": [], "webvpn": []}
                )
                pol["type"] = ptype
                continue
            m_attr = _GP_ATTR_RE.match(line)
            if m_attr:
                current_name = m_attr.group(1)
                policies.setdefault(
                    current_name,
                    {"name": current_name, "type": "internal", "attributes": [], "webvpn": []},
                )
        elif current_name is not None:
            indent = len(raw) - len(raw.lstrip(" "))
            child = _norm(raw)
            if child == "webvpn":
                in_webvpn = True
                continue
            if in_webvpn and indent >= 2:
                policies[current_name]["webvpn"].append(child)
            else:
                in_webvpn = False
                policies[current_name]["attributes"].append(child)

    return policies


def _desired_attribute_lines(item: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Build canonical attribute lines and webvpn sub-block lines from desired YAML."""
    attrs: list[str] = []
    if item.get("dns_servers"):
        attrs.append("dns-server value " + " ".join(item["dns_servers"]))
    if item.get("wins_servers"):
        attrs.append("wins-server value " + " ".join(item["wins_servers"]))
    if item.get("vpn_tunnel_protocol"):
        proto = item["vpn_tunnel_protocol"]
        if isinstance(proto, list):
            attrs.append("vpn-tunnel-protocol " + " ".join(proto))
        else:
            attrs.append(f"vpn-tunnel-protocol {_norm(proto)}")
    if item.get("split_tunnel_policy"):
        attrs.append(f"split-tunnel-policy {item['split_tunnel_policy']}")
    if item.get("split_tunnel_network_list"):
        attrs.append(f"split-tunnel-network-list value {item['split_tunnel_network_list']}")
    if item.get("default_domain"):
        attrs.append(f"default-domain value {item['default_domain']}")
    if item.get("address_pools"):
        attrs.append("address-pools value " + " ".join(item["address_pools"]))
    if item.get("vpn_filter"):
        attrs.append(f"vpn-filter value {item['vpn_filter']}")
    if item.get("vpn_idle_timeout") is not None:
        attrs.append(f"vpn-idle-timeout {item['vpn_idle_timeout']}")
    if item.get("vpn_session_timeout") is not None:
        attrs.append(f"vpn-session-timeout {item['vpn_session_timeout']}")
    if item.get("banner"):
        attrs.append(f"banner value {item['banner']}")
    for extra in item.get("extra_attributes") or []:
        attrs.append(_norm(extra))

    webvpn = [_norm(w) for w in (item.get("webvpn") or [])]
    return attrs, webvpn


def _negate_attr(line: str) -> str:
    if line.startswith("no "):
        return line
    # Most ASA group-policy attributes negate via 'no <keyword>' or 'no <full line>'
    parts = line.split()
    if parts[0] in {
        "dns-server",
        "wins-server",
        "default-domain",
        "split-tunnel-policy",
        "split-tunnel-network-list",
        "address-pools",
        "vpn-filter",
        "vpn-idle-timeout",
        "vpn-session-timeout",
        "vpn-tunnel-protocol",
        "banner",
    }:
        return f"no {parts[0]}"
    return f"no {line}"


_GP_EXTRA_ACL_RE = re.compile(
    r"^(?:vpn-filter|split-tunnel-network-list|filter)\s+value\s+(\S+)$"
)


def _extract_group_policy_acl_refs(desired: Any) -> list[ExtractedReference]:
    if not isinstance(desired, list):
        return []
    out: list[ExtractedReference] = []
    for idx, item in enumerate(desired):
        if not isinstance(item, dict) or item.get("state", "present") == "absent":
            continue
        gp_name = str(item.get("name") or f"[{idx}]")
        for fld in ("vpn_filter", "split_tunnel_network_list"):
            val = item.get(fld)
            if isinstance(val, str) and val:
                out.append(
                    ExtractedReference(
                        value=val, item=gp_name, field=fld, path=f"[{idx}].{fld}"
                    )
                )
        for fld in ("webvpn", "extra_attributes"):
            for lidx, line in enumerate(item.get(fld) or []):
                if not isinstance(line, str):
                    continue
                m = _GP_EXTRA_ACL_RE.match(line.strip())
                if m:
                    out.append(
                        ExtractedReference(
                            value=m.group(1),
                            item=gp_name,
                            field=fld,
                            path=f"[{idx}].{fld}[{lidx}]",
                        )
                    )
    return out


class GroupPolicyPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA group-policy configuration."""

    name = "group-policy"
    depends_on: tuple[str, ...] = ("access-list", "ip-local-pool")
    field_references = (
        FieldReference(target_section="access-list", extractor=_extract_group_policy_acl_refs),
    )

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA group-policy section",
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["name"],
                "properties": {
                    "name": {"type": "string", "minLength": 1},
                    "type": {"type": "string", "enum": ["internal", "external"]},
                    "state": {"type": "string", "enum": ["present", "absent"]},
                    "dns_servers": {"type": "array", "items": {"type": "string"}},
                    "wins_servers": {"type": "array", "items": {"type": "string"}},
                    "vpn_tunnel_protocol": {
                        "oneOf": [
                            {"type": "string", "minLength": 1},
                            {"type": "array", "items": {"type": "string"}},
                        ]
                    },
                    "split_tunnel_policy": {
                        "type": "string",
                        "enum": ["tunnelall", "tunnelspecified", "excludespecified"],
                    },
                    "split_tunnel_network_list": {"type": "string", "minLength": 1},
                    "default_domain": {"type": "string", "minLength": 1},
                    "address_pools": {"type": "array", "items": {"type": "string"}},
                    "vpn_filter": {"type": "string", "minLength": 1},
                    "vpn_idle_timeout": {"type": "integer", "minimum": 1},
                    "vpn_session_timeout": {"type": "integer", "minimum": 1},
                    "banner": {"type": "string"},
                    "extra_attributes": {"type": "array", "items": {"type": "string"}},
                    "webvpn": {"type": "array", "items": {"type": "string"}},
                },
            },
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, list):
            return [
                ValidationIssue(section=self.name, message="group-policy section must be a list")
            ]

        seen: set[str] = set()
        for idx, item in enumerate(desired):
            if not isinstance(item, dict):
                issues.append(
                    ValidationIssue(section=self.name, path=f"[{idx}]", message="must be a mapping")
                )
                continue
            name = item.get("name", "")
            if name in seen:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].name",
                        message=f"Duplicate group-policy {name!r}",
                    )
                )
            seen.add(name)
            if item.get("state", "present") == "absent" and name in _BUILTIN_POLICIES:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].name",
                        message=f"Cannot delete built-in group-policy {name!r}",
                    )
                )
            for field in ("dns_servers", "wins_servers"):
                for i, ip in enumerate(item.get(field) or []):
                    if not is_valid_ipv4(ip):
                        issues.append(
                            ValidationIssue(
                                section=self.name,
                                path=f"[{idx}].{field}[{i}]",
                                message=f"Invalid IPv4 address {ip!r}",
                            )
                        )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, dict[str, Any]]:
        output = session.send_command("show running-config group-policy")
        return parse_group_policies(output)

    def plan(
        self,
        desired: Any,
        current: dict[str, dict[str, Any]],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        changes: list[Change] = []
        for item in desired:
            name = item["name"]
            state = item.get("state", "present")
            live = current.get(name)

            if state == "absent":
                if live is None:
                    continue
                cmds = [f"clear configure group-policy {name}"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"group-policy {name}",
                        commands=cmds,
                        before=[f"group-policy {name} {live['type']}"],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="REMOVAL",
                                severity=RiskSeverity.MEDIUM,
                                message=f"Removing group-policy {name}",
                                section=self.name,
                                commands=cmds,
                            )
                        ],
                    )
                )
                continue

            ptype = item.get("type", "internal")
            want_attrs, want_webvpn = _desired_attribute_lines(item)

            if live is None:
                cmds = [f"group-policy {name} {ptype}"]
                if want_attrs or want_webvpn:
                    cmds.append(f"group-policy {name} attributes")
                    cmds.extend(f" {a}" for a in want_attrs)
                    if want_webvpn:
                        cmds.append(" webvpn")
                        cmds.extend(f"  {w}" for w in want_webvpn)
                        cmds.append("  exit")
                    cmds.append("exit")
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=f"group-policy {name}",
                        commands=cmds,
                        before=[],
                        after=cmds,
                        phase="forward",
                    )
                )
                continue

            live_attrs = list(live.get("attributes") or [])
            live_webvpn = list(live.get("webvpn") or [])
            if (
                live.get("type") == ptype
                and set(want_attrs) == set(live_attrs)
                and set(want_webvpn) == set(live_webvpn)
            ):
                continue

            cmds = []
            if live.get("type") != ptype:
                cmds.append(f"group-policy {name} {ptype}")

            sub_cmds: list[str] = []
            # Remove stale attributes whose key is not replaced
            want_keys = {a.split()[0] for a in want_attrs}
            for old in live_attrs:
                if old not in want_attrs and old.split()[0] not in want_keys:
                    sub_cmds.append(f" {_negate_attr(old)}")
            for new in want_attrs:
                if new not in live_attrs:
                    sub_cmds.append(f" {new}")

            webvpn_cmds: list[str] = []
            for old_w in live_webvpn:
                if old_w not in want_webvpn:
                    webvpn_cmds.append(f"  no {old_w}")
            for new_w in want_webvpn:
                if new_w not in live_webvpn:
                    webvpn_cmds.append(f"  {new_w}")

            if sub_cmds or webvpn_cmds:
                cmds.append(f"group-policy {name} attributes")
                cmds.extend(sub_cmds)
                if webvpn_cmds:
                    cmds.append(" webvpn")
                    cmds.extend(webvpn_cmds)
                    cmds.append("  exit")
                cmds.append("exit")

            if cmds:
                changes.append(
                    self.make_change(
                        action=ChangeAction.UPDATE,
                        section=self.name,
                        target=f"group-policy {name}",
                        commands=cmds,
                        before=[
                            f"group-policy {name} {live['type']}",
                            *[f" {a}" for a in live_attrs],
                        ],
                        after=[f"group-policy {name} {ptype}", *[f" {a}" for a in want_attrs]],
                        phase="forward",
                    )
                )

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[list[dict[str, Any]] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict) or not current:
            return None, [], []
        items: list[dict[str, Any]] = []
        for name in sorted(current):
            raw = current[name]
            if not isinstance(raw, dict):
                continue
            item: dict[str, Any] = {"name": name}
            if raw.get("type"):
                item["type"] = raw["type"]
            attrs = list(raw.get("attributes") or [])
            if attrs:
                item["extra_attributes"] = attrs
            webvpn_lines = list(raw.get("webvpn") or [])
            if webvpn_lines:
                item["webvpn"] = webvpn_lines
            items.append(item)
        return (items if items else None), [], []
