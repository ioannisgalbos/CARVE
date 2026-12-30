"""Tier-2 plugins for Cisco ASA IKEv1 and IKEv2 policies and interface bindings.

Handles both global interface activation lines ('crypto ikev1|ikev2 enable <if>')
and policy blocks ('crypto ikev1|ikev2 policy <priority>'), normalizing ASA 9.20
defaults (such as default 86400s lifetime) and negation syntax ('no lifetime seconds').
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
from carve.platforms.cisco_asa.plugins._common import (
    AsaTier2Plugin,
    parse_indented_blocks,
)
from carve.transport.session import SessionProtocol

_IKEV1_ENABLE_RE = re.compile(r"^crypto ikev1 enable\s+(\S+)$")
_IKEV1_POLICY_RE = re.compile(r"^crypto ikev1 policy\s+(\d+)$")
_IKEV2_ENABLE_RE = re.compile(r"^crypto ikev2 enable\s+(\S+)$")
_IKEV2_POLICY_RE = re.compile(r"^crypto ikev2 policy\s+(\d+)$")

_DEFAULT_LIFETIME = 86400


def _as_str_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, (list, tuple)):
        return [str(v).strip() for v in val if str(v).strip()]
    return [str(val).strip()] if str(val).strip() else []


# ---------------------------------------------------------------------------
# IKEv1
# ---------------------------------------------------------------------------


def parse_crypto_ikev1(output: str) -> dict[str, Any]:
    """Parse 'show running-config crypto ikev1'."""
    enable_interfaces: list[str] = []
    policies: dict[int, dict[str, Any]] = {}

    for raw in (output or "").splitlines():
        line = raw.strip()
        m_en = _IKEV1_ENABLE_RE.match(line)
        if m_en and m_en.group(1) not in enable_interfaces:
            enable_interfaces.append(m_en.group(1))

    for header, children in parse_indented_blocks(output, "crypto ikev1 policy "):
        m = _IKEV1_POLICY_RE.match(header)
        if not m:
            continue
        prio = int(m.group(1))
        pol: dict[str, Any] = {
            "priority": prio,
            "authentication": None,
            "encryption": None,
            "hash": None,
            "group": None,
            "lifetime": _DEFAULT_LIFETIME,
        }
        for line in children:
            parts = line.split()
            if len(parts) < 2:
                continue
            key, val = parts[0], parts[1]
            if key == "authentication":
                pol["authentication"] = val
            elif key == "encryption":
                pol["encryption"] = val
            elif key == "hash":
                pol["hash"] = val
            elif key == "group" and val.isdigit():
                pol["group"] = int(val)
            elif key == "lifetime" and val.isdigit():
                pol["lifetime"] = int(val)
        policies[prio] = pol

    return {"enable_interfaces": sorted(enable_interfaces), "policies": policies}


def _norm_ikev1_policy(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "priority": int(item["priority"]),
        "authentication": item.get("authentication", "pre-share"),
        "encryption": item.get("encryption", "aes-256"),
        "hash": item.get("hash", "sha"),
        "group": int(item["group"]) if item.get("group") is not None else 14,
        "lifetime": int(item["lifetime"])
        if item.get("lifetime") is not None
        else _DEFAULT_LIFETIME,
    }


def _render_ikev1_policy(pol: dict[str, Any]) -> list[str]:
    cmds = [f"crypto ikev1 policy {pol['priority']}"]
    if pol.get("authentication"):
        cmds.append(f" authentication {pol['authentication']}")
    if pol.get("encryption"):
        cmds.append(f" encryption {pol['encryption']}")
    if pol.get("hash"):
        cmds.append(f" hash {pol['hash']}")
    if pol.get("group") is not None:
        cmds.append(f" group {pol['group']}")
    if pol.get("lifetime") is not None:
        cmds.append(f" lifetime {pol['lifetime']}")
    cmds.append("exit")
    return cmds


class CryptoIkev1Plugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA IKEv1 policies and interface activation."""

    name = "crypto-ikev1"
    depends_on: tuple[str, ...] = ("interface",)

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA crypto-ikev1 section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "enable_interfaces": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                },
                "policies": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["priority"],
                        "properties": {
                            "priority": {"type": "integer", "minimum": 1, "maximum": 65535},
                            "authentication": {
                                "type": "string",
                                "enum": ["pre-share", "rsa-sig", "crack"],
                            },
                            "encryption": {
                                "type": "string",
                                "enum": ["des", "3des", "aes", "aes-192", "aes-256"],
                            },
                            "hash": {
                                "type": "string",
                                "enum": ["md5", "sha", "sha-256", "sha-384", "sha-512"],
                            },
                            "group": {"type": "integer", "enum": [1, 2, 5, 14, 19, 20, 21, 24]},
                            "lifetime": {"type": "integer", "minimum": 120, "maximum": 2147483647},
                            "state": {"type": "string", "enum": ["present", "absent"]},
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
            return [ValidationIssue(section=self.name, message="crypto-ikev1 must be a mapping")]

        seen: set[int] = set()
        for idx, pol in enumerate(desired.get("policies") or []):
            if not isinstance(pol, dict):
                issues.append(
                    ValidationIssue(
                        section=self.name, path=f"policies[{idx}]", message="must be a mapping"
                    )
                )
                continue
            prio = pol.get("priority")
            if not isinstance(prio, int) or isinstance(prio, bool) or not (1 <= prio <= 65535):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"policies[{idx}].priority",
                        message="priority must be an integer between 1 and 65535",
                    )
                )
                continue
            if prio in seen:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"policies[{idx}].priority",
                        message=f"Duplicate IKEv1 policy priority {prio}",
                    )
                )
            seen.add(prio)
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        return parse_crypto_ikev1(session.send_command("show running-config crypto ikev1"))

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        changes: list[Change] = []
        live_ifs = set(current.get("enable_interfaces") or [])
        live_pols: dict[int, dict[str, Any]] = current.get("policies") or {}

        # Policies
        want_pols: dict[int, dict[str, Any]] = {}
        explicit_absent: set[int] = set()
        for item in desired.get("policies") or []:
            prio = int(item["priority"])
            if item.get("state") == "absent":
                explicit_absent.add(prio)
            else:
                want_pols[prio] = _norm_ikev1_policy(item)

        for prio in sorted(want_pols):
            wpol = want_pols[prio]
            lpol = live_pols.get(prio)
            if lpol is None:
                cmds = _render_ikev1_policy(wpol)
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=f"crypto ikev1 policy {prio}",
                        commands=cmds,
                        before=[],
                        after=cmds,
                        phase="forward",
                    )
                )
            elif lpol != wpol:
                cmds = _render_ikev1_policy(wpol)
                changes.append(
                    self.make_change(
                        action=ChangeAction.UPDATE,
                        section=self.name,
                        target=f"crypto ikev1 policy {prio}",
                        commands=cmds,
                        before=_render_ikev1_policy(lpol),
                        after=cmds,
                        phase="forward",
                    )
                )

        to_delete = (set(live_pols) - set(want_pols)) | (explicit_absent & set(live_pols))
        for prio in sorted(to_delete, reverse=True):
            cmd = f"no crypto ikev1 policy {prio}"
            changes.append(
                self.make_change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target=f"crypto ikev1 policy {prio}",
                    commands=[cmd],
                    before=_render_ikev1_policy(live_pols[prio]),
                    after=[],
                    phase="reverse",
                    risks=[
                        RiskFlag(
                            code="VPN_CHANGE",
                            severity=RiskSeverity.MEDIUM,
                            message=(
                                f"Removing IKEv1 policy {prio} may disrupt "
                                "IPsec Phase 1 negotiation"
                            ),
                            section=self.name,
                            commands=[cmd],
                        )
                    ],
                )
            )

        # Enable interfaces
        if "enable_interfaces" in desired:
            want_ifs = set(desired.get("enable_interfaces") or [])
            for iface in sorted(want_ifs - live_ifs):
                cmd = f"crypto ikev1 enable {iface}"
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=f"crypto ikev1 enable {iface}",
                        commands=[cmd],
                        before=[],
                        after=[cmd],
                        phase="forward",
                    )
                )
            for iface in sorted(live_ifs - want_ifs):
                cmd = f"no crypto ikev1 enable {iface}"
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"crypto ikev1 enable {iface}",
                        commands=[cmd],
                        before=[f"crypto ikev1 enable {iface}"],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="VPN_CHANGE",
                                severity=RiskSeverity.HIGH,
                                message=(
                                    f"Disabling IKEv1 on interface {iface} drops "
                                    "IKEv1 VPN tunnels on that interface"
                                ),
                                section=self.name,
                                commands=[cmd],
                            )
                        ],
                    )
                )

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict):
            return None, [], []
        ifs = sorted(current.get("enable_interfaces") or [])
        pols = current.get("policies") or {}
        if not ifs and not pols:
            return None, [], []
        out: dict[str, Any] = {}
        if pols:
            out["policies"] = [pols[p] for p in sorted(pols)]
        if ifs:
            out["enable_interfaces"] = ifs
        return out, [], []


# ---------------------------------------------------------------------------
# IKEv2
# ---------------------------------------------------------------------------


def parse_crypto_ikev2(output: str) -> dict[str, Any]:
    """Parse 'show running-config crypto ikev2'."""
    enable_interfaces: list[str] = []
    policies: dict[int, dict[str, Any]] = {}

    for raw in (output or "").splitlines():
        line = raw.strip()
        m_en = _IKEV2_ENABLE_RE.match(line)
        if m_en and m_en.group(1) not in enable_interfaces:
            enable_interfaces.append(m_en.group(1))

    for header, children in parse_indented_blocks(output, "crypto ikev2 policy "):
        m = _IKEV2_POLICY_RE.match(header)
        if not m:
            continue
        prio = int(m.group(1))
        pol: dict[str, Any] = {
            "priority": prio,
            "encryption": [],
            "integrity": [],
            "group": [],
            "prf": [],
            "lifetime": _DEFAULT_LIFETIME,
        }
        for line in children:
            parts = line.split()
            if len(parts) < 2:
                continue
            key = parts[0]
            if key == "encryption":
                pol["encryption"] = parts[1:]
            elif key == "integrity":
                pol["integrity"] = parts[1:]
            elif key == "group":
                pol["group"] = [int(x) if x.isdigit() else x for x in parts[1:]]
            elif key == "prf":
                pol["prf"] = parts[1:]
            elif (
                key == "lifetime"
                and len(parts) >= 3
                and parts[1] == "seconds"
                and parts[2].isdigit()
            ):
                pol["lifetime"] = int(parts[2])
        policies[prio] = pol

    return {"enable_interfaces": sorted(enable_interfaces), "policies": policies}


def _norm_ikev2_policy(item: dict[str, Any]) -> dict[str, Any]:
    groups_raw = item.get("group") or []
    if not isinstance(groups_raw, list):
        groups_raw = [groups_raw]
    groups = [
        int(g) if isinstance(g, int) or (isinstance(g, str) and g.isdigit()) else str(g)
        for g in groups_raw
    ]
    return {
        "priority": int(item["priority"]),
        "encryption": _as_str_list(item.get("encryption")),
        "integrity": _as_str_list(item.get("integrity")),
        "group": groups,
        "prf": _as_str_list(item.get("prf")),
        "lifetime": int(item["lifetime"])
        if item.get("lifetime") is not None
        else _DEFAULT_LIFETIME,
    }


def _render_ikev2_policy_add(pol: dict[str, Any]) -> list[str]:
    cmds = [f"crypto ikev2 policy {pol['priority']}"]
    if pol["encryption"]:
        cmds.append(f" encryption {' '.join(pol['encryption'])}")
    if pol["integrity"]:
        cmds.append(f" integrity {' '.join(pol['integrity'])}")
    if pol["group"]:
        cmds.append(f" group {' '.join(str(g) for g in pol['group'])}")
    if pol["prf"]:
        cmds.append(f" prf {' '.join(pol['prf'])}")
    if pol.get("lifetime") is not None:
        cmds.append(f" lifetime seconds {pol['lifetime']}")
    cmds.append("exit")
    return cmds


def _render_ikev2_policy_update(live: dict[str, Any], want: dict[str, Any]) -> list[str]:
    """Build minimal in-place update commands, negating removed algorithms first."""
    body: list[str] = []
    for attr in ("encryption", "integrity", "group", "prf"):
        l_vals = [str(v) for v in live.get(attr) or []]
        w_vals = [str(v) for v in want.get(attr) or []]
        if l_vals == w_vals:
            continue
        removed = [v for v in l_vals if v not in w_vals]
        added = [v for v in w_vals if v not in l_vals]
        if removed:
            body.append(f" no {attr} {' '.join(removed)}")
        if added:
            body.append(f" {attr} {' '.join(added)}")
    if live.get("lifetime") != want.get("lifetime"):
        if want.get("lifetime") is None:
            body.append(" no lifetime seconds")
        else:
            body.append(f" lifetime seconds {want['lifetime']}")
    if not body:
        return []
    return [f"crypto ikev2 policy {want['priority']}", *body, "exit"]


class CryptoIkev2Plugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA IKEv2 policies and interface activation."""

    name = "crypto-ikev2"
    depends_on: tuple[str, ...] = ("interface",)

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA crypto-ikev2 section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "enable_interfaces": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                },
                "policies": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["priority"],
                        "properties": {
                            "priority": {"type": "integer", "minimum": 1, "maximum": 65535},
                            "encryption": {
                                "type": "array",
                                "items": {"type": "string", "minLength": 1},
                            },
                            "integrity": {
                                "type": "array",
                                "items": {"type": "string", "minLength": 1},
                            },
                            "group": {
                                "type": "array",
                                "items": {"type": ["integer", "string"]},
                            },
                            "prf": {
                                "type": "array",
                                "items": {"type": "string", "minLength": 1},
                            },
                            "lifetime": {"type": "integer", "minimum": 120, "maximum": 2147483647},
                            "state": {"type": "string", "enum": ["present", "absent"]},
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
            return [ValidationIssue(section=self.name, message="crypto-ikev2 must be a mapping")]

        seen: set[int] = set()
        for idx, pol in enumerate(desired.get("policies") or []):
            if not isinstance(pol, dict):
                issues.append(
                    ValidationIssue(
                        section=self.name, path=f"policies[{idx}]", message="must be a mapping"
                    )
                )
                continue
            prio = pol.get("priority")
            if not isinstance(prio, int) or isinstance(prio, bool) or not (1 <= prio <= 65535):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"policies[{idx}].priority",
                        message="priority must be an integer between 1 and 65535",
                    )
                )
                continue
            if prio in seen:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"policies[{idx}].priority",
                        message=f"Duplicate IKEv2 policy priority {prio}",
                    )
                )
            seen.add(prio)
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        return parse_crypto_ikev2(session.send_command("show running-config crypto ikev2"))

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        changes: list[Change] = []
        live_ifs = set(current.get("enable_interfaces") or [])
        live_pols: dict[int, dict[str, Any]] = current.get("policies") or {}

        want_pols: dict[int, dict[str, Any]] = {}
        explicit_absent: set[int] = set()
        for item in desired.get("policies") or []:
            prio = int(item["priority"])
            if item.get("state") == "absent":
                explicit_absent.add(prio)
            else:
                want_pols[prio] = _norm_ikev2_policy(item)

        for prio in sorted(want_pols):
            wpol = want_pols[prio]
            lpol = live_pols.get(prio)
            if lpol is None:
                cmds = _render_ikev2_policy_add(wpol)
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=f"crypto ikev2 policy {prio}",
                        commands=cmds,
                        before=[],
                        after=cmds,
                        phase="forward",
                    )
                )
            elif lpol != wpol:
                cmds = _render_ikev2_policy_update(lpol, wpol)
                if cmds:
                    changes.append(
                        self.make_change(
                            action=ChangeAction.UPDATE,
                            section=self.name,
                            target=f"crypto ikev2 policy {prio}",
                            commands=cmds,
                            before=_render_ikev2_policy_add(lpol),
                            after=_render_ikev2_policy_add(wpol),
                            phase="forward",
                        )
                    )

        to_delete = (set(live_pols) - set(want_pols)) | (explicit_absent & set(live_pols))
        for prio in sorted(to_delete, reverse=True):
            cmd = f"no crypto ikev2 policy {prio}"
            changes.append(
                self.make_change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target=f"crypto ikev2 policy {prio}",
                    commands=[cmd],
                    before=_render_ikev2_policy_add(live_pols[prio]),
                    after=[],
                    phase="reverse",
                    risks=[
                        RiskFlag(
                            code="VPN_CHANGE",
                            severity=RiskSeverity.MEDIUM,
                            message=(
                                f"Removing IKEv2 policy {prio} may disrupt "
                                "IPsec Phase 1 negotiation"
                            ),
                            section=self.name,
                            commands=[cmd],
                        )
                    ],
                )
            )

        if "enable_interfaces" in desired:
            want_ifs = set(desired.get("enable_interfaces") or [])
            for iface in sorted(want_ifs - live_ifs):
                cmd = f"crypto ikev2 enable {iface}"
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=f"crypto ikev2 enable {iface}",
                        commands=[cmd],
                        before=[],
                        after=[cmd],
                        phase="forward",
                    )
                )
            for iface in sorted(live_ifs - want_ifs):
                cmd = f"no crypto ikev2 enable {iface}"
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"crypto ikev2 enable {iface}",
                        commands=[cmd],
                        before=[f"crypto ikev2 enable {iface}"],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="VPN_CHANGE",
                                severity=RiskSeverity.HIGH,
                                message=(
                                    f"Disabling IKEv2 on interface {iface} drops "
                                    "IKEv2 VPN tunnels on that interface"
                                ),
                                section=self.name,
                                commands=[cmd],
                            )
                        ],
                    )
                )

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict):
            return None, [], []
        ifs = sorted(current.get("enable_interfaces") or [])
        pols = current.get("policies") or {}
        if not ifs and not pols:
            return None, [], []
        out: dict[str, Any] = {}
        if pols:
            out["policies"] = [pols[p] for p in sorted(pols)]
        if ifs:
            out["enable_interfaces"] = ifs
        return out, [], []
