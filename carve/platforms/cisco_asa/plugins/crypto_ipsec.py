"""Tier-2 plugin for Cisco ASA IPsec proposals and IKEv1 transform sets.

Manages:
- IKEv1 transform sets ('crypto ipsec ikev1 transform-set NAME ENC AUTH')
- IKEv2 IPsec proposals ('crypto ipsec ikev2 ipsec-proposal NAME' blocks)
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

_TSET_RE = re.compile(r"^crypto ipsec ikev1 transform-set\s+(\S+)\s+(\S+)\s+(\S+)$")
_TSET_MODE_RE = re.compile(
    r"^crypto ipsec ikev1 transform-set\s+(\S+)\s+mode\s+(tunnel|transport)$"
)
_PROP_RE = re.compile(r"^crypto ipsec ikev2 ipsec-proposal\s+(\S+)$")


def parse_crypto_ipsec(output: str) -> dict[str, Any]:
    """Parse 'show running-config crypto ipsec'."""
    tsets: dict[str, dict[str, Any]] = {}
    proposals: dict[str, dict[str, Any]] = {}

    for raw in (output or "").splitlines():
        line = raw.strip()
        m_mode = _TSET_MODE_RE.match(line)
        if m_mode:
            name, mode = m_mode.group(1), m_mode.group(2)
            if name in tsets:
                tsets[name]["mode"] = mode
            continue
        m_ts = _TSET_RE.match(line)
        if m_ts:
            name, enc, auth = m_ts.group(1), m_ts.group(2), m_ts.group(3)
            tsets[name] = {
                "name": name,
                "encryption": enc,
                "authentication": auth,
                "mode": "tunnel",
            }

    for header, children in parse_indented_blocks(output, "crypto ipsec ikev2 ipsec-proposal "):
        m = _PROP_RE.match(header)
        if not m:
            continue
        name = m.group(1)
        prop: dict[str, Any] = {
            "name": name,
            "protocol_esp_encryption": [],
            "protocol_esp_integrity": [],
        }
        for line in children:
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "protocol" and parts[1] == "esp":
                if parts[2] == "encryption":
                    prop["protocol_esp_encryption"] = parts[3:]
                elif parts[2] == "integrity":
                    prop["protocol_esp_integrity"] = parts[3:]
        proposals[name] = prop

    return {"ikev1_transform_sets": tsets, "ikev2_proposals": proposals}


def _render_tset(ts: dict[str, Any]) -> list[str]:
    cmds = [
        f"crypto ipsec ikev1 transform-set {ts['name']} {ts['encryption']} {ts['authentication']}"
    ]
    if ts.get("mode") == "transport":
        cmds.append(f"crypto ipsec ikev1 transform-set {ts['name']} mode transport")
    return cmds


def _render_prop_add(prop: dict[str, Any]) -> list[str]:
    cmds = [f"crypto ipsec ikev2 ipsec-proposal {prop['name']}"]
    if prop["protocol_esp_encryption"]:
        cmds.append(f" protocol esp encryption {' '.join(prop['protocol_esp_encryption'])}")
    if prop["protocol_esp_integrity"]:
        cmds.append(f" protocol esp integrity {' '.join(prop['protocol_esp_integrity'])}")
    cmds.append("exit")
    return cmds


def _render_prop_update(live: dict[str, Any], want: dict[str, Any]) -> list[str]:
    body: list[str] = []
    for field, cli_attr in (
        ("protocol_esp_encryption", "protocol esp encryption"),
        ("protocol_esp_integrity", "protocol esp integrity"),
    ):
        l_vals = list(live.get(field) or [])
        w_vals = list(want.get(field) or [])
        if l_vals == w_vals:
            continue
        removed = [v for v in l_vals if v not in w_vals]
        added = [v for v in w_vals if v not in l_vals]
        if removed:
            body.append(f" no {cli_attr} {' '.join(removed)}")
        if added:
            body.append(f" {cli_attr} {' '.join(added)}")
    if not body:
        return []
    return [f"crypto ipsec ikev2 ipsec-proposal {want['name']}", *body, "exit"]


class CryptoIpsecPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA IKEv1 transform sets and IKEv2 IPsec proposals."""

    name = "crypto-ipsec"
    depends_on: tuple[str, ...] = ()

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA crypto-ipsec section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "ikev1_transform_sets": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name", "encryption", "authentication"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "encryption": {"type": "string", "minLength": 1},
                            "authentication": {"type": "string", "minLength": 1},
                            "mode": {"type": "string", "enum": ["tunnel", "transport"]},
                            "state": {"type": "string", "enum": ["present", "absent"]},
                        },
                    },
                },
                "ikev2_proposals": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "protocol_esp_encryption": {
                                "type": "array",
                                "items": {"type": "string", "minLength": 1},
                            },
                            "protocol_esp_integrity": {
                                "type": "array",
                                "items": {"type": "string", "minLength": 1},
                            },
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
            return [ValidationIssue(section=self.name, message="crypto-ipsec must be a mapping")]

        seen_ts: set[str] = set()
        for idx, ts in enumerate(desired.get("ikev1_transform_sets") or []):
            if not isinstance(ts, dict):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"ikev1_transform_sets[{idx}]",
                        message="must be a mapping",
                    )
                )
                continue
            name = ts.get("name", "")
            if name in seen_ts:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"ikev1_transform_sets[{idx}].name",
                        message=f"Duplicate IKEv1 transform-set {name!r}",
                    )
                )
            seen_ts.add(name)

        seen_prop: set[str] = set()
        for idx, prop in enumerate(desired.get("ikev2_proposals") or []):
            if not isinstance(prop, dict):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"ikev2_proposals[{idx}]",
                        message="must be a mapping",
                    )
                )
                continue
            name = prop.get("name", "")
            if name in seen_prop:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"ikev2_proposals[{idx}].name",
                        message=f"Duplicate IKEv2 IPsec proposal {name!r}",
                    )
                )
            seen_prop.add(name)
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        return parse_crypto_ipsec(session.send_command("show running-config crypto ipsec"))

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        changes: list[Change] = []
        live_ts: dict[str, dict[str, Any]] = current.get("ikev1_transform_sets") or {}
        live_props: dict[str, dict[str, Any]] = current.get("ikev2_proposals") or {}

        # IKEv1 transform sets
        if "ikev1_transform_sets" in desired:
            want_ts: dict[str, dict[str, Any]] = {}
            absent_ts: set[str] = set()
            for item in desired.get("ikev1_transform_sets") or []:
                name = item["name"]
                if item.get("state") == "absent":
                    absent_ts.add(name)
                else:
                    want_ts[name] = {
                        "name": name,
                        "encryption": item["encryption"],
                        "authentication": item["authentication"],
                        "mode": item.get("mode", "tunnel"),
                    }

            for name in sorted(want_ts):
                wts = want_ts[name]
                lts = live_ts.get(name)
                if lts is None:
                    cmds = _render_tset(wts)
                    changes.append(
                        self.make_change(
                            action=ChangeAction.ADD,
                            section=self.name,
                            target=f"crypto ipsec ikev1 transform-set {name}",
                            commands=cmds,
                            before=[],
                            after=cmds,
                            phase="forward",
                        )
                    )
                elif lts != wts:
                    cmds = [
                        (
                            f"no crypto ipsec ikev1 transform-set {name} "
                            f"{lts['encryption']} {lts['authentication']}"
                        ),
                        *_render_tset(wts),
                    ]
                    changes.append(
                        self.make_change(
                            action=ChangeAction.UPDATE,
                            section=self.name,
                            target=f"crypto ipsec ikev1 transform-set {name}",
                            commands=cmds,
                            before=_render_tset(lts),
                            after=_render_tset(wts),
                            phase="forward",
                        )
                    )

            del_ts = (set(live_ts) - set(want_ts)) | (absent_ts & set(live_ts))
            for name in sorted(del_ts):
                cmd = (
                    f"no crypto ipsec ikev1 transform-set {name} "
                    f"{live_ts[name]['encryption']} {live_ts[name]['authentication']}"
                )
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"crypto ipsec ikev1 transform-set {name}",
                        commands=[cmd],
                        before=_render_tset(live_ts[name]),
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="VPN_CHANGE",
                                severity=RiskSeverity.MEDIUM,
                                message=f"Removing IKEv1 transform-set {name}",
                                section=self.name,
                                commands=[cmd],
                            )
                        ],
                    )
                )

        # IKEv2 IPsec proposals
        if "ikev2_proposals" in desired:
            want_props: dict[str, dict[str, Any]] = {}
            absent_props: set[str] = set()
            for item in desired.get("ikev2_proposals") or []:
                name = item["name"]
                if item.get("state") == "absent":
                    absent_props.add(name)
                else:
                    want_props[name] = {
                        "name": name,
                        "protocol_esp_encryption": list(item.get("protocol_esp_encryption") or []),
                        "protocol_esp_integrity": list(item.get("protocol_esp_integrity") or []),
                    }

            for name in sorted(want_props):
                wprop = want_props[name]
                lprop = live_props.get(name)
                if lprop is None:
                    cmds = _render_prop_add(wprop)
                    changes.append(
                        self.make_change(
                            action=ChangeAction.ADD,
                            section=self.name,
                            target=f"crypto ipsec ikev2 ipsec-proposal {name}",
                            commands=cmds,
                            before=[],
                            after=cmds,
                            phase="forward",
                        )
                    )
                elif lprop != wprop:
                    cmds = _render_prop_update(lprop, wprop)
                    if cmds:
                        changes.append(
                            self.make_change(
                                action=ChangeAction.UPDATE,
                                section=self.name,
                                target=f"crypto ipsec ikev2 ipsec-proposal {name}",
                                commands=cmds,
                                before=_render_prop_add(lprop),
                                after=_render_prop_add(wprop),
                                phase="forward",
                            )
                        )

            del_props = (set(live_props) - set(want_props)) | (absent_props & set(live_props))
            for name in sorted(del_props):
                cmd = f"no crypto ipsec ikev2 ipsec-proposal {name}"
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"crypto ipsec ikev2 ipsec-proposal {name}",
                        commands=[cmd],
                        before=_render_prop_add(live_props[name]),
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="VPN_CHANGE",
                                severity=RiskSeverity.MEDIUM,
                                message=f"Removing IKEv2 IPsec proposal {name}",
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
        tsets = current.get("ikev1_transform_sets") or {}
        props = current.get("ikev2_proposals") or {}
        if not tsets and not props:
            return None, [], []
        out: dict[str, Any] = {}
        if tsets:
            ts_list = []
            for name in sorted(tsets):
                ts = dict(tsets[name])
                if ts.get("mode") == "tunnel":
                    ts.pop("mode", None)
                ts_list.append(ts)
            out["ikev1_transform_sets"] = ts_list
        if props:
            out["ikev2_proposals"] = [props[n] for n in sorted(props)]
        return out, [], []
