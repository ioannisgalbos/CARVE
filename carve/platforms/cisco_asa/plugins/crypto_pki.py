"""Tier-2 plugin for Cisco ASA Crypto / PKI trustpoints and SSL bindings.

Manages 'crypto ca trustpoint <name>' configuration and 'ssl trust-point <tp> <iface>'
bindings. Private keys are never exported, logged, or stored in plans.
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
from carve.platforms.cisco_asa.plugins._common import AsaTier2Plugin, parse_indented_blocks
from carve.transport.session import SessionProtocol

_SSL_TP_RE = re.compile(r"^ssl\s+trust-point\s+(\S+)\s+(\S+)$")


def _norm(text: str) -> str:
    return " ".join(text.strip().split())


def parse_crypto_pki(crypto_out: str, ssl_out: str = "") -> dict[str, Any]:
    """Parse 'show running-config crypto ca' and 'show running-config ssl'."""
    trustpoints: dict[str, list[str]] = {}
    for header, children in parse_indented_blocks(crypto_out, "crypto ca trustpoint "):
        name = header[len("crypto ca trustpoint ") :].strip()
        if name:
            trustpoints[name] = [_norm(c) for c in children]

    ssl_bindings: dict[str, str] = {}
    for raw in (ssl_out or "").splitlines():
        m = _SSL_TP_RE.match(_norm(raw))
        if m:
            ssl_bindings[m.group(2)] = m.group(1)  # interface -> trustpoint

    return {"trustpoints": trustpoints, "ssl_trustpoints": ssl_bindings}


def _desired_tp_lines(tp: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    if tp.get("enrollment"):
        lines.append(f"enrollment {tp['enrollment']}")
    if tp.get("fqdn"):
        lines.append(f"fqdn {tp['fqdn']}")
    if tp.get("subject_name"):
        lines.append(f"subject-name {tp['subject_name']}")
    if tp.get("keypair"):
        lines.append(f"keypair {tp['keypair']}")
    if tp.get("crl_configure"):
        lines.append("crl configure")
    if tp.get("revocation_check"):
        lines.append(f"revocation-check {tp['revocation_check']}")
    for extra in tp.get("attributes") or []:
        lines.append(_norm(extra))
    return lines


class CryptoPkiPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA PKI trustpoints and SSL trust-point bindings."""

    name = "crypto-pki"
    depends_on: tuple[str, ...] = ("interface",)

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA crypto-pki section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "trustpoints": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "state": {"type": "string", "enum": ["present", "absent"]},
                            "enrollment": {
                                "type": "string",
                                "enum": ["terminal", "self", "url", "pkcs12"],
                            },
                            "fqdn": {"type": "string", "minLength": 1},
                            "subject_name": {"type": "string", "minLength": 1},
                            "keypair": {"type": "string", "minLength": 1},
                            "crl_configure": {"type": "boolean"},
                            "revocation_check": {"type": "string"},
                            "attributes": {"type": "array", "items": {"type": "string"}},
                        },
                    },
                },
                "ssl_trustpoints": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["trustpoint", "interface"],
                        "properties": {
                            "trustpoint": {"type": "string", "minLength": 1},
                            "interface": {"type": "string", "minLength": 1},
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
            return [
                ValidationIssue(section=self.name, message="crypto-pki section must be a mapping")
            ]

        seen_tp: set[str] = set()
        for idx, tp in enumerate(desired.get("trustpoints") or []):
            name = tp.get("name", "")
            if name in seen_tp:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"trustpoints[{idx}].name",
                        message=f"Duplicate trustpoint {name!r}",
                    )
                )
            seen_tp.add(name)

        seen_if: set[str] = set()
        for idx, bind in enumerate(desired.get("ssl_trustpoints") or []):
            iface = bind.get("interface", "")
            if iface in seen_if:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"ssl_trustpoints[{idx}].interface",
                        message=f"Duplicate SSL trust-point binding for interface {iface!r}",
                    )
                )
            seen_if.add(iface)
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        crypto_out = session.send_command("show running-config crypto ca")
        ssl_out = session.send_command("show running-config ssl")
        return parse_crypto_pki(crypto_out, ssl_out)

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        changes: list[Change] = []
        live_tps: dict[str, list[str]] = dict(current.get("trustpoints") or {})
        live_ssl: dict[str, str] = dict(current.get("ssl_trustpoints") or {})

        for tp in desired.get("trustpoints") or []:
            name = tp["name"]
            state = tp.get("state", "present")
            live = live_tps.get(name)

            if state == "absent":
                if live is None:
                    continue
                cmds = [f"no crypto ca trustpoint {name} noconfirm"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"crypto ca trustpoint {name}",
                        commands=cmds,
                        before=[f"crypto ca trustpoint {name}", *[f" {c}" for c in live]],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="CRYPTO_CHANGE",
                                severity=RiskSeverity.HIGH,
                                message=f"Deleting PKI trustpoint {name}",
                                section=self.name,
                                commands=cmds,
                            )
                        ],
                    )
                )
                continue

            want_lines = _desired_tp_lines(tp)
            if live is None:
                cmds = [f"crypto ca trustpoint {name}", *[f" {ln}" for ln in want_lines], "exit"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=f"crypto ca trustpoint {name}",
                        commands=cmds,
                        before=[],
                        after=cmds[:-1],
                        phase="forward",
                        risks=[
                            RiskFlag(
                                code="CRYPTO_CHANGE",
                                severity=RiskSeverity.HIGH,
                                message=f"Creating PKI trustpoint {name}",
                                section=self.name,
                                commands=cmds,
                            )
                        ],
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
                cmds = [f"crypto ca trustpoint {name}", *sub_cmds, "exit"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.UPDATE,
                        section=self.name,
                        target=f"crypto ca trustpoint {name}",
                        commands=cmds,
                        before=[f"crypto ca trustpoint {name}", *[f" {c}" for c in live]],
                        after=[f"crypto ca trustpoint {name}", *[f" {c}" for c in want_lines]],
                        phase="forward",
                        risks=[
                            RiskFlag(
                                code="CRYPTO_CHANGE",
                                severity=RiskSeverity.HIGH,
                                message=f"Modifying PKI trustpoint {name}",
                                section=self.name,
                                commands=cmds,
                            )
                        ],
                    )
                )

        for bind in desired.get("ssl_trustpoints") or []:
            tp_name = bind["trustpoint"]
            iface = bind["interface"]
            state = bind.get("state", "present")
            live_tp = live_ssl.get(iface)

            if state == "absent":
                if live_tp is None:
                    continue
                cmd = f"no ssl trust-point {live_tp} {iface}"
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"ssl trust-point {iface}",
                        commands=[cmd],
                        before=[f"ssl trust-point {live_tp} {iface}"],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="CRYPTO_CHANGE",
                                severity=RiskSeverity.HIGH,
                                message=f"Removing SSL trust-point binding on {iface}",
                                section=self.name,
                                commands=[cmd],
                            )
                        ],
                    )
                )
                continue

            if live_tp == tp_name:
                continue
            cmd = f"ssl trust-point {tp_name} {iface}"
            changes.append(
                self.make_change(
                    action=ChangeAction.ADD if live_tp is None else ChangeAction.UPDATE,
                    section=self.name,
                    target=f"ssl trust-point {iface}",
                    commands=[cmd],
                    before=[f"ssl trust-point {live_tp} {iface}"] if live_tp else [],
                    after=[cmd],
                    phase="forward",
                    risks=[
                        RiskFlag(
                            code="CRYPTO_CHANGE",
                            severity=RiskSeverity.HIGH,
                            message=f"Binding SSL trust-point {tp_name} to interface {iface}",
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
        out: dict[str, Any] = {}
        tps = current.get("trustpoints") or {}
        if tps:
            tp_list: list[dict[str, Any]] = []
            for name in sorted(tps):
                lines = list(tps[name] or [])
                entry: dict[str, Any] = {"name": name}
                if lines:
                    entry["attributes"] = lines
                tp_list.append(entry)
            if tp_list:
                out["trustpoints"] = tp_list
        ssl_tps = current.get("ssl_trustpoints") or {}
        if ssl_tps:
            out["ssl_trustpoints"] = [
                {"interface": iface, "trustpoint": ssl_tps[iface]}
                for iface in sorted(ssl_tps)
            ]
        return (out if out else None), [], []
