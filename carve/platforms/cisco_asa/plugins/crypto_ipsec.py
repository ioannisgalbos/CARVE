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
_PROFILE_RE = re.compile(r"^crypto ipsec profile\s+(\S+)$")
_PROF_LT_SEC_RE = re.compile(r"^set security-association lifetime seconds\s+(\d+)$")
_PROF_LT_KB_RE = re.compile(r"^set security-association lifetime kilobytes\s+(\d+)$")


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

    profiles: dict[str, dict[str, Any]] = {}
    for header, children in parse_indented_blocks(output, "crypto ipsec profile "):
        m = _PROFILE_RE.match(header)
        if not m:
            continue
        name = m.group(1)
        prof: dict[str, Any] = {
            "name": name,
            "ikev1_transform_set": [],
            "ikev2_ipsec_proposal": [],
            "pfs": None,
            "lifetime_seconds": None,
            "lifetime_kilobytes": None,
            "trustpoint": None,
            "reverse_route": False,
            "responder_only": False,
        }
        for line in children:
            if line.startswith("set ikev1 transform-set "):
                prof["ikev1_transform_set"] = line[len("set ikev1 transform-set "):].split()
            elif line.startswith("set ikev2 ipsec-proposal "):
                prof["ikev2_ipsec_proposal"] = line[len("set ikev2 ipsec-proposal "):].split()
            elif line.startswith("set pfs "):
                prof["pfs"] = line[len("set pfs "):].strip()
            elif m_sec := _PROF_LT_SEC_RE.match(line):
                prof["lifetime_seconds"] = int(m_sec.group(1))
            elif m_kb := _PROF_LT_KB_RE.match(line):
                prof["lifetime_kilobytes"] = int(m_kb.group(1))
            elif line.startswith("set trustpoint "):
                prof["trustpoint"] = line[len("set trustpoint "):].strip()
            elif line == "set reverse-route":
                prof["reverse_route"] = True
            elif line == "responder-only":
                prof["responder_only"] = True
        profiles[name] = prof

    return {
        "ikev1_transform_sets": tsets,
        "ikev2_proposals": proposals,
        "profiles": profiles,
    }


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


def _norm_profile(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": str(item["name"]),
        "ikev1_transform_set": list(item.get("ikev1_transform_set") or []),
        "ikev2_ipsec_proposal": list(item.get("ikev2_ipsec_proposal") or []),
        "pfs": item.get("pfs") or None,
        "lifetime_seconds": (
            int(item["lifetime_seconds"]) if item.get("lifetime_seconds") is not None else None
        ),
        "lifetime_kilobytes": (
            int(item["lifetime_kilobytes"]) if item.get("lifetime_kilobytes") is not None else None
        ),
        "trustpoint": item.get("trustpoint") or None,
        "reverse_route": bool(item.get("reverse_route", False)),
        "responder_only": bool(item.get("responder_only", False)),
    }


def _render_profile_add(p: dict[str, Any]) -> list[str]:
    cmds = [f"crypto ipsec profile {p['name']}"]
    if p["ikev1_transform_set"]:
        cmds.append(f" set ikev1 transform-set {' '.join(p['ikev1_transform_set'])}")
    if p["ikev2_ipsec_proposal"]:
        cmds.append(f" set ikev2 ipsec-proposal {' '.join(p['ikev2_ipsec_proposal'])}")
    if p["pfs"]:
        cmds.append(f" set pfs {p['pfs']}")
    if p["lifetime_seconds"] is not None:
        cmds.append(f" set security-association lifetime seconds {p['lifetime_seconds']}")
    if p["lifetime_kilobytes"] is not None:
        cmds.append(f" set security-association lifetime kilobytes {p['lifetime_kilobytes']}")
    if p["trustpoint"]:
        cmds.append(f" set trustpoint {p['trustpoint']}")
    if p["reverse_route"]:
        cmds.append(" set reverse-route")
    if p["responder_only"]:
        cmds.append(" responder-only")
    cmds.append("exit")
    return cmds


def _render_profile_update(live: dict[str, Any], want: dict[str, Any]) -> list[str]:
    body: list[str] = []
    if live["ikev1_transform_set"] != want["ikev1_transform_set"]:
        if want["ikev1_transform_set"]:
            body.append(f" set ikev1 transform-set {' '.join(want['ikev1_transform_set'])}")
        else:
            body.append(" no set ikev1 transform-set")
    if live["ikev2_ipsec_proposal"] != want["ikev2_ipsec_proposal"]:
        if want["ikev2_ipsec_proposal"]:
            body.append(f" set ikev2 ipsec-proposal {' '.join(want['ikev2_ipsec_proposal'])}")
        else:
            body.append(" no set ikev2 ipsec-proposal")
    if live["pfs"] != want["pfs"]:
        if want["pfs"]:
            body.append(f" set pfs {want['pfs']}")
        else:
            body.append(" no set pfs")
    if live["lifetime_seconds"] != want["lifetime_seconds"]:
        if want["lifetime_seconds"] is not None:
            body.append(f" set security-association lifetime seconds {want['lifetime_seconds']}")
        else:
            body.append(" no set security-association lifetime seconds")
    if live["lifetime_kilobytes"] != want["lifetime_kilobytes"]:
        if want["lifetime_kilobytes"] is not None:
            kb = want["lifetime_kilobytes"]
            body.append(f" set security-association lifetime kilobytes {kb}")
        else:
            body.append(" no set security-association lifetime kilobytes")
    if live["trustpoint"] != want["trustpoint"]:
        if want["trustpoint"]:
            body.append(f" set trustpoint {want['trustpoint']}")
        else:
            body.append(" no set trustpoint")
    if live["reverse_route"] != want["reverse_route"]:
        body.append(" set reverse-route" if want["reverse_route"] else " no set reverse-route")
    if live["responder_only"] != want["responder_only"]:
        body.append(" responder-only" if want["responder_only"] else " no responder-only")
    if not body:
        return []
    return [f"crypto ipsec profile {want['name']}", *body, "exit"]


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
                "profiles": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "ikev1_transform_set": {
                                "type": "array",
                                "items": {"type": "string", "minLength": 1},
                            },
                            "ikev2_ipsec_proposal": {
                                "type": "array",
                                "items": {"type": "string", "minLength": 1},
                            },
                            "pfs": {"type": "string", "minLength": 1},
                            "lifetime_seconds": {
                                "type": "integer",
                                "minimum": 120,
                                "maximum": 2147483647,
                            },
                            "lifetime_kilobytes": {
                                "type": "integer",
                                "minimum": 10,
                                "maximum": 2147483647,
                            },
                            "trustpoint": {"type": "string", "minLength": 1},
                            "reverse_route": {"type": "boolean"},
                            "responder_only": {"type": "boolean"},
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

        seen_prof: set[str] = set()
        for idx, prof in enumerate(desired.get("profiles") or []):
            if not isinstance(prof, dict):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"profiles[{idx}]",
                        message="must be a mapping",
                    )
                )
                continue
            name = prof.get("name", "")
            if name in seen_prof:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"profiles[{idx}].name",
                        message=f"Duplicate IPsec profile {name!r}",
                    )
                )
            seen_prof.add(name)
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
        live_profs: dict[str, dict[str, Any]] = current.get("profiles") or {}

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

        # IPsec profiles (for VTI)
        if "profiles" in desired:
            want_profs: dict[str, dict[str, Any]] = {}
            absent_profs: set[str] = set()
            for item in desired.get("profiles") or []:
                name = item["name"]
                if item.get("state") == "absent":
                    absent_profs.add(name)
                else:
                    want_profs[name] = _norm_profile(item)

            for name in sorted(want_profs):
                wprof = want_profs[name]
                lprof = live_profs.get(name)
                if lprof is None:
                    cmds = _render_profile_add(wprof)
                    changes.append(
                        self.make_change(
                            action=ChangeAction.ADD,
                            section=self.name,
                            target=f"crypto ipsec profile {name}",
                            commands=cmds,
                            before=[],
                            after=cmds,
                            phase="forward",
                        )
                    )
                elif lprof != wprof:
                    cmds = _render_profile_update(lprof, wprof)
                    if cmds:
                        changes.append(
                            self.make_change(
                                action=ChangeAction.UPDATE,
                                section=self.name,
                                target=f"crypto ipsec profile {name}",
                                commands=cmds,
                                before=_render_profile_add(lprof),
                                after=_render_profile_add(wprof),
                                phase="forward",
                            )
                        )

            del_profs = (set(live_profs) - set(want_profs)) | (absent_profs & set(live_profs))
            for name in sorted(del_profs):
                cmd = f"no crypto ipsec profile {name}"
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"crypto ipsec profile {name}",
                        commands=[cmd],
                        before=_render_profile_add(live_profs[name]),
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="VPN_CHANGE",
                                severity=RiskSeverity.HIGH,
                                message=(
                                    f"Removing IPsec profile '{name}' drops VTI "
                                    "tunnels protected by it"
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
        tsets = current.get("ikev1_transform_sets") or {}
        props = current.get("ikev2_proposals") or {}
        profs = current.get("profiles") or {}
        if not tsets and not props and not profs:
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
        if profs:
            prof_list = []
            for name in sorted(profs):
                p = profs[name]
                rec: dict[str, Any] = {"name": p["name"]}
                if p.get("ikev1_transform_set"):
                    rec["ikev1_transform_set"] = list(p["ikev1_transform_set"])
                if p.get("ikev2_ipsec_proposal"):
                    rec["ikev2_ipsec_proposal"] = list(p["ikev2_ipsec_proposal"])
                if p.get("pfs"):
                    rec["pfs"] = p["pfs"]
                if p.get("lifetime_seconds") is not None:
                    rec["lifetime_seconds"] = p["lifetime_seconds"]
                if p.get("lifetime_kilobytes") is not None:
                    rec["lifetime_kilobytes"] = p["lifetime_kilobytes"]
                if p.get("trustpoint"):
                    rec["trustpoint"] = p["trustpoint"]
                if p.get("reverse_route"):
                    rec["reverse_route"] = True
                if p.get("responder_only"):
                    rec["responder_only"] = True
                prof_list.append(rec)
            out["profiles"] = prof_list
        return out, [], []
