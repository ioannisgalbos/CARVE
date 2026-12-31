"""Tier-2 plugin for Cisco ASA site-to-site crypto maps and interface bindings.

Manages:
- Ordered crypto map sequence entries ('crypto map NAME SEQ match address / set peer /
  set ikev2 ipsec-proposal / set ikev1 transform-set / set pfs / set security-association
  lifetime ... / set reverse-route')
- Interface bindings ('crypto map NAME interface IF')

Safety & ordering:
- Sequence entries are emitted in deterministic (name, sequence) order.
- Interface bindings are applied AFTER map entries exist (forward phase) and
  removed BEFORE map entries are deleted (reverse phase).
- Removing or changing an interface binding drops EVERY IPsec tunnel on that
  interface and is flagged as a HIGH-severity risk (VPN_CRYPTO_MAP_UNBIND).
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
from carve.platforms.cisco_asa.plugins._common import (
    AsaTier2Plugin,
    is_valid_ipv4,
)
from carve.transport.session import SessionProtocol

_CM_MATCH_RE = re.compile(r"^crypto map\s+(\S+)\s+(\d+)\s+match address\s+(\S+)$")
_CM_PEER_RE = re.compile(r"^crypto map\s+(\S+)\s+(\d+)\s+set peer\s+(.+)$")
_CM_IKEV2_PROP_RE = re.compile(r"^crypto map\s+(\S+)\s+(\d+)\s+set ikev2 ipsec-proposal\s+(.+)$")
_CM_IKEV1_TS_RE = re.compile(r"^crypto map\s+(\S+)\s+(\d+)\s+set ikev1 transform-set\s+(.+)$")
_CM_PFS_RE = re.compile(r"^crypto map\s+(\S+)\s+(\d+)\s+set pfs(?:\s+(\S+))?$")
_CM_LT_SEC_RE = re.compile(
    r"^crypto map\s+(\S+)\s+(\d+)\s+set security-association lifetime seconds\s+(\d+)$"
)
_CM_LT_KB_RE = re.compile(
    r"^crypto map\s+(\S+)\s+(\d+)\s+set security-association lifetime kilobytes\s+(\d+)$"
)
_CM_REV_ROUTE_RE = re.compile(r"^crypto map\s+(\S+)\s+(\d+)\s+set reverse-route$")
_CM_IFACE_RE = re.compile(r"^crypto map\s+(\S+)\s+interface\s+(\S+)$")


def _new_entry(name: str, seq: int) -> dict[str, Any]:
    return {
        "name": name,
        "sequence": seq,
        "match_address": None,
        "set_peer": [],
        "ikev2_ipsec_proposal": [],
        "ikev1_transform_set": [],
        "pfs": None,
        "lifetime_seconds": None,
        "lifetime_kilobytes": None,
        "reverse_route": False,
    }


def parse_crypto_maps(output: str) -> dict[str, Any]:
    """Parse 'show running-config crypto map'."""
    entries: dict[tuple[str, int], dict[str, Any]] = {}
    interfaces: dict[str, str] = {}  # interface -> map_name

    for raw in (output or "").splitlines():
        line = " ".join(raw.strip().split())
        if not line or line.startswith("!"):
            continue

        m = _CM_IFACE_RE.match(line)
        if m:
            interfaces[m.group(2)] = m.group(1)
            continue

        m = _CM_MATCH_RE.match(line)
        if m:
            key = (m.group(1), int(m.group(2)))
            entries.setdefault(key, _new_entry(*key))["match_address"] = m.group(3)
            continue

        m = _CM_PEER_RE.match(line)
        if m:
            key = (m.group(1), int(m.group(2)))
            entries.setdefault(key, _new_entry(*key))["set_peer"] = m.group(3).split()
            continue

        m = _CM_IKEV2_PROP_RE.match(line)
        if m:
            key = (m.group(1), int(m.group(2)))
            entries.setdefault(key, _new_entry(*key))["ikev2_ipsec_proposal"] = m.group(3).split()
            continue

        m = _CM_IKEV1_TS_RE.match(line)
        if m:
            key = (m.group(1), int(m.group(2)))
            entries.setdefault(key, _new_entry(*key))["ikev1_transform_set"] = m.group(3).split()
            continue

        m = _CM_PFS_RE.match(line)
        if m:
            key = (m.group(1), int(m.group(2)))
            entries.setdefault(key, _new_entry(*key))["pfs"] = m.group(3) or "group2"
            continue

        m = _CM_LT_SEC_RE.match(line)
        if m:
            key = (m.group(1), int(m.group(2)))
            entries.setdefault(key, _new_entry(*key))["lifetime_seconds"] = int(m.group(3))
            continue

        m = _CM_LT_KB_RE.match(line)
        if m:
            key = (m.group(1), int(m.group(2)))
            entries.setdefault(key, _new_entry(*key))["lifetime_kilobytes"] = int(m.group(3))
            continue

        m = _CM_REV_ROUTE_RE.match(line)
        if m:
            key = (m.group(1), int(m.group(2)))
            entries.setdefault(key, _new_entry(*key))["reverse_route"] = True
            continue

    return {"maps": entries, "interfaces": interfaces}


def _norm_entry(item: dict[str, Any]) -> dict[str, Any]:
    peers = item.get("set_peer") or []
    if isinstance(peers, str):
        peers = [peers]
    pfs = item.get("pfs")
    if pfs is True:
        pfs = "group2"
    elif pfs is False:
        pfs = None
    return {
        "name": str(item["name"]),
        "sequence": int(item["sequence"]),
        "match_address": item.get("match_address"),
        "set_peer": [str(p) for p in peers],
        "ikev2_ipsec_proposal": [str(p) for p in (item.get("ikev2_ipsec_proposal") or [])],
        "ikev1_transform_set": [str(t) for t in (item.get("ikev1_transform_set") or [])],
        "pfs": str(pfs) if pfs else None,
        "lifetime_seconds": (
            int(item["lifetime_seconds"]) if item.get("lifetime_seconds") is not None else None
        ),
        "lifetime_kilobytes": (
            int(item["lifetime_kilobytes"]) if item.get("lifetime_kilobytes") is not None else None
        ),
        "reverse_route": bool(item.get("reverse_route", False)),
    }


def _render_entry(e: dict[str, Any]) -> list[str]:
    prefix = f"crypto map {e['name']} {e['sequence']}"
    cmds: list[str] = []
    if e.get("match_address"):
        cmds.append(f"{prefix} match address {e['match_address']}")
    if e.get("set_peer"):
        cmds.append(f"{prefix} set peer {' '.join(e['set_peer'])}")
    if e.get("ikev2_ipsec_proposal"):
        cmds.append(f"{prefix} set ikev2 ipsec-proposal {' '.join(e['ikev2_ipsec_proposal'])}")
    if e.get("ikev1_transform_set"):
        cmds.append(f"{prefix} set ikev1 transform-set {' '.join(e['ikev1_transform_set'])}")
    if e.get("pfs"):
        cmds.append(f"{prefix} set pfs {e['pfs']}")
    if e.get("lifetime_seconds") is not None:
        cmds.append(f"{prefix} set security-association lifetime seconds {e['lifetime_seconds']}")
    if e.get("lifetime_kilobytes") is not None:
        cmds.append(
            f"{prefix} set security-association lifetime kilobytes {e['lifetime_kilobytes']}"
        )
    if e.get("reverse_route"):
        cmds.append(f"{prefix} set reverse-route")
    return cmds


def _render_entry_diff(live: dict[str, Any], want: dict[str, Any]) -> list[str]:
    prefix = f"crypto map {want['name']} {want['sequence']}"
    cmds: list[str] = []

    if live.get("match_address") != want.get("match_address"):
        if live.get("match_address") and not want.get("match_address"):
            cmds.append(f"no {prefix} match address {live['match_address']}")
        elif want.get("match_address"):
            cmds.append(f"{prefix} match address {want['match_address']}")

    if live.get("set_peer") != want.get("set_peer"):
        if live.get("set_peer"):
            cmds.append(f"no {prefix} set peer {' '.join(live['set_peer'])}")
        if want.get("set_peer"):
            cmds.append(f"{prefix} set peer {' '.join(want['set_peer'])}")

    if live.get("ikev2_ipsec_proposal") != want.get("ikev2_ipsec_proposal"):
        if live.get("ikev2_ipsec_proposal"):
            cmds.append(
                f"no {prefix} set ikev2 ipsec-proposal {' '.join(live['ikev2_ipsec_proposal'])}"
            )
        if want.get("ikev2_ipsec_proposal"):
            cmds.append(
                f"{prefix} set ikev2 ipsec-proposal {' '.join(want['ikev2_ipsec_proposal'])}"
            )

    if live.get("ikev1_transform_set") != want.get("ikev1_transform_set"):
        if live.get("ikev1_transform_set"):
            cmds.append(
                f"no {prefix} set ikev1 transform-set {' '.join(live['ikev1_transform_set'])}"
            )
        if want.get("ikev1_transform_set"):
            cmds.append(f"{prefix} set ikev1 transform-set {' '.join(want['ikev1_transform_set'])}")

    if live.get("pfs") != want.get("pfs"):
        if want.get("pfs"):
            cmds.append(f"{prefix} set pfs {want['pfs']}")
        elif live.get("pfs"):
            cmds.append(f"no {prefix} set pfs")

    if live.get("lifetime_seconds") != want.get("lifetime_seconds"):
        if want.get("lifetime_seconds") is not None:
            cmds.append(
                f"{prefix} set security-association lifetime seconds {want['lifetime_seconds']}"
            )
        elif live.get("lifetime_seconds") is not None:
            cmds.append(f"no {prefix} set security-association lifetime seconds")

    if live.get("lifetime_kilobytes") != want.get("lifetime_kilobytes"):
        if want.get("lifetime_kilobytes") is not None:
            cmds.append(
                f"{prefix} set security-association lifetime kilobytes {want['lifetime_kilobytes']}"
            )
        elif live.get("lifetime_kilobytes") is not None:
            cmds.append(f"no {prefix} set security-association lifetime kilobytes")

    if bool(live.get("reverse_route")) != bool(want.get("reverse_route")):
        if want.get("reverse_route"):
            cmds.append(f"{prefix} set reverse-route")
        else:
            cmds.append(f"no {prefix} set reverse-route")

    return cmds


def _extract_crypto_map_acl_refs(desired: Any) -> list[ExtractedReference]:
    if not isinstance(desired, dict):
        return []
    out: list[ExtractedReference] = []
    for idx, item in enumerate(desired.get("maps") or []):
        if not isinstance(item, dict) or item.get("state", "present") == "absent":
            continue
        acl = item.get("match_address")
        if isinstance(acl, str) and acl:
            out.append(
                ExtractedReference(
                    value=acl,
                    item=f"{item.get('name', '?')} seq {item.get('sequence', '?')}",
                    field="match_address",
                    path=f"maps[{idx}].match_address",
                )
            )
    return out


class CryptoMapPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA site-to-site crypto maps and interface bindings."""

    name = "crypto-map"
    depends_on: tuple[str, ...] = (
        "interface",
        "access-list",
        "crypto-ipsec",
        "crypto-ikev1",
        "crypto-ikev2",
        "tunnel-group",
    )
    field_references = (
        FieldReference(target_section="access-list", extractor=_extract_crypto_map_acl_refs),
    )

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA crypto-map section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "maps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name", "sequence"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "sequence": {"type": "integer", "minimum": 1, "maximum": 65535},
                            "match_address": {"type": "string", "minLength": 1},
                            "set_peer": {
                                "type": "array",
                                "items": {"type": "string", "minLength": 1},
                            },
                            "ikev2_ipsec_proposal": {
                                "type": "array",
                                "items": {"type": "string", "minLength": 1},
                            },
                            "ikev1_transform_set": {
                                "type": "array",
                                "items": {"type": "string", "minLength": 1},
                            },
                            "pfs": {
                                "type": ["string", "boolean", "null"],
                            },
                            "lifetime_seconds": {
                                "type": ["integer", "null"],
                                "minimum": 120,
                                "maximum": 2147483647,
                            },
                            "lifetime_kilobytes": {
                                "type": ["integer", "null"],
                                "minimum": 10,
                                "maximum": 2147483647,
                            },
                            "reverse_route": {"type": "boolean"},
                            "state": {"type": "string", "enum": ["present", "absent"]},
                        },
                    },
                },
                "interfaces": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["map", "interface"],
                        "properties": {
                            "map": {"type": "string", "minLength": 1},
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
            return [ValidationIssue(section=self.name, message="crypto-map must be a mapping")]

        seen_entries: set[tuple[str, int]] = set()
        for idx, item in enumerate(desired.get("maps") or []):
            if not isinstance(item, dict):
                issues.append(
                    ValidationIssue(
                        section=self.name, path=f"maps[{idx}]", message="must be a mapping"
                    )
                )
                continue
            name = item.get("name", "")
            seq = item.get("sequence")
            if not isinstance(seq, int) or isinstance(seq, bool) or not (1 <= seq <= 65535):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"maps[{idx}].sequence",
                        message="sequence must be an integer between 1 and 65535",
                    )
                )
                continue
            key = (name, seq)
            if key in seen_entries:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"maps[{idx}]",
                        message=f"Duplicate crypto map entry {name!r} sequence {seq}",
                    )
                )
            seen_entries.add(key)
            for pidx, peer in enumerate(item.get("set_peer") or []):
                if not is_valid_ipv4(peer):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"maps[{idx}].set_peer[{pidx}]",
                            message=f"Invalid IPv4 peer address {peer!r}",
                        )
                    )

        seen_ifs: set[str] = set()
        for idx, binding in enumerate(desired.get("interfaces") or []):
            if not isinstance(binding, dict):
                issues.append(
                    ValidationIssue(
                        section=self.name, path=f"interfaces[{idx}]", message="must be a mapping"
                    )
                )
                continue
            iface = binding.get("interface", "")
            if iface in seen_ifs:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"interfaces[{idx}].interface",
                        message=f"Duplicate crypto map interface binding on {iface!r}",
                    )
                )
            seen_ifs.add(iface)
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        return parse_crypto_maps(session.send_command("show running-config all crypto map"))

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        changes: list[Change] = []
        live_maps: dict[tuple[str, int], dict[str, Any]] = current.get("maps") or {}
        live_ifs: dict[str, str] = current.get("interfaces") or {}

        # 1. Crypto map entries (sorted by name, sequence)
        want_maps: dict[tuple[str, int], dict[str, Any]] = {}
        absent_maps: set[tuple[str, int]] = set()
        for item in desired.get("maps") or []:
            key = (str(item["name"]), int(item["sequence"]))
            if item.get("state") == "absent":
                absent_maps.add(key)
            else:
                want_maps[key] = _norm_entry(item)

        for key in sorted(want_maps):
            we = want_maps[key]
            le = live_maps.get(key)
            target = f"crypto map {key[0]} {key[1]}"
            if le is None:
                cmds = _render_entry(we)
                if cmds:
                    changes.append(
                        self.make_change(
                            action=ChangeAction.ADD,
                            section=self.name,
                            target=target,
                            commands=cmds,
                            before=[],
                            after=cmds,
                            phase="forward",
                        )
                    )
            elif le != we:
                cmds = _render_entry_diff(le, we)
                if cmds:
                    changes.append(
                        self.make_change(
                            action=ChangeAction.UPDATE,
                            section=self.name,
                            target=target,
                            commands=cmds,
                            before=_render_entry(le),
                            after=_render_entry(we),
                            phase="forward",
                        )
                    )

        # 2. Interface bindings — forward adds/updates AFTER map entries exist
        want_ifs: dict[str, str] = {}
        absent_ifs: set[str] = set()
        if "interfaces" in desired:
            for b in desired.get("interfaces") or []:
                iface = str(b["interface"])
                if b.get("state") == "absent":
                    absent_ifs.add(iface)
                else:
                    want_ifs[iface] = str(b["map"])

            for iface in sorted(want_ifs):
                wmap = want_ifs[iface]
                lmap = live_ifs.get(iface)
                if lmap is None:
                    cmd = f"crypto map {wmap} interface {iface}"
                    changes.append(
                        self.make_change(
                            action=ChangeAction.ADD,
                            section=self.name,
                            target=f"crypto map interface {iface}",
                            commands=[cmd],
                            before=[],
                            after=[cmd],
                            phase="forward",
                        )
                    )
                elif lmap != wmap:
                    cmds = [
                        f"no crypto map {lmap} interface {iface}",
                        f"crypto map {wmap} interface {iface}",
                    ]
                    changes.append(
                        self.make_change(
                            action=ChangeAction.UPDATE,
                            section=self.name,
                            target=f"crypto map interface {iface}",
                            commands=cmds,
                            before=[f"crypto map {lmap} interface {iface}"],
                            after=[f"crypto map {wmap} interface {iface}"],
                            phase="forward",
                            risks=[
                                RiskFlag(
                                    code="VPN_CRYPTO_MAP_UNBIND",
                                    severity=RiskSeverity.HIGH,
                                    message=(
                                        f"Rebinding crypto map on interface {iface} "
                                        f"({lmap} -> {wmap}) drops active IPsec tunnels on {iface}"
                                    ),
                                    section=self.name,
                                    commands=cmds,
                                )
                            ],
                        )
                    )

            # Interface unbinds (reverse phase — emitted BEFORE deleting map entries)
            del_ifs = (set(live_ifs) - set(want_ifs)) | (absent_ifs & set(live_ifs))
            for iface in sorted(del_ifs):
                lmap = live_ifs[iface]
                cmd = f"no crypto map {lmap} interface {iface}"
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"crypto map interface {iface}",
                        commands=[cmd],
                        before=[f"crypto map {lmap} interface {iface}"],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="VPN_CRYPTO_MAP_UNBIND",
                                severity=RiskSeverity.HIGH,
                                message=(
                                    f"Removing crypto map {lmap} from interface {iface} "
                                    f"drops every IPsec tunnel on {iface}"
                                ),
                                section=self.name,
                                commands=[cmd],
                            )
                        ],
                    )
                )

        # 3. Map entry deletions (reverse phase, highest sequence first)
        if "maps" in desired:
            del_maps = (set(live_maps) - set(want_maps)) | (absent_maps & set(live_maps))
            for key in sorted(del_maps, reverse=True):
                le = live_maps[key]
                cmds = [f"no {ln}" for ln in reversed(_render_entry(le))]
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"crypto map {key[0]} {key[1]}",
                        commands=cmds,
                        before=_render_entry(le),
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="VPN_CRYPTO_MAP_DELETE",
                                severity=RiskSeverity.HIGH,
                                message=(
                                    f"Deleting crypto map {key[0]} sequence {key[1]} "
                                    "drops its IPsec tunnel"
                                ),
                                section=self.name,
                                commands=cmds,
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
        maps = current.get("maps") or {}
        ifs = current.get("interfaces") or {}
        if not maps and not ifs:
            return None, [], []

        out: dict[str, Any] = {}
        if maps:
            exported_maps: list[dict[str, Any]] = []
            for key in sorted(maps):
                e = maps[key]
                rec: dict[str, Any] = {"name": e["name"], "sequence": e["sequence"]}
                if e.get("match_address"):
                    rec["match_address"] = e["match_address"]
                if e.get("set_peer"):
                    rec["set_peer"] = list(e["set_peer"])
                if e.get("ikev2_ipsec_proposal"):
                    rec["ikev2_ipsec_proposal"] = list(e["ikev2_ipsec_proposal"])
                if e.get("ikev1_transform_set"):
                    rec["ikev1_transform_set"] = list(e["ikev1_transform_set"])
                if e.get("pfs"):
                    rec["pfs"] = e["pfs"]
                if e.get("lifetime_seconds") is not None:
                    rec["lifetime_seconds"] = e["lifetime_seconds"]
                if e.get("lifetime_kilobytes") is not None:
                    rec["lifetime_kilobytes"] = e["lifetime_kilobytes"]
                if e.get("reverse_route"):
                    rec["reverse_route"] = True
                exported_maps.append(rec)
            out["maps"] = exported_maps
        if ifs:
            out["interfaces"] = [{"map": ifs[iface], "interface": iface} for iface in sorted(ifs)]
        return out, [], []
