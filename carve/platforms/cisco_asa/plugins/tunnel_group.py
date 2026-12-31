"""Tier-2 plugin for Cisco ASA tunnel-group configuration.

Manages remote-access and ipsec-l2l tunnel groups, including general-attributes,
webvpn-attributes, and ipsec-attributes with pre-shared-key masking and ASA
'*****' comparison. Protects built-in DefaultWEBVPNGroup / DefaultRAGroup /
DefaultL2LGroup from deletion.
"""

from __future__ import annotations

import re
from typing import Any

from carve.core.errors import CarveError
from carve.core.models import (
    REDACTED,
    Change,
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
from carve.core.references import (
    ExtractedReference,
    FieldReference,
    matches_ignore_pattern,
)
from carve.platforms.cisco_asa.plugins._common import (
    AsaTier2Plugin,
    is_asa_masked,
    secrets_match,
    unpack_authoritative,
    validate_authoritative_mapping,
)
from carve.transport.session import SessionProtocol

_TG_TYPE_RE = re.compile(r"^tunnel-group\s+(\S+)\s+type\s+(\S+)$")
_TG_BLOCK_RE = re.compile(
    r"^tunnel-group\s+(\S+)\s+(general-attributes|webvpn-attributes|ipsec-attributes)$"
)
_PSK_RE = re.compile(
    r"^((?:ikev1\s+|ikev2\s+(?:remote|local)-authentication\s+)?pre-shared-key)\s+(\S+)$"
)
_BUILTIN_TUNNELS = frozenset({"DefaultWEBVPNGroup", "DefaultRAGroup", "DefaultL2LGroup"})


def _norm(text: str) -> str:
    return " ".join(text.strip().split())


def _mask_psk_line(line: str) -> tuple[str, str | None, str | None]:
    """Return (masked_line, psk_prefix, secret_value) if line contains a PSK."""
    m = _PSK_RE.match(line)
    if not m:
        return line, None, None
    prefix, val = m.group(1), m.group(2)
    if is_asa_masked(val):
        return f"{prefix} {REDACTED}", prefix, val
    return f"{prefix} {REDACTED}", prefix, val


def parse_tunnel_groups(output: str) -> dict[str, dict[str, Any]]:
    """Parse 'show running-config tunnel-group' into a dict keyed by tunnel name."""
    groups: dict[str, dict[str, Any]] = {}
    current_name: str | None = None
    current_block: str | None = None

    for raw in (output or "").splitlines():
        if not raw.strip() or raw.strip() == "!":
            current_name = None
            current_block = None
            continue
        if not raw[0].isspace():
            current_name = None
            current_block = None
            line = _norm(raw)
            m_type = _TG_TYPE_RE.match(line)
            if m_type:
                name, ttype = m_type.group(1), m_type.group(2)
                tg = groups.setdefault(
                    name,
                    {
                        "name": name,
                        "type": ttype,
                        "general-attributes": [],
                        "webvpn-attributes": [],
                        "ipsec-attributes": [],
                    },
                )
                tg["type"] = ttype
                continue
            m_blk = _TG_BLOCK_RE.match(line)
            if m_blk:
                current_name, current_block = m_blk.group(1), m_blk.group(2)
                groups.setdefault(
                    current_name,
                    {
                        "name": current_name,
                        "type": "remote-access",
                        "general-attributes": [],
                        "webvpn-attributes": [],
                        "ipsec-attributes": [],
                    },
                )
        elif current_name is not None and current_block is not None:
            groups[current_name][current_block].append(_norm(raw))

    return groups


def _build_blocks(item: dict[str, Any]) -> dict[str, list[str]]:
    general: list[str] = []
    if item.get("address_pool"):
        general.append(f"address-pool {item['address_pool']}")
    if item.get("authentication_server_group"):
        general.append(f"authentication-server-group {item['authentication_server_group']}")
    if item.get("authorization_server_group"):
        general.append(f"authorization-server-group {item['authorization_server_group']}")
    if item.get("accounting_server_group"):
        general.append(f"accounting-server-group {item['accounting_server_group']}")
    if item.get("default_group_policy"):
        general.append(f"default-group-policy {item['default_group_policy']}")
    for extra in item.get("general_attributes") or []:
        general.append(_norm(extra))

    webvpn: list[str] = []
    for alias in item.get("group_aliases") or []:
        webvpn.append(f"group-alias {alias} enable")
    for url in item.get("group_urls") or []:
        webvpn.append(f"group-url {url} enable")
    for extra in item.get("webvpn_attributes") or []:
        webvpn.append(_norm(extra))

    ipsec: list[str] = []
    if item.get("ikev2_remote_psk"):
        ipsec.append(f"ikev2 remote-authentication pre-shared-key {item['ikev2_remote_psk']}")
    if item.get("ikev2_local_psk"):
        ipsec.append(f"ikev2 local-authentication pre-shared-key {item['ikev2_local_psk']}")
    if item.get("ikev1_psk"):
        ipsec.append(f"ikev1 pre-shared-key {item['ikev1_psk']}")
    elif item.get("pre_shared_key"):
        ipsec.append(f"ikev1 pre-shared-key {item['pre_shared_key']}")
    for extra in item.get("ipsec_attributes") or []:
        ipsec.append(_norm(extra))

    return {
        "general-attributes": general,
        "webvpn-attributes": webvpn,
        "ipsec-attributes": ipsec,
    }


def _block_lines_equal(want: list[str], live: list[str]) -> bool:
    """Compare attribute lists, treating ASA '*****' PSK lines as equal to desired."""
    want_psks: dict[str, str] = {}
    want_plain: set[str] = set()
    for line in want:
        _, prefix, val = _mask_psk_line(line)
        if prefix is not None and val is not None:
            want_psks[prefix] = val
        else:
            want_plain.add(line)

    live_psks: dict[str, str] = {}
    live_plain: set[str] = set()
    for line in live:
        _, prefix, val = _mask_psk_line(line)
        if prefix is not None and val is not None:
            live_psks[prefix] = val
        else:
            live_plain.add(line)

    if want_plain != live_plain:
        return False
    if set(want_psks) != set(live_psks):
        return False
    return all(secrets_match(want_psks[k], live_psks[k]) for k in want_psks)



class TunnelGroupDeviceState(dict[str, dict[str, Any]]):
    """Parsed live tunnel-group state carrying discovered running-config references."""

    def __init__(
        self,
        groups: dict[str, dict[str, Any]] | None = None,
        *,
        references: dict[str, list[tuple[str, str, str | None]]] | None = None,
    ) -> None:
        super().__init__(groups or {})
        self.references: dict[str, list[tuple[str, str, str | None]]] = references or {}


_CERT_GMAP_RE = re.compile(r"^certificate-group-map\s+(\S+)\s+(\d+)\s+(\S+)$")
_CRYPTO_PEER_RE = re.compile(r"^crypto\s+map\s+(\S+)\s+(\d+)\s+set\s+peer\s+(.+)$")


def find_tunnel_group_references(
    running_config: str,
    tg_names: set[str],
) -> dict[str, list[tuple[str, str, str | None]]]:
    """Scan ASA running-config for live references to tunnel-groups."""
    refs: dict[str, list[tuple[str, str, str | None]]] = {}
    if not running_config or not tg_names:
        return refs
    current_parent: str | None = None
    for raw in running_config.splitlines():
        if not raw or not raw.strip():
            continue
        stripped = raw.strip()
        if stripped.startswith("!"):
            current_parent = None
            continue
        if not raw[0].isspace():
            current_parent = stripped
            m_cp = _CRYPTO_PEER_RE.match(stripped)
            if m_cp:
                for peer in m_cp.group(3).split():
                    if peer in tg_names:
                        refs.setdefault(peer, []).append(
                            ("crypto-map", stripped, f"{m_cp.group(1)}:{m_cp.group(2)}")
                        )
            continue
        if current_parent == "webvpn":
            m_cg = _CERT_GMAP_RE.match(stripped)
            if m_cg and m_cg.group(3) in tg_names:
                refs.setdefault(m_cg.group(3), []).append(
                    ("webvpn", f"webvpn -> {stripped}", m_cg.group(1))
                )
    return refs


def _tg_ref_removed_in_plan(
    tg_name: str,
    kind: str,
    owner: str | None,
    context: PlanContext | None,
) -> bool:
    if context is None or not context.sections:
        return False
    active = context.active_sections
    if kind == "webvpn":
        if active is not None and "webvpn" not in active:
            return False
        wv = context.sections.get("webvpn")
        if not isinstance(wv, dict) or "certificate_group_maps" not in wv:
            return False
        return not any(
            isinstance(c, dict) and c.get("tunnel_group") == tg_name
            for c in (wv.get("certificate_group_maps") or [])
        )
    if kind == "crypto-map" and owner and ":" in owner:
        if active is not None and "crypto-map" not in active:
            return False
        cm = context.sections.get("crypto-map")
        if not isinstance(cm, dict):
            return False
        mname, seq_s = owner.split(":", 1)
        for item in cm.get("maps") or []:
            if not isinstance(item, dict) or item.get("state", "present") == "absent":
                continue
            if item.get("name") == mname and str(item.get("sequence")) == seq_s:
                if tg_name in (item.get("set_peer") or []):
                    return False
        return True
    return False

_TG_ACL_RE = re.compile(
    r"(?:\baccess-list\s+(\S+)\b|^(?:vpn-filter|split-tunnel-network-list|filter)\s+value\s+(\S+)$)"
)


def _extract_tunnel_group_acl_refs(desired: Any) -> list[ExtractedReference]:
    if not isinstance(desired, (list, dict)):
        return []
    items, _, _ = unpack_authoritative(desired, "groups")
    out: list[ExtractedReference] = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict) or item.get("state", "present") == "absent":
            continue
        tg_name = str(item.get("name") or f"[{idx}]")
        for fld in ("general_attributes", "webvpn_attributes", "ipsec_attributes"):
            for lidx, line in enumerate(item.get(fld) or []):
                if not isinstance(line, str):
                    continue
                m = _TG_ACL_RE.search(line.strip())
                if m:
                    acl = m.group(1) or m.group(2)
                    if acl:
                        out.append(
                            ExtractedReference(
                                value=acl,
                                item=tg_name,
                                field=fld,
                                path=f"[{idx}].{fld}[{lidx}]",
                            )
                        )
    return out


def _extract_tunnel_group_gp_refs(desired: Any) -> list[ExtractedReference]:
    if not isinstance(desired, (list, dict)):
        return []
    items, _, _ = unpack_authoritative(desired, "groups")
    out: list[ExtractedReference] = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict) or item.get("state", "present") == "absent":
            continue
        gp = item.get("default_group_policy")
        if isinstance(gp, str) and gp and gp not in ("DfltGrpPolicy",):
            out.append(
                ExtractedReference(
                    value=gp,
                    item=str(item.get("name") or f"[{idx}]"),
                    field="default_group_policy",
                    path=f"[{idx}].default_group_policy",
                )
            )
    return out


class TunnelGroupPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA tunnel-group configuration."""

    name = "tunnel-group"
    depends_on: tuple[str, ...] = ("group-policy", "aaa-server", "ip-local-pool")
    field_references = (
        FieldReference(target_section="access-list", extractor=_extract_tunnel_group_acl_refs),
        FieldReference(target_section="group-policy", extractor=_extract_tunnel_group_gp_refs),
    )

    def __init__(self) -> None:
        super().__init__()
        self._unmasked_commands: dict[str, list[str]] = {}

    def schema(self) -> dict[str, Any]:
        tg_item = {
                "type": "object",
                "additionalProperties": False,
                "required": ["name"],
                "properties": {
                    "name": {"type": "string", "minLength": 1},
                    "type": {"type": "string", "enum": ["remote-access", "ipsec-l2l"]},
                    "state": {"type": "string", "enum": ["present", "absent"]},
                    "address_pool": {"type": "string"},
                    "authentication_server_group": {"type": "string"},
                    "authorization_server_group": {"type": "string"},
                    "accounting_server_group": {"type": "string"},
                    "default_group_policy": {"type": "string"},
                    "group_aliases": {"type": "array", "items": {"type": "string"}},
                    "group_urls": {"type": "array", "items": {"type": "string"}},
                    "ikev2_remote_psk": {"type": "string"},
                    "ikev2_local_psk": {"type": "string"},
                    "ikev1_psk": {"type": "string"},
                    "pre_shared_key": {"type": "string"},
                    "general_attributes": {"type": "array", "items": {"type": "string"}},
                    "webvpn_attributes": {"type": "array", "items": {"type": "string"}},
                    "ipsec_attributes": {"type": "array", "items": {"type": "string"}},
                },
        }
        tg_array = {"type": "array", "items": tg_item}
        tg_mapping = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "prune_unmanaged": {"type": "boolean", "default": True},
                "ignore": {"type": "array", "items": {"type": "string", "minLength": 1}},
                "groups": tg_array,
            },
        }
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA tunnel-group section",
            "oneOf": [tg_array, tg_mapping],
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        if desired is None:
            return []
        items, _pfx, issues = validate_authoritative_mapping(self.name, desired, "groups")
        if items is None:
            return issues

        seen: set[str] = set()
        for idx, item in enumerate(items):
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
                        message=f"Duplicate tunnel-group {name!r}",
                    )
                )
            seen.add(name)
            if item.get("state", "present") == "absent" and name in _BUILTIN_TUNNELS:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}].name",
                        message=f"Cannot delete built-in tunnel-group {name!r}",
                    )
                )
        return issues

    def fetch(self, session: SessionProtocol) -> TunnelGroupDeviceState:
        output = session.send_command("show running-config tunnel-group")
        groups = parse_tunnel_groups(output)
        running = session.send_command("show running-config")
        refs = find_tunnel_group_references(running, set(groups))
        return TunnelGroupDeviceState(groups, references=refs)

    def plan(
        self,
        desired: Any,
        current: dict[str, dict[str, Any]],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        self._unmasked_commands.clear()
        items, prune_unmanaged, ignore_patterns = unpack_authoritative(desired, "groups")
        live_refs = current.references if isinstance(current, TunnelGroupDeviceState) else {}
        changes: list[Change] = []
        blocked: dict[str, list[str]] = {}
        declared_names: set[str] = set()

        for item in items:
            name = item["name"]
            declared_names.add(name)
            state = item.get("state", "present")
            live = current.get(name)

            if state == "absent":
                if live is None:
                    continue
                rem_refs = [
                    desc
                    for kind, desc, owner in live_refs.get(name, [])
                    if not _tg_ref_removed_in_plan(name, kind, owner, context)
                ]
                if rem_refs:
                    blocked[name] = rem_refs
                    continue
                cmds = [f"clear configure tunnel-group {name}"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"tunnel-group {name}",
                        commands=cmds,
                        before=[f"tunnel-group {name} type {live['type']}"],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="REMOVAL",
                                severity=RiskSeverity.HIGH,
                                message=f"Removing tunnel-group {name}",
                                section=self.name,
                                commands=cmds,
                            )
                        ],
                    )
                )
                continue

            ttype = item.get("type", "remote-access")
            want_blocks = _build_blocks(item)

            if live is None:
                raw_cmds: list[str] = [f"tunnel-group {name} type {ttype}"]
                masked_cmds: list[str] = [f"tunnel-group {name} type {ttype}"]
                for bname in ("general-attributes", "webvpn-attributes", "ipsec-attributes"):
                    lines = want_blocks[bname]
                    if not lines:
                        continue
                    raw_cmds.append(f"tunnel-group {name} {bname}")
                    masked_cmds.append(f"tunnel-group {name} {bname}")
                    for line in lines:
                        m_line, _, _ = _mask_psk_line(line)
                        raw_cmds.append(f" {line}")
                        masked_cmds.append(f" {m_line}")
                    raw_cmds.append("exit")
                    masked_cmds.append("exit")
                target = f"tunnel-group {name}"
                self._unmasked_commands[target] = raw_cmds
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=target,
                        commands=masked_cmds,
                        before=[],
                        after=masked_cmds,
                        phase="forward",
                    )
                )
                continue

            all_equal = live.get("type") == ttype and all(
                _block_lines_equal(want_blocks[b], live.get(b) or [])
                for b in ("general-attributes", "webvpn-attributes", "ipsec-attributes")
            )
            if all_equal:
                continue

            raw_cmds = []
            masked_cmds = []
            if live.get("type") != ttype:
                raw_cmds.append(f"tunnel-group {name} type {ttype}")
                masked_cmds.append(f"tunnel-group {name} type {ttype}")

            for bname in ("general-attributes", "webvpn-attributes", "ipsec-attributes"):
                wlines = want_blocks[bname]
                llines = live.get(bname) or []
                if _block_lines_equal(wlines, llines):
                    continue
                b_raw: list[str] = []
                b_masked: list[str] = []
                want_psk_prefixes = {
                    p for ln in wlines for _, p, _ in [_mask_psk_line(ln)] if p is not None
                }
                for old in llines:
                    _, p, _ = _mask_psk_line(old)
                    if p is not None:
                        if p not in want_psk_prefixes:
                            b_raw.append(f" no {p}")
                            b_masked.append(f" no {p}")
                    elif old not in wlines:
                        b_raw.append(f" no {old}")
                        b_masked.append(f" no {old}")

                live_psk_map = {
                    p: v
                    for ln in llines
                    for _, p, v in [_mask_psk_line(ln)]
                    if p is not None and v is not None
                }
                for new in wlines:
                    m_new, p, v = _mask_psk_line(new)
                    if p is not None:
                        if p not in live_psk_map or not secrets_match(v, live_psk_map[p]):
                            b_raw.append(f" {new}")
                            b_masked.append(f" {m_new}")
                    elif new not in llines:
                        b_raw.append(f" {new}")
                        b_masked.append(f" {m_new}")

                if b_raw:
                    raw_cmds.extend([f"tunnel-group {name} {bname}", *b_raw, "exit"])
                    masked_cmds.extend([f"tunnel-group {name} {bname}", *b_masked, "exit"])

            if raw_cmds:
                target = f"tunnel-group {name}"
                self._unmasked_commands[target] = raw_cmds
                changes.append(
                    self.make_change(
                        action=ChangeAction.UPDATE,
                        section=self.name,
                        target=target,
                        commands=masked_cmds,
                        before=[f"tunnel-group {name} type {live['type']}"],
                        after=[f"tunnel-group {name} type {ttype}"],
                        phase="forward",
                    )
                )

        if prune_unmanaged:
            for name in sorted(current):
                if name.startswith("_") or name in declared_names or name in _BUILTIN_TUNNELS:
                    continue
                if any(matches_ignore_pattern(name, pat) for pat in ignore_patterns):
                    continue
                live = current[name]
                rem_refs = [
                    desc
                    for kind, desc, owner in live_refs.get(name, [])
                    if not _tg_ref_removed_in_plan(name, kind, owner, context)
                ]
                if rem_refs:
                    blocked[name] = rem_refs
                    continue
                cmds = [f"clear configure tunnel-group {name}"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"tunnel-group {name}",
                        commands=cmds,
                        before=[f"tunnel-group {name} type {live['type']}"],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="REMOVAL",
                                severity=RiskSeverity.HIGH,
                                message=f"Removing undeclared tunnel-group {name}",
                                section=self.name,
                                commands=cmds,
                            )
                        ],
                    )
                )

        if blocked:
            lines = []
            for tg_name in sorted(blocked):
                refs_s = "\n".join(f"    - {r}" for r in blocked[tg_name])
                lines.append(f"  tunnel-group '{tg_name}' is still referenced by:\n{refs_s}")
            raise CarveError(
                "Refusing to delete tunnel-group(s) still referenced on the device:\n"
                + "\n".join(lines)
                + "\nRemove the referencing config in YAML, declare the tunnel-group, "
                "or opt out with 'prune_unmanaged: false' / 'ignore: [<name>]'."
            )

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        commands: list[str] = []
        for change in plan.changes:
            commands.extend(self._unmasked_commands.get(change.target, change.commands))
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
    ) -> tuple[list[dict[str, Any]] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict) or not current:
            return None, [], []
        items: list[dict[str, Any]] = []
        secrets: list[ImportedSecret] = []
        for idx, name in enumerate(sorted(current)):
            raw = current[name]
            if not isinstance(raw, dict):
                continue
            item: dict[str, Any] = {"name": name}
            if raw.get("type"):
                item["type"] = raw["type"]
            gen = list(raw.get("general-attributes") or [])
            if gen:
                item["general_attributes"] = gen
            wv = list(raw.get("webvpn-attributes") or [])
            if wv:
                item["webvpn_attributes"] = wv
            ipsec_plain: list[str] = []
            for line in raw.get("ipsec-attributes") or []:
                _, prefix, val = _mask_psk_line(line)
                if prefix is not None and val is not None:
                    lower = prefix.lower()
                    if "ikev2 remote-authentication" in lower:
                        field_name = "ikev2_remote_psk"
                    elif "ikev2 local-authentication" in lower:
                        field_name = "ikev2_local_psk"
                    elif "ikev1" in lower:
                        field_name = "ikev1_psk"
                    else:
                        field_name = "pre_shared_key"
                    placeholder = secret_placeholder(host, self.name, f"{name}_{field_name}", idx)
                    item[field_name] = placeholder
                    secrets.append(
                        ImportedSecret(
                            section=self.name,
                            path=f"[{idx}].{field_name}",
                            placeholder=placeholder,
                            env_var=secret_env_var(placeholder),
                        )
                    )
                else:
                    ipsec_plain.append(line)
            if ipsec_plain:
                item["ipsec_attributes"] = ipsec_plain
            items.append(item)
        return (items if items else None), secrets, []
