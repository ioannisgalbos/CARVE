"""Tier-2 plugins for Cisco ASA access-list and access-group configuration.

Implements two specialized plugins:
- AccessListPlugin ('access-list'):
  - Authoritative by default: when the 'access-list' section is present in the
    effective config, any ACL on the device that is not declared in YAML (including
    manually added ACLs) is planned for removal with 'clear configure access-list <name>'.
  - Supports an explicit opt-out mapping form with 'prune_unmanaged: false' and/or
    an 'ignore' list of exact ACL names or regex patterns for brownfield adoption.
  - Device-side reference safety: before deleting an ACL, scans the live running
    config for references (access-group, nat, crypto map, class-map, route-map,
    group-policy, DAP, webvpn, capture, aaa, distribute-list, etc.) and fails the
    plan unless every live reference is removed in the same plan (ordered before
    ACL deletion by the two-phase DAG).
  - Ordered firewall mode (default): preserves exact 1-based ACE ordering using
    'access-list <name> line <N> ...' without issuing 'clear configure access-list'
    on active ACLs.
  - Unordered VPN-filter / split-tunnel mode: set-based reconciliation where order
    does not matter.
  - Supports both canonical ASA ACE strings and structured ACE mappings.
- AccessGroupPlugin ('access-group'):
  - Manages 'access-group <acl> in|out interface <nameif>' and
    'access-group <acl> global' bindings.
  - Depends on both 'access-list' and 'interface' so bindings are added after ACLs
    exist (Phase 1) and removed before ACLs are deleted (Phase 2).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from carve.core.errors import CarveError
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
from carve.core.references import (
    ExtractedReference,
    FieldReference,
    matches_ignore_pattern,
)
from carve.platforms.cisco_asa.plugins._common import (
    AsaTier2Plugin,
    unpack_authoritative,
    validate_authoritative_mapping,
)
from carve.transport.session import SessionProtocol

_ACL_LINE_RE = re.compile(r"^access-list\s+(\S+)\s+(.+)$")
_ACL_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_ACCESS_GROUP_IF_RE = re.compile(r"^access-group\s+(\S+)\s+(in|out)\s+interface\s+(\S+)$")
_ACCESS_GROUP_GLOBAL_RE = re.compile(r"^access-group\s+(\S+)\s+global$")
_CRYPTO_MAP_MATCH_RE = re.compile(r"^crypto\s+map\s+(\S+)\s+(\d+)\s+match\s+address\s+(\S+)$")
_CLASS_MAP_HEADER_RE = re.compile(r"^class-map(?:\s+type\s+inspect\s+\S+)?\s+(\S+)$")
_MATCH_ACL_RE = re.compile(r"^match\s+access-list\s+(\S+)$")
_ROUTE_MAP_HEADER_RE = re.compile(r"^route-map\s+(\S+)\s+(permit|deny)\s+(\d+)$")
_MATCH_IP_ADDR_RE = re.compile(r"^match\s+ipv?6?\s+address\s+(?!prefix-list\b)(.+)$")
_GP_HEADER_RE = re.compile(r"^group-policy\s+(\S+)\s+attributes$")
_VPN_FILTER_RE = re.compile(r"^vpn-filter\s+value\s+(\S+)$")
_SPLIT_TUNNEL_RE = re.compile(r"^split-tunnel-network-list\s+value\s+(\S+)$")
_WEBVPN_FILTER_RE = re.compile(r"^filter\s+value\s+(\S+)$")
_DAP_HEADER_RE = re.compile(r"^dynamic-access-policy-record\s+(\S+)$")
_DAP_NET_ACL_RE = re.compile(r"^network-acl\s+(\S+)$")
_CAPTURE_ACL_RE = re.compile(r"^capture\s+\S+.*\baccess-list\s+(\S+)\b")
_NAT_ACL_RE = re.compile(r"^nat\b.*\baccess-list\s+(\S+)\b")
_AAA_MATCH_RE = re.compile(
    r"^aaa\s+(?:authentication|authorization|accounting)\s+match\s+(\S+)\b"
)
_ROUTER_HEADER_RE = re.compile(r"^router\s+(ospf|bgp|eigrp|rip)\b")
_DISTRIBUTE_LIST_RE = re.compile(r"^distribute-list\s+(\S+)\b")
_GENERIC_ACL_TOKEN_RE = re.compile(r"\baccess-list\s+(\S+)\b")
_REGEX_META_CHARS = frozenset("^$*+?[](){}|\\")


@dataclass(frozen=True)
class AclReference:
    """A live reference to an ASA access-list discovered in running-config."""

    acl_name: str
    kind: str
    line: str
    parent: str | None = None
    section: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def describe(self) -> str:
        if self.parent:
            return f"[{self.kind}] {self.parent} -> {self.line}"
        return f"[{self.kind}] {self.line}"


class AclDeviceState(dict[str, list[str]]):
    """Parsed live access-list state carrying discovered running-config references.

    Subclasses dict[str, list[str]] for full backwards compatibility with
    callers and tests that treat fetch() output as {acl_name: [ace, ...]}.
    """

    def __init__(
        self,
        acls: Mapping[str, list[str]] | None = None,
        *,
        references: dict[str, list[AclReference]] | None = None,
        running_config: str = "",
    ) -> None:
        super().__init__(acls or {})
        self.references: dict[str, list[AclReference]] = references or {}
        self.running_config: str = running_config


def find_acl_references(
    running_config: str,
    acl_names: Iterable[str],
) -> dict[str, list[AclReference]]:
    """Scan an ASA running-config for all live references to acl_names."""
    target_acls = set(acl_names)
    refs: dict[str, list[AclReference]] = {}
    if not running_config or not target_acls:
        return refs

    def add(ref: AclReference) -> None:
        if ref.acl_name in target_acls:
            refs.setdefault(ref.acl_name, []).append(ref)

    current_parent: str | None = None
    in_gp_webvpn = False

    for raw in running_config.splitlines():
        if not raw or not raw.strip():
            continue
        stripped = raw.strip()
        if stripped.startswith("!") or stripped.startswith(":"):
            if stripped == "!":
                current_parent = None
                in_gp_webvpn = False
            continue

        indented = raw[0].isspace()
        if not indented:
            current_parent = stripped
            in_gp_webvpn = False

            if stripped.startswith("access-list "):
                continue

            m_ag_if = _ACCESS_GROUP_IF_RE.match(stripped)
            if m_ag_if:
                add(
                    AclReference(
                        acl_name=m_ag_if.group(1),
                        kind="access-group",
                        line=stripped,
                        section="access-group",
                        detail={
                            "global": False,
                            "direction": m_ag_if.group(2),
                            "interface": m_ag_if.group(3),
                        },
                    )
                )
                continue

            m_ag_gl = _ACCESS_GROUP_GLOBAL_RE.match(stripped)
            if m_ag_gl:
                add(
                    AclReference(
                        acl_name=m_ag_gl.group(1),
                        kind="access-group",
                        line=stripped,
                        section="access-group",
                        detail={"global": True, "direction": None, "interface": None},
                    )
                )
                continue

            m_cm = _CRYPTO_MAP_MATCH_RE.match(stripped)
            if m_cm:
                add(
                    AclReference(
                        acl_name=m_cm.group(3),
                        kind="crypto-map",
                        line=stripped,
                        section="crypto-map",
                        detail={"map": m_cm.group(1), "sequence": int(m_cm.group(2))},
                    )
                )
                continue

            m_cap = _CAPTURE_ACL_RE.match(stripped)
            if m_cap:
                add(
                    AclReference(
                        acl_name=m_cap.group(1),
                        kind="capture",
                        line=stripped,
                        section=None,
                    )
                )
                continue

            m_nat = _NAT_ACL_RE.match(stripped)
            if m_nat:
                add(
                    AclReference(
                        acl_name=m_nat.group(1),
                        kind="nat",
                        line=stripped,
                        section="nat",
                    )
                )
                continue

            m_aaa = _AAA_MATCH_RE.match(stripped)
            if m_aaa:
                add(
                    AclReference(
                        acl_name=m_aaa.group(1),
                        kind="aaa",
                        line=stripped,
                        section="aaa",
                    )
                )
                continue

            for m_gen in _GENERIC_ACL_TOKEN_RE.finditer(stripped):
                add(
                    AclReference(
                        acl_name=m_gen.group(1),
                        kind="other",
                        line=stripped,
                        section=None,
                    )
                )
            continue

        parent = current_parent or ""

        if parent.startswith("class-map "):
            m_cl = _CLASS_MAP_HEADER_RE.match(parent)
            m_ma = _MATCH_ACL_RE.match(stripped)
            if m_cl and m_ma:
                add(
                    AclReference(
                        acl_name=m_ma.group(1),
                        kind="class-map",
                        line=stripped,
                        parent=parent,
                        section="class-map",
                        detail={"name": m_cl.group(1)},
                    )
                )
                continue

        if parent.startswith("route-map "):
            m_rm = _ROUTE_MAP_HEADER_RE.match(parent)
            m_mi = _MATCH_IP_ADDR_RE.match(stripped)
            if m_rm and m_mi:
                for tok in m_mi.group(1).split():
                    add(
                        AclReference(
                            acl_name=tok,
                            kind="route-map",
                            line=stripped,
                            parent=parent,
                            section="route-map",
                            detail={"name": m_rm.group(1), "sequence": int(m_rm.group(3))},
                        )
                    )
                continue

        if parent.startswith("group-policy "):
            m_gp = _GP_HEADER_RE.match(parent)
            if m_gp:
                gp_name = m_gp.group(1)
                if stripped == "webvpn":
                    in_gp_webvpn = True
                    continue
                if not raw.startswith("  ") and stripped != "webvpn":
                    in_gp_webvpn = False
                m_vf = _VPN_FILTER_RE.match(stripped)
                if m_vf:
                    add(
                        AclReference(
                            acl_name=m_vf.group(1),
                            kind="group-policy",
                            line=stripped,
                            parent=parent,
                            section="group-policy",
                            detail={"name": gp_name, "attr": "vpn_filter"},
                        )
                    )
                    continue
                m_st = _SPLIT_TUNNEL_RE.match(stripped)
                if m_st:
                    add(
                        AclReference(
                            acl_name=m_st.group(1),
                            kind="group-policy",
                            line=stripped,
                            parent=parent,
                            section="group-policy",
                            detail={"name": gp_name, "attr": "split_tunnel_network_list"},
                        )
                    )
                    continue
                m_wf = _WEBVPN_FILTER_RE.match(stripped)
                if m_wf and in_gp_webvpn:
                    add(
                        AclReference(
                            acl_name=m_wf.group(1),
                            kind="webvpn",
                            line=stripped,
                            parent=parent,
                            section="group-policy",
                            detail={"name": gp_name, "attr": "webvpn_filter"},
                        )
                    )
                    continue

        if parent == "webvpn":
            m_wf = _WEBVPN_FILTER_RE.match(stripped)
            if m_wf:
                add(
                    AclReference(
                        acl_name=m_wf.group(1),
                        kind="webvpn",
                        line=stripped,
                        parent=parent,
                        section="webvpn",
                    )
                )
                continue

        if parent.startswith("dynamic-access-policy-record "):
            m_dap = _DAP_HEADER_RE.match(parent)
            m_na = _DAP_NET_ACL_RE.match(stripped)
            if m_dap and m_na:
                add(
                    AclReference(
                        acl_name=m_na.group(1),
                        kind="dap",
                        line=stripped,
                        parent=parent,
                        section="dap",
                        detail={"name": m_dap.group(1)},
                    )
                )
                continue

        if parent.startswith("router "):
            m_rt = _ROUTER_HEADER_RE.match(parent)
            m_dl = _DISTRIBUTE_LIST_RE.match(stripped)
            if m_rt and m_dl:
                proto = m_rt.group(1)
                sec = f"router-{proto}" if proto in ("ospf", "bgp") else None
                add(
                    AclReference(
                        acl_name=m_dl.group(1),
                        kind="router",
                        line=stripped,
                        parent=parent,
                        section=sec,
                    )
                )
                continue

        for m_gen in _GENERIC_ACL_TOKEN_RE.finditer(stripped):
            add(
                AclReference(
                    acl_name=m_gen.group(1),
                    kind="other",
                    line=stripped,
                    parent=parent or None,
                    section=None,
                )
            )

    return refs


def _reference_removed_in_plan(ref: AclReference, context: PlanContext | None) -> bool:
    """Return True iff CARVE will remove ref in this same plan before ACL deletion."""
    if context is None or not context.sections:
        return False

    sections = context.sections
    active = context.active_sections

    raw_cfg = sections.get("raw")
    if isinstance(raw_cfg, Mapping) and (active is None or "raw" in active):
        absent_lines = {
            " ".join(str(ln).strip().split())
            for ln in (raw_cfg.get("absent") or [])
            if isinstance(ln, str)
        }
        if " ".join(ref.line.split()) in absent_lines:
            return True
        if ref.parent and " ".join(ref.parent.split()) in absent_lines:
            return True

    if not ref.section:
        return False
    if active is not None and ref.section not in active:
        return False

    sec_cfg = sections.get(ref.section)
    if sec_cfg is None:
        return False

    if ref.kind == "access-group" and isinstance(sec_cfg, (list, Mapping)):
        ag_items, ag_prune, ag_ignore = unpack_authoritative(sec_cfg, "bindings")
        want_key = (
            ("global",)
            if ref.detail.get("global")
            else ("interface", ref.detail.get("interface"), ref.detail.get("direction"))
        )
        matched_item = None
        for item in ag_items:
            if not isinstance(item, Mapping):
                continue
            if _binding_key(dict(item)) == want_key:
                matched_item = item
                break
        if matched_item is not None:
            if matched_item.get("state", "present") == "absent":
                return True
            if matched_item.get("access_list") and matched_item.get("access_list") != ref.acl_name:
                return True
            return False
        if ag_prune:
            if any(
                matches_ignore_pattern(ref.acl_name, p) or matches_ignore_pattern(ref.line, p)
                for p in ag_ignore
            ):
                return False
            return True
        return False

    if ref.kind == "class-map" and isinstance(sec_cfg, list):
        cm_name = ref.detail.get("name")
        for item in sec_cfg:
            if not isinstance(item, Mapping) or item.get("name") != cm_name:
                continue
            mal = item.get("match_access_list")
            if isinstance(mal, str) and mal == ref.acl_name:
                return False
            if isinstance(mal, Mapping) and mal.get("acl_name") == ref.acl_name:
                return False
        return True

    if ref.kind == "crypto-map" and isinstance(sec_cfg, Mapping):
        map_name = ref.detail.get("map")
        seq = ref.detail.get("sequence")
        for item in sec_cfg.get("maps") or []:
            if not isinstance(item, Mapping):
                continue
            if item.get("state", "present") == "absent":
                continue
            if (
                item.get("name") == map_name
                and item.get("sequence") == seq
                and item.get("match_address") == ref.acl_name
            ):
                return False
        return True

    if ref.kind == "route-map" and isinstance(sec_cfg, list):
        rm_name = ref.detail.get("name")
        seq = ref.detail.get("sequence")
        for item in sec_cfg:
            if not isinstance(item, Mapping):
                continue
            if item.get("name") != rm_name or item.get("sequence") != seq:
                continue
            matches = item.get("match_ip_address") or []
            if isinstance(matches, str):
                matches = [matches]
            for m in matches:
                if isinstance(m, str) and ref.acl_name in m.split():
                    return False
                if isinstance(m, Mapping) and ref.acl_name in str(m.get("acl", "")).split():
                    return False
        return True

    if ref.section == "group-policy" and isinstance(sec_cfg, list):
        gp_name = ref.detail.get("name")
        attr = ref.detail.get("attr")
        for item in sec_cfg:
            if not isinstance(item, Mapping) or item.get("name") != gp_name:
                continue
            if item.get("state", "present") == "absent":
                return True
            if attr == "vpn_filter":
                return item.get("vpn_filter") != ref.acl_name
            if attr == "split_tunnel_network_list":
                return item.get("split_tunnel_network_list") != ref.acl_name
            if attr == "webvpn_filter":
                wb = item.get("webvpn") or []
                for ln in wb:
                    if isinstance(ln, str):
                        m = _WEBVPN_FILTER_RE.match(ln.strip())
                        if m and m.group(1) == ref.acl_name:
                            return False
                return True
        return False

    if ref.kind == "dap" and isinstance(sec_cfg, Mapping):
        dap_name = ref.detail.get("name")
        for rec in sec_cfg.get("records") or []:
            if not isinstance(rec, Mapping) or rec.get("name") != dap_name:
                continue
            if rec.get("state", "present") == "absent":
                return True
            acls = rec.get("network_acls") or []
            return ref.acl_name not in acls
        return False

    return False


def _unpack_desired(desired: Any) -> tuple[list[dict[str, Any]], bool, list[str]]:
    """Normalize list-form or mapping-form access-list desired config.

    Returns (acls, prune_unmanaged, ignore_patterns).
    """
    if isinstance(desired, list):
        return desired, True, []
    if isinstance(desired, Mapping):
        acls = list(desired.get("acls") or [])
        prune = bool(desired.get("prune_unmanaged", True))
        ignore = [p for p in (desired.get("ignore") or []) if isinstance(p, str)]
        return acls, prune, ignore
    return [], True, []


def _normalize_space(text: str) -> str:
    return " ".join(text.strip().split())


def render_ace(entry: str | dict[str, Any]) -> str:
    """Convert a string or structured ACE dict into a canonical ASA ACE body."""
    if isinstance(entry, str):
        body = _normalize_space(entry)
        if body.startswith("remark "):
            return "remark " + entry.strip()[len("remark ") :].strip()
        return body

    etype = entry.get("type", "extended")
    if etype == "remark":
        return f"remark {entry['text'].strip()}"
    if etype == "standard":
        action = entry["action"]
        network = _normalize_space(entry["network"])
        return f"standard {action} {network}"

    parts = [
        "extended",
        entry["action"],
        entry["protocol"],
        _normalize_space(entry["source"]),
    ]
    if entry.get("source_port"):
        parts.append(_normalize_space(entry["source_port"]))
    parts.append(_normalize_space(entry["destination"]))
    if entry.get("destination_port"):
        parts.append(_normalize_space(entry["destination_port"]))
    if entry.get("log"):
        log_val = entry["log"]
        if log_val is True:
            parts.append("log")
        elif isinstance(log_val, str) and log_val.strip():
            parts.append(f"log {_normalize_space(log_val)}")
    if entry.get("inactive"):
        parts.append("inactive")
    return " ".join(parts)


def parse_access_lists(output: str) -> dict[str, list[str]]:
    """Parse 'show running-config access-list' into {acl_name: [ace_body, ...]}."""
    acls: dict[str, list[str]] = {}
    for raw in (output or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("!"):
            continue
        m = _ACL_LINE_RE.match(line)
        if not m:
            continue
        name, body = m.group(1), m.group(2).strip()
        if body.startswith("remark "):
            canonical = "remark " + body[len("remark ") :].strip()
        else:
            canonical = _normalize_space(body)
        acls.setdefault(name, []).append(canonical)
    return acls


def parse_access_groups(output: str) -> list[dict[str, Any]]:
    """Parse 'show running-config access-group' into binding dicts."""
    bindings: list[dict[str, Any]] = []
    for raw in (output or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("!"):
            continue
        m_if = _ACCESS_GROUP_IF_RE.match(line)
        if m_if:
            bindings.append(
                {
                    "access_list": m_if.group(1),
                    "direction": m_if.group(2),
                    "interface": m_if.group(3),
                    "global": False,
                }
            )
            continue
        m_gl = _ACCESS_GROUP_GLOBAL_RE.match(line)
        if m_gl:
            bindings.append(
                {
                    "access_list": m_gl.group(1),
                    "direction": None,
                    "interface": None,
                    "global": True,
                }
            )
    return bindings


def _is_subsequence(small: list[str], big: list[str]) -> bool:
    it = iter(big)
    return all(item in it for item in small)


def _lis_indices(seq: list[int]) -> set[int]:
    """Return the set of values in a longest strictly increasing subsequence."""
    if not seq:
        return set()
    tails: list[int] = []
    tail_idx: list[int] = []
    prev = [-1] * len(seq)
    for i, val in enumerate(seq):
        lo, hi = 0, len(tails)
        while lo < hi:
            mid = (lo + hi) // 2
            if tails[mid] < val:
                lo = mid + 1
            else:
                hi = mid
        if lo == len(tails):
            tails.append(val)
            tail_idx.append(i)
        else:
            tails[lo] = val
            tail_idx[lo] = i
        if lo > 0:
            prev[i] = tail_idx[lo - 1]
    keep: set[int] = set()
    k = tail_idx[-1]
    while k != -1:
        keep.add(seq[k])
        k = prev[k]
    return keep


class AccessListPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA access-lists (authoritative by default)."""

    name = "access-list"
    depends_on: tuple[str, ...] = (
        "object-network",
        "object-service",
        "object-group-network",
        "object-group-service",
        "object-group-protocol",
        "object-group-icmp-type",
        "interface",
    )

    def schema(self) -> dict[str, Any]:
        ace_obj = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "type": {"type": "string", "enum": ["extended", "standard", "remark"]},
                "text": {"type": "string", "minLength": 1},
                "action": {"type": "string", "enum": ["permit", "deny"]},
                "protocol": {"type": "string", "minLength": 1},
                "source": {"type": "string", "minLength": 1},
                "source_port": {"type": "string"},
                "destination": {"type": "string", "minLength": 1},
                "destination_port": {"type": "string"},
                "network": {"type": "string", "minLength": 1},
                "log": {"type": ["boolean", "string"]},
                "inactive": {"type": "boolean"},
            },
        }
        acl_item = {
            "type": "object",
            "additionalProperties": False,
            "required": ["name"],
            "properties": {
                "name": {"type": "string", "minLength": 1},
                "mode": {"type": "string", "enum": ["ordered", "unordered"]},
                "state": {"type": "string", "enum": ["present", "absent"]},
                "entries": {
                    "type": "array",
                    "items": {"oneOf": [{"type": "string", "minLength": 1}, ace_obj]},
                },
            },
        }
        acl_array = {
            "type": "array",
            "items": acl_item,
        }
        acl_mapping = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "prune_unmanaged": {"type": "boolean", "default": True},
                "ignore": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                },
                "acls": acl_array,
            },
        }
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA access-list section",
            "oneOf": [acl_array, acl_mapping],
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues

        path_prefix = ""
        if isinstance(desired, list):
            acls = desired
        elif isinstance(desired, Mapping):
            allowed_top = {"prune_unmanaged", "ignore", "acls"}
            for key in desired:
                if key not in allowed_top:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=str(key),
                            message=f"Unknown access-list option {key!r}",
                        )
                    )
            if "prune_unmanaged" in desired and not isinstance(desired["prune_unmanaged"], bool):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path="prune_unmanaged",
                        message="prune_unmanaged must be a boolean",
                    )
                )
            if "ignore" in desired:
                ign = desired["ignore"]
                if not isinstance(ign, list):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path="ignore",
                            message="ignore must be a list of ACL names or regex patterns",
                        )
                    )
                else:
                    for iidx, pat in enumerate(ign):
                        if not isinstance(pat, str) or not pat.strip():
                            issues.append(
                                ValidationIssue(
                                    section=self.name,
                                    path=f"ignore[{iidx}]",
                                    message="ignore pattern must be a non-empty string",
                                )
                            )
                        elif any(ch in _REGEX_META_CHARS for ch in pat):
                            try:
                                re.compile(pat)
                            except re.error as exc:
                                issues.append(
                                    ValidationIssue(
                                        section=self.name,
                                        path=f"ignore[{iidx}]",
                                        message=f"Invalid ignore regex {pat!r}: {exc}",
                                    )
                                )
            raw_acls = desired.get("acls", [])
            if not isinstance(raw_acls, list):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path="acls",
                        message="acls must be a list of access-list definitions",
                    )
                )
                return issues
            acls = raw_acls
            path_prefix = "acls"
        else:
            return [
                ValidationIssue(
                    section=self.name,
                    message="access-list section must be a list or mapping",
                )
            ]

        seen_names: set[str] = set()
        for idx, acl in enumerate(acls):
            item_path = f"{path_prefix}[{idx}]" if path_prefix else f"[{idx}]"
            if not isinstance(acl, dict):
                issues.append(
                    ValidationIssue(
                        section=self.name, path=item_path, message="must be a mapping"
                    )
                )
                continue
            name = acl.get("name", "")
            if not _ACL_NAME_RE.match(name):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"{item_path}.name",
                        message=f"Invalid ACL name {name!r}",
                    )
                )
            if name in seen_names:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"{item_path}.name",
                        message=f"Duplicate ACL {name!r}",
                    )
                )
            seen_names.add(name)

            if acl.get("state", "present") == "absent":
                continue

            entries = acl.get("entries")
            if entries is None or not isinstance(entries, list):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"{item_path}.entries",
                        message="entries list is required when state is present",
                    )
                )
                continue

            mode = acl.get("mode", "ordered")
            for eidx, entry in enumerate(entries):
                epath = f"{item_path}.entries[{eidx}]"
                if isinstance(entry, str):
                    body = _normalize_space(entry)
                    if not (
                        body.startswith("extended ")
                        or body.startswith("standard ")
                        or body.startswith("remark ")
                    ):
                        issues.append(
                            ValidationIssue(
                                section=self.name,
                                path=epath,
                                message=(
                                    "ACE string must start with 'extended ', 'standard ', "
                                    f"or 'remark ' (got {body!r})"
                                ),
                            )
                        )
                    if mode == "unordered" and " deny " in f" {body} ":
                        issues.append(
                            ValidationIssue(
                                section=self.name,
                                path=epath,
                                severity="warning",
                                message=(
                                    "Unordered ACL contains a 'deny' ACE; "
                                    "use mode: ordered when deny order matters"
                                ),
                            )
                        )
                elif isinstance(entry, dict):
                    etype = entry.get("type", "extended")
                    if etype == "remark":
                        if not entry.get("text"):
                            issues.append(
                                ValidationIssue(
                                    section=self.name,
                                    path=epath,
                                    message="remark entry requires 'text'",
                                )
                            )
                    elif etype == "standard":
                        for req in ("action", "network"):
                            if not entry.get(req):
                                issues.append(
                                    ValidationIssue(
                                        section=self.name,
                                        path=epath,
                                        message=f"standard ACE requires {req!r}",
                                    )
                                )
                    else:
                        for req in ("action", "protocol", "source", "destination"):
                            if not entry.get(req):
                                issues.append(
                                    ValidationIssue(
                                        section=self.name,
                                        path=epath,
                                        message=f"extended ACE requires {req!r}",
                                    )
                                )
                    if mode == "unordered" and entry.get("action") == "deny":
                        issues.append(
                            ValidationIssue(
                                section=self.name,
                                path=epath,
                                severity="warning",
                                message=(
                                    "Unordered ACL contains a 'deny' ACE; "
                                    "use mode: ordered when deny order matters"
                                ),
                            )
                        )
        return issues

    def fetch(self, session: SessionProtocol) -> AclDeviceState:
        acl_output = session.send_command("show running-config access-list")
        acls = parse_access_lists(acl_output)
        running_cfg = session.send_command("show running-config")
        refs = find_acl_references(running_cfg, acls.keys())
        return AclDeviceState(acls, references=refs, running_config=running_cfg)

    def _build_delete_change(
        self,
        name: str,
        live: list[str],
        live_refs: list[AclReference],
        *,
        undeclared: bool,
    ) -> Change:
        cmds = [f"clear configure access-list {name}"]
        label = "undeclared access-list" if undeclared else "access-list"
        risks: list[RiskFlag] = [
            RiskFlag(
                code="ACL_DELETE",
                severity=RiskSeverity.HIGH,
                message=f"Removing entire {label} {name} ({len(live)} entries)",
                section=self.name,
                commands=cmds,
            )
        ]
        ag_refs = [r for r in live_refs if r.kind == "access-group"]
        if ag_refs:
            bindings = ", ".join(r.line for r in ag_refs)
            risks.append(
                RiskFlag(
                    code="TRAFFIC",
                    severity=RiskSeverity.HIGH,
                    message=(
                        f"Deleting access-list {name} which is bound by access-group "
                        f"({bindings})"
                    ),
                    section=self.name,
                    commands=cmds,
                )
            )
        return self.make_change(
            action=ChangeAction.DELETE,
            section=self.name,
            target=f"access-list {name}",
            commands=cmds,
            before=[f"access-list {name} {e}" for e in live],
            after=[],
            phase="reverse",
            risks=risks,
        )

    def plan(
        self,
        desired: Any,
        current: dict[str, list[str]],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        acls, prune_unmanaged, ignore_patterns = _unpack_desired(desired)
        live_refs_map: dict[str, list[AclReference]] = (
            current.references if isinstance(current, AclDeviceState) else {}
        )

        changes: list[Change] = []
        blocked: dict[str, list[AclReference]] = {}
        declared_names: set[str] = set()

        for acl in acls:
            name = acl["name"]
            declared_names.add(name)
            state = acl.get("state", "present")
            live = list(current.get(name, []))

            if state == "absent":
                if not live:
                    continue
                acl_refs = live_refs_map.get(name, [])
                remaining = [
                    r for r in acl_refs if not _reference_removed_in_plan(r, context)
                ]
                if remaining:
                    blocked[name] = remaining
                    continue
                changes.append(
                    self._build_delete_change(name, live, acl_refs, undeclared=False)
                )
                continue

            want = [render_ace(e) for e in (acl.get("entries") or [])]
            mode = acl.get("mode", "ordered")

            if mode == "unordered":
                changes.extend(self._plan_unordered(name, want, live))
            else:
                changes.extend(self._plan_ordered(name, want, live))

        if prune_unmanaged:
            for name in sorted(current):
                if name in declared_names:
                    continue
                live = list(current.get(name, []))
                if not live:
                    continue
                if any(matches_ignore_pattern(name, pat) for pat in ignore_patterns):
                    continue
                acl_refs = live_refs_map.get(name, [])
                remaining = [
                    r for r in acl_refs if not _reference_removed_in_plan(r, context)
                ]
                if remaining:
                    blocked[name] = remaining
                    continue
                changes.append(
                    self._build_delete_change(name, live, acl_refs, undeclared=True)
                )

        if blocked:
            details: list[str] = []
            for acl_name in sorted(blocked):
                ref_lines = "\n".join(f"    - {r.describe()}" for r in blocked[acl_name])
                details.append(f"  access-list '{acl_name}' is still referenced by:\n{ref_lines}")
            detail_text = "\n".join(details)
            raise CarveError(
                "Refusing to delete access-list(s) still referenced on the device:\n"
                f"{detail_text}\n"
                "Remove the referencing config in YAML so CARVE removes it in the same plan, "
                "declare the ACL in 'access-list', or opt out with 'prune_unmanaged: false' / "
                "'ignore: [<name>]'."
            )

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def _plan_unordered(self, name: str, want: list[str], live: list[str]) -> list[Change]:
        want_set = set(want)
        live_set = set(live)
        to_add = [e for e in want if e not in live_set]
        to_del = [e for e in live if e not in want_set]
        changes: list[Change] = []
        if to_add:
            cmds = [f"access-list {name} {e}" for e in to_add]
            changes.append(
                self.make_change(
                    action=ChangeAction.ADD,
                    section=self.name,
                    target=f"access-list {name}",
                    commands=cmds,
                    before=[],
                    after=cmds,
                    phase="forward",
                )
            )
        if to_del:
            cmds = [f"no access-list {name} {e}" for e in to_del]
            changes.append(
                self.make_change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target=f"access-list {name}",
                    commands=cmds,
                    before=[f"access-list {name} {e}" for e in to_del],
                    after=[],
                    phase="reverse",
                    risks=[
                        RiskFlag(
                            code="REMOVAL",
                            severity=RiskSeverity.MEDIUM,
                            message=f"Removing {len(to_del)} ACE(s) from access-list {name}",
                            section=self.name,
                            commands=cmds,
                        )
                    ],
                )
            )
        return changes

    def _plan_ordered(self, name: str, want: list[str], live: list[str]) -> list[Change]:
        if want == live:
            return []

        before_lines = [f"access-list {name} {e}" for e in live]
        after_lines = [f"access-list {name} {e}" for e in want]

        # Brand new ACL
        if not live:
            cmds = list(after_lines)
            return [
                self.make_change(
                    action=ChangeAction.ADD,
                    section=self.name,
                    target=f"access-list {name}",
                    commands=cmds,
                    before=[],
                    after=after_lines,
                    phase="forward",
                )
            ]

        # Pure append at tail
        if len(live) < len(want) and want[: len(live)] == live:
            cmds = [f"access-list {name} {e}" for e in want[len(live) :]]
            return [
                self.make_change(
                    action=ChangeAction.ADD,
                    section=self.name,
                    target=f"access-list {name}",
                    commands=cmds,
                    before=before_lines,
                    after=after_lines,
                    phase="forward",
                )
            ]

        # Pure deletions (order preserved)
        if _is_subsequence(want, live):
            want_counts: dict[str, int] = {}
            for e in want:
                want_counts[e] = want_counts.get(e, 0) + 1
            to_del: list[str] = []
            for e in live:
                if want_counts.get(e, 0) > 0:
                    want_counts[e] -= 1
                else:
                    to_del.append(e)
            cmds = [f"no access-list {name} {e}" for e in to_del]
            return [
                self.make_change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target=f"access-list {name}",
                    commands=cmds,
                    before=before_lines,
                    after=after_lines,
                    phase="reverse",
                    risks=[
                        RiskFlag(
                            code="REMOVAL",
                            severity=RiskSeverity.MEDIUM,
                            message=(
                                f"Removing {len(to_del)} ACE(s) from "
                                f"ordered access-list {name}"
                            ),
                            section=self.name,
                            commands=cmds,
                        )
                    ],
                )
            ]

        # Pure insertions at specific line numbers (no deletions or reorder)
        if _is_subsequence(live, want):
            cmds: list[str] = []
            live_idx = 0
            for pos, entry in enumerate(want, start=1):
                if live_idx < len(live) and live[live_idx] == entry:
                    live_idx += 1
                else:
                    cmds.append(f"access-list {name} line {pos} {entry}")
            return [
                self.make_change(
                    action=ChangeAction.UPDATE,
                    section=self.name,
                    target=f"access-list {name}",
                    commands=cmds,
                    before=before_lines,
                    after=after_lines,
                    phase="forward",
                )
            ]

        # Mixed edits or reordering: remove stale & out-of-order entries, then insert
        # at exact 1-based line numbers without issuing 'clear configure access-list'.
        want_pos = {e: idx for idx, e in enumerate(want)}
        common_live_positions = [want_pos[e] for e in live if e in want_pos]
        kept_positions = _lis_indices(common_live_positions)
        reordered = len(kept_positions) < len(common_live_positions)

        kept_entries: set[str] = {want[p] for p in kept_positions}
        cmds = []
        for e in live:
            if e not in kept_entries:
                cmds.append(f"no access-list {name} {e}")
        for pos, entry in enumerate(want, start=1):
            if entry not in kept_entries:
                cmds.append(f"access-list {name} line {pos} {entry}")

        action = ChangeAction.REORDER if reordered else ChangeAction.UPDATE
        risks: list[RiskFlag] = []
        if reordered:
            risks.append(
                RiskFlag(
                    code="ACL_REORDER",
                    severity=RiskSeverity.HIGH,
                    message=f"Reordering ACEs in access-list {name}",
                    section=self.name,
                    commands=cmds,
                )
            )
        return [
            self.make_change(
                action=action,
                section=self.name,
                target=f"access-list {name}",
                commands=cmds,
                before=before_lines,
                after=after_lines,
                phase="forward",
                risks=risks,
            )
        ]

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[list[dict[str, Any]] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict) or not current:
            return None, [], []
        items: list[dict[str, Any]] = []
        for name in sorted(current):
            entries = current[name]
            if not entries:
                continue
            items.append({"name": name, "mode": "ordered", "entries": list(entries)})
        return (items if items else None), [], []


def _render_access_group(binding: dict[str, Any]) -> str:
    if binding.get("global"):
        return f"access-group {binding['access_list']} global"
    return (
        f"access-group {binding['access_list']} {binding['direction']} "
        f"interface {binding['interface']}"
    )


def _binding_key(binding: dict[str, Any]) -> tuple[Any, ...]:
    if binding.get("global"):
        return ("global",)
    return ("interface", binding.get("interface"), binding.get("direction"))


def _extract_access_group_acl_refs(desired: Any) -> list[ExtractedReference]:
    items, _, _ = unpack_authoritative(desired, "bindings")
    if not isinstance(desired, (list, Mapping)):
        return []
    pfx = "bindings" if isinstance(desired, Mapping) else ""
    out: list[ExtractedReference] = []
    for idx, item in enumerate(items):
        if not isinstance(item, Mapping):
            continue
        if item.get("state", "present") == "absent":
            continue
        acl = item.get("access_list")
        if not isinstance(acl, str) or not acl:
            continue
        item_lbl = (
            "global"
            if item.get("global")
            else f"{item.get('direction', '')} interface {item.get('interface', '')}".strip()
        )
        out.append(
            ExtractedReference(
                value=acl,
                item=item_lbl or f"[{idx}]",
                field="access_list",
                path=f"{pfx}[{idx}].access_list" if pfx else f"[{idx}].access_list",
            )
        )
    return out


class AccessGroupPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA access-group interface/global ACL bindings."""

    name = "access-group"
    depends_on: tuple[str, ...] = ("access-list", "interface")
    field_references = (
        FieldReference(
            target_section="access-list",
            extractor=_extract_access_group_acl_refs,
        ),
    )

    def schema(self) -> dict[str, Any]:
        binding_item = {
            "type": "object",
            "additionalProperties": False,
            "required": ["access_list"],
            "properties": {
                "access_list": {"type": "string", "minLength": 1},
                "direction": {"type": "string", "enum": ["in", "out"]},
                "interface": {"type": "string", "minLength": 1},
                "global": {"type": "boolean"},
                "state": {"type": "string", "enum": ["present", "absent"]},
            },
        }
        binding_array = {"type": "array", "items": binding_item}
        binding_mapping = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "prune_unmanaged": {"type": "boolean", "default": True},
                "ignore": {"type": "array", "items": {"type": "string", "minLength": 1}},
                "bindings": binding_array,
            },
        }
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA access-group section",
            "oneOf": [binding_array, binding_mapping],
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        if desired is None:
            return []
        items, _pfx, issues = validate_authoritative_mapping(self.name, desired, "bindings")
        if items is None:
            return issues

        seen_keys: set[tuple[Any, ...]] = set()
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                issues.append(
                    ValidationIssue(section=self.name, path=f"[{idx}]", message="must be a mapping")
                )
                continue
            is_global = bool(item.get("global"))
            if is_global:
                if item.get("interface") or item.get("direction"):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}]",
                            message="global access-group must not set interface or direction",
                        )
                    )
            else:
                if not item.get("interface") or item.get("direction") not in ("in", "out"):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"[{idx}]",
                            message=(
                                "Non-global access-group requires 'interface' and "
                                "'direction' ('in' or 'out')"
                            ),
                        )
                    )
            key = _binding_key(item)
            if key in seen_keys:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"[{idx}]",
                        message=f"Duplicate access-group binding for {key!r}",
                    )
                )
            seen_keys.add(key)
        return issues

    def fetch(self, session: SessionProtocol) -> list[dict[str, Any]]:
        output = session.send_command("show running-config access-group")
        return parse_access_groups(output)

    def plan(
        self,
        desired: Any,
        current: list[dict[str, Any]],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        items, prune_unmanaged, ignore_patterns = unpack_authoritative(desired, "bindings")
        live_by_key = {_binding_key(b): b for b in current}
        changes: list[Change] = []
        declared_keys: set[tuple[Any, ...]] = set()

        for item in items:
            declared_keys.add(_binding_key(item))
            key = _binding_key(item)
            state = item.get("state", "present")
            live = live_by_key.get(key)
            target = (
                "access-group global"
                if item.get("global")
                else f"access-group {item.get('direction')} interface {item.get('interface')}"
            )

            if state == "absent":
                if live is None:
                    continue
                cmd = f"no {_render_access_group(live)}"
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=target,
                        commands=[cmd],
                        before=[_render_access_group(live)],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="ACL_UNBIND",
                                severity=RiskSeverity.HIGH,
                                message=(
                                    f"Unbinding access-list {live['access_list']} "
                                    f"from {target}"
                                ),
                                section=self.name,
                                commands=[cmd],
                            )
                        ],
                    )
                )
                continue

            want_line = _render_access_group(item)
            if live is None:
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=target,
                        commands=[want_line],
                        before=[],
                        after=[want_line],
                        phase="forward",
                    )
                )
            elif live["access_list"] != item["access_list"]:
                changes.append(
                    self.make_change(
                        action=ChangeAction.UPDATE,
                        section=self.name,
                        target=target,
                        commands=[want_line],
                        before=[_render_access_group(live)],
                        after=[want_line],
                        phase="forward",
                        risks=[
                            RiskFlag(
                                code="ACL_REPLACEMENT",
                                severity=RiskSeverity.HIGH,
                                message=(
                                    f"Replacing bound access-list on {target}: "
                                    f"{live['access_list']} -> {item['access_list']}"
                                ),
                                section=self.name,
                                commands=[want_line],
                            )
                        ],
                    )
                )

        if prune_unmanaged:
            for key, live in sorted(
                live_by_key.items(), key=lambda kv: _render_access_group(kv[1])
            ):
                if key in declared_keys:
                    continue
                rendered = _render_access_group(live)
                target = (
                    "access-group global"
                    if live.get("global")
                    else f"access-group {live.get('direction')} interface {live.get('interface')}"
                )
                if any(
                    matches_ignore_pattern(live["access_list"], pat)
                    or matches_ignore_pattern(target, pat)
                    or matches_ignore_pattern(rendered, pat)
                    for pat in ignore_patterns
                ):
                    continue
                cmd = f"no {rendered}"
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=target,
                        commands=[cmd],
                        before=[rendered],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="ACL_UNBIND",
                                severity=RiskSeverity.HIGH,
                                message=(
                                    f"Unbinding undeclared access-list {live['access_list']} "
                                    f"from {target}"
                                ),
                                section=self.name,
                                commands=[cmd],
                            ),
                            RiskFlag(
                                code="TRAFFIC",
                                severity=RiskSeverity.HIGH,
                                message=(
                                f"Removing {rendered} alters live "
                                "interface traffic filtering"
                            ),
                                section=self.name,
                                commands=[cmd],
                            ),
                        ],
                    )
                )

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[list[dict[str, Any]] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, list) or not current:
            return None, [], []
        items: list[dict[str, Any]] = []
        for entry in current:
            if not isinstance(entry, dict) or not entry.get("access_list"):
                continue
            item: dict[str, Any] = {"access_list": entry["access_list"]}
            if entry.get("global"):
                item["global"] = True
            else:
                if entry.get("direction"):
                    item["direction"] = entry["direction"]
                if entry.get("interface"):
                    item["interface"] = entry["interface"]
            items.append(item)
        return (items if items else None), [], []
