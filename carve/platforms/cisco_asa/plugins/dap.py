"""Tier-2 plugin for Cisco ASA Dynamic Access Policies (DAP).

Manages both:
1. 'dynamic-access-policy-record <name>' CLI blocks
2. disk0:/dap.xml selection criteria via SCP + 'dynamic-access-policy-config activate'

Supports two mutually exclusive modes for disk0:/dap.xml:
- Structured mode (recommended): declare per-record 'selection' (logical_op,
  criteria with match-all/match-any and AAA/endpoint attributes, optional lua
  advancedView). CARVE generates deterministic, properly XML-escaped dap.xml,
  computes per-record diffs in plan, and imports live dap.xml back into YAML.
- Legacy raw mode: provide 'dap_xml_file' or 'dap_xml_content' directly.
"""

from __future__ import annotations

import hashlib
import re
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from carve.core.models import (
    Change,
    ChangeAction,
    ImportedSecret,
    RiskFlag,
    RiskSeverity,
    SectionApplyResult,
    SectionPlan,
    ValidationIssue,
)
from carve.core.plugin import PlanContext, ValidationContext
from carve.core.references import (
    ExtractedReference,
    FieldReference,
    matches_ignore_pattern,
)
from carve.platforms.cisco_asa.plugins._common import AsaTier2Plugin
from carve.transport.session import SessionProtocol

_BUILTIN_DAP_RECORDS = frozenset({"DfltAccessPolicy"})
_DAP_ATTR_ACL_RE = re.compile(r"^network-acl\s+(\S+)$")

_VALID_LOGICAL_OPS = frozenset({"and", "or"})
_VALID_MATCH_MODES = frozenset({"match-all", "match-any", "match-none"})
_VALID_OPERATORS = frozenset({"EQ", "NE", "LT", "LE", "GT", "GE"})
_VALID_ATTR_TYPES = frozenset({"", "string", "caseless", "integer", "hex", "version"})
_VALID_ACTIONS = frozenset({"continue", "terminate", "quarantine"})

# DAP selection attribute names documented by Cisco (ASDM VPN guide, DAP chapters).
_KNOWN_ATTR_NAME_RE = re.compile(
    r"^(?:"
    r"aaa\.cisco\.(?:grouppolicy|ipaddress|ipv6address|tunnelgroup|username)"
    r"|aaa\.ldap\.[^.\s]+"
    r"|aaa\.radius\.[^.\s]+"
    r"|aaa\.saml\.[^.\s]+"
    r"|endpoint\.anyconnect\.(?:clientversion|platform|platformversion|devicetype"
    r"|deviceuniqueid|macaddress)"
    r"|endpoint\.application\.clienttype"
    r"|endpoint\.device\.(?:hostname|MAC|id|port|protection_version|protection_extension)"
    r"|endpoint\.os\.(?:version|servicepack)"
    r"|endpoint\.os\.windows\.hotfix\[.+\]"
    r"|endpoint\.policy\.location"
    r"|endpoint\.nac\.status"
    r"|endpoint\.vlan\.type"
    r"|endpoint\.(?:am|pfw|file|process|registry)\[.+\]\.[A-Za-z0-9.]+"
    r"|endpoint\.cert\[\d+\]\..+"
    r")$"
)


def _known_attribute_name(name: str) -> bool:
    return bool(_KNOWN_ATTR_NAME_RE.match(name.strip()))


_KNOWN_RECORD_TAGS = frozenset(
    {"dapName", "dapViewsRelation", "advancedView", "dapBasicView", "action"}
)
_KNOWN_SELECTION_TAGS = frozenset({"dapPolicy", "attr"})
_KNOWN_ATTR_TAGS = frozenset({"name", "value", "operation", "type"})


@dataclass(frozen=True)
class DapAttr:
    name: str
    value: str
    operator: str = "EQ"
    type: str | None = None

    def display(self) -> str:
        suffix = f" ({self.type})" if self.type else ""
        return f"{self.name} {self.operator} {self.value}{suffix}"


@dataclass(frozen=True)
class DapCriterion:
    match: str = "match-all"
    attributes: tuple[DapAttr, ...] = ()


@dataclass(frozen=True)
class DapXmlRecord:
    name: str
    logical_op: str = "and"
    criteria: tuple[DapCriterion, ...] = ()
    lua: str | None = None
    action: str | None = None

    def normalized(self) -> DapXmlRecord:
        """Normalize default empty match-all criterion so comparisons are exact."""
        if (
            len(self.criteria) == 1
            and self.criteria[0].match == "match-all"
            and not self.criteria[0].attributes
        ):
            norm_criteria: tuple[DapCriterion, ...] = ()
        else:
            norm_criteria = self.criteria
        return DapXmlRecord(
            name=self.name,
            logical_op=self.logical_op or "and",
            criteria=norm_criteria,
            lua=self.lua if self.lua else None,
            action=self.action if self.action else None,
        )


@dataclass
class ParsedDapXml:
    records: dict[str, DapXmlRecord]
    unknown_elements: list[str]
    parse_error: str | None = None


def _norm(text: str) -> str:
    return " ".join(text.strip().split())


def _canonical_xml(content: str) -> str:
    """Normalize XML whitespace for deterministic comparison."""
    lines = [ln.strip() for ln in (content or "").strip().splitlines() if ln.strip()]
    return "\n".join(lines)


def _sha256_short(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def parse_dap_records(output: str) -> dict[str, list[str]]:
    """Parse 'show running-config dynamic-access-policy-record'.

    Lines are whitespace-normalised, except that children of the nested
    'webvpn' block keep a two-space prefix so the nesting survives.
    """
    records: dict[str, list[str]] = {}
    prefix = "dynamic-access-policy-record "
    current: str | None = None
    in_webvpn = False
    for raw in (output or "").splitlines():
        if not raw.strip() or raw.strip() == "!":
            continue
        indent = len(raw) - len(raw.lstrip())
        text = _norm(raw)
        if indent == 0:
            current = text[len(prefix) :].strip() if text.startswith(prefix) else None
            in_webvpn = False
            if current:
                records.setdefault(current, [])
            continue
        if current is None:
            continue
        if indent <= 1:
            in_webvpn = text == "webvpn"
            records[current].append(text)
        else:
            records[current].append(("  " + text) if in_webvpn else text)
    return records


def _is_webvpn_child(line: str) -> bool:
    return line.startswith("  ")


def _split_cli_lines(lines: list[str]) -> tuple[list[str], list[str]]:
    """Split parsed record lines into (record-level lines, webvpn child lines)."""
    top: list[str] = []
    web: list[str] = []
    for ln in lines or []:
        if _is_webvpn_child(ln):
            web.append(ln.strip())
        elif ln.strip() != "webvpn":
            top.append(ln.strip())
    return top, web


def _webvpn_from_yaml(wv: dict[str, Any]) -> list[str]:
    """Render a structured 'webvpn' mapping into DAP webvpn sub-mode lines."""
    out: list[str] = []
    for acl in wv.get("appl_acls") or []:
        out.append(f"appl-acl {acl}")
    ul = wv.get("url_list")
    if isinstance(ul, dict):
        if ul.get("none"):
            out.append("url-list none")
        for name in ul.get("values") or []:
            out.append(f"url-list value {name}")
    pf = wv.get("port_forward")
    if isinstance(pf, dict) and pf.get("mode"):
        mode = str(pf["mode"])
        lists = list(pf.get("lists") or [])
        if mode == "disable" or not lists:
            out.append(f"port-forward {mode}")
        else:
            for name in lists:
                out.append(f"port-forward {mode} {name}")
    for key, cmd in (
        ("file_browsing", "file-browsing"),
        ("file_entry", "file-entry"),
        ("http_proxy", "http-proxy"),
        ("url_entry", "url-entry"),
    ):
        if wv.get(key):
            out.append(f"{cmd} {wv[key]}")
    svc = wv.get("svc_ask")
    if isinstance(svc, dict) and svc.get("mode"):
        line = f"svc ask {svc['mode']}"
        if svc.get("default"):
            line += f" default {svc['default']}"
        out.append(line)
    if wv.get("always_on_vpn"):
        out.append(f"always-on-vpn {wv['always_on_vpn']}")
    for extra in wv.get("attributes") or []:
        out.append(_norm(str(extra)))
    return out


def _webvpn_to_yaml(children: list[str]) -> dict[str, Any]:
    """Convert live DAP webvpn sub-mode lines into the structured 'webvpn' mapping."""
    wv: dict[str, Any] = {}
    extra: list[str] = []
    pf_modes = {"enable", "disable", "auto-start"}
    for raw in children:
        ln = _norm(raw)
        parts = ln.split()
        if not parts:
            continue
        head = parts[0]
        if head == "appl-acl" and len(parts) == 2:
            wv.setdefault("appl_acls", []).append(parts[1])
        elif head == "url-list" and len(parts) == 2 and parts[1] == "none":
            wv.setdefault("url_list", {})["none"] = True
        elif head == "url-list" and len(parts) == 3 and parts[1] == "value":
            wv.setdefault("url_list", {}).setdefault("values", []).append(parts[2])
        elif head == "port-forward" and len(parts) in {2, 3} and parts[1] in pf_modes:
            pf = wv.setdefault("port_forward", {"mode": parts[1]})
            if pf.get("mode") != parts[1]:
                extra.append(ln)
            elif len(parts) == 3:
                pf.setdefault("lists", []).append(parts[2])
        elif (
            head in {"file-browsing", "file-entry", "url-entry"}
            and len(parts) == 2
            and parts[1] in {"enable", "disable"}
        ):
            wv[head.replace("-", "_")] = parts[1]
        elif head == "http-proxy" and len(parts) == 2 and parts[1] in pf_modes:
            wv["http_proxy"] = parts[1]
        elif head == "svc" and len(parts) >= 3 and parts[1] == "ask":
            svc: dict[str, Any] = {"mode": parts[2]}
            if len(parts) == 5 and parts[3] == "default":
                svc["default"] = parts[4]
            if len(parts) in {3, 5}:
                wv["svc_ask"] = svc
            else:
                extra.append(ln)
        elif head == "always-on-vpn" and len(parts) == 2:
            wv["always_on_vpn"] = parts[1]
        else:
            extra.append(ln)
    if extra:
        wv["attributes"] = extra
    return wv


def _webvpn_negation(line: str) -> str:
    parts = line.split()
    if not parts:
        return "no " + line
    if parts[0] in {"appl-acl", "url-list"}:
        return "no " + line
    if parts[0] == "svc":
        return "no svc ask"
    if parts[0] in {"file-browsing", "file-entry", "http-proxy", "url-entry"}:
        # ASA 9.20 rejects the bare 'no <cmd>'; the current value is required.
        return "no " + line
    if parts[0] in {"port-forward", "always-on-vpn"}:
        return "no " + parts[0]
    return "no " + line


def _text_of(elem: ET.Element | None) -> str | None:
    if elem is None:
        return None
    if elem.text is None:
        return ""
    return elem.text


def parse_dap_xml(xml_content: str) -> ParsedDapXml:
    """Parse Cisco ASA disk0:/dap.xml into per-record structures.

    Records any unmodelled XML tags in 'unknown_elements' so 'carve import'
    can safely fall back to raw 'dap_xml_content' mode without losing data.
    """
    stripped = (xml_content or "").strip()
    if not stripped:
        return ParsedDapXml(records={}, unknown_elements=[])

    try:
        root = ET.fromstring(stripped)
    except ET.ParseError as exc:
        return ParsedDapXml(records={}, unknown_elements=[], parse_error=str(exc))

    unknown: list[str] = []
    if root.tag != "dapRecordList":
        unknown.append(f"root:{root.tag}")
        return ParsedDapXml(records={}, unknown_elements=unknown)

    records: dict[str, DapXmlRecord] = {}
    for child in root:
        if child.tag != "dapRecord":
            unknown.append(f"dapRecordList/{child.tag}")
            continue

        for sub in child:
            if sub.tag not in _KNOWN_RECORD_TAGS:
                unknown.append(f"dapRecord/{sub.tag}")

        name_val = _text_of(child.find("dapName/value"))
        if not name_val:
            unknown.append("dapRecord/<missing dapName>")
            continue
        name = name_val.strip()

        rel_val = _text_of(child.find("dapViewsRelation/value"))
        logical_op = rel_val.strip() if rel_val and rel_val.strip() else "and"

        lua_val = _text_of(child.find("advancedView/value"))
        lua = lua_val if lua_val and lua_val.strip() else None

        action_val = _text_of(child.find("action/value"))
        action = action_val.strip() if action_val and action_val.strip() else None

        criteria_list: list[DapCriterion] = []
        basic_view = child.find("dapBasicView")
        if basic_view is not None:
            for bv_child in basic_view:
                if bv_child.tag != "dapSelection":
                    unknown.append(f"dapBasicView/{bv_child.tag}")
                    continue

                # Support one or more <dapPolicy> groups inside a <dapSelection>
                cur_match: str | None = None
                cur_attrs: list[DapAttr] = []
                for sel_child in bv_child:
                    if sel_child.tag not in _KNOWN_SELECTION_TAGS:
                        unknown.append(f"dapSelection/{sel_child.tag}")
                        continue
                    if sel_child.tag == "dapPolicy":
                        if cur_match is not None:
                            criteria_list.append(
                                DapCriterion(match=cur_match, attributes=tuple(cur_attrs))
                            )
                            cur_attrs = []
                        pol_val = _text_of(sel_child.find("value"))
                        cur_match = (
                            pol_val.strip() if pol_val and pol_val.strip() else "match-all"
                        )
                    elif sel_child.tag == "attr":
                        if cur_match is None:
                            cur_match = "match-all"
                        for a_child in sel_child:
                            if a_child.tag not in _KNOWN_ATTR_TAGS:
                                unknown.append(f"attr/{a_child.tag}")
                        aname = (_text_of(sel_child.find("name")) or "").strip()
                        aval = _text_of(sel_child.find("value")) or ""
                        aop = (_text_of(sel_child.find("operation")) or "EQ").strip()
                        atype_raw = _text_of(sel_child.find("type"))
                        atype = (
                            atype_raw.strip()
                            if atype_raw is not None and atype_raw.strip()
                            else None
                        )
                        cur_attrs.append(
                            DapAttr(name=aname, value=aval, operator=aop, type=atype)
                        )
                if cur_match is not None or cur_attrs:
                    criteria_list.append(
                        DapCriterion(match=cur_match or "match-all", attributes=tuple(cur_attrs))
                    )

        records[name] = DapXmlRecord(
            name=name,
            logical_op=logical_op,
            criteria=tuple(criteria_list),
            lua=lua,
            action=action,
        ).normalized()

    return ParsedDapXml(records=records, unknown_elements=unknown)


def _attr_from_dict(raw: dict[str, Any]) -> DapAttr:
    atype: str | None = None
    if raw.get("type"):
        atype = str(raw["type"])
    elif raw.get("caseless") is True:
        atype = "caseless"
    return DapAttr(
        name=str(raw["name"]),
        value=str(raw.get("value", "")),
        operator=str(raw.get("operator", "EQ")),
        type=atype,
    )


def _xml_record_from_yaml(rec: dict[str, Any]) -> DapXmlRecord:
    name = str(rec["name"])
    sel = rec.get("selection") or {}
    logical_op = str(sel.get("logical_op") or "and")
    lua = sel.get("lua")
    lua_str = str(lua) if lua else None
    action = str(rec["action"]) if rec.get("action") else None

    criteria_list: list[DapCriterion] = []
    for crit in sel.get("criteria") or []:
        match_mode = str(crit.get("match") or "match-all")
        attrs = tuple(_attr_from_dict(a) for a in (crit.get("attributes") or []))
        criteria_list.append(DapCriterion(match=match_mode, attributes=attrs))

    return DapXmlRecord(
        name=name,
        logical_op=logical_op,
        criteria=tuple(criteria_list),
        lua=lua_str,
        action=action,
    ).normalized()


def generate_dap_xml(records: list[DapXmlRecord]) -> str:
    """Generate deterministic, properly XML-escaped Cisco ASA dap.xml content."""
    root = ET.Element("dapRecordList")
    for raw_rec in records:
        rec = raw_rec.normalized()
        rec_el = ET.SubElement(root, "dapRecord")

        name_el = ET.SubElement(rec_el, "dapName")
        ET.SubElement(name_el, "value").text = rec.name

        rel_el = ET.SubElement(rec_el, "dapViewsRelation")
        ET.SubElement(rel_el, "value").text = rec.logical_op

        if rec.lua:
            adv_el = ET.SubElement(rec_el, "advancedView")
            ET.SubElement(adv_el, "value").text = rec.lua

        basic_el = ET.SubElement(rec_el, "dapBasicView")
        if rec.criteria:
            for crit in rec.criteria:
                sel_el = ET.SubElement(basic_el, "dapSelection")
                pol_el = ET.SubElement(sel_el, "dapPolicy")
                ET.SubElement(pol_el, "value").text = crit.match
                for attr in crit.attributes:
                    attr_el = ET.SubElement(sel_el, "attr")
                    ET.SubElement(attr_el, "name").text = attr.name
                    ET.SubElement(attr_el, "value").text = attr.value
                    ET.SubElement(attr_el, "operation").text = attr.operator
                    if attr.type:
                        ET.SubElement(attr_el, "type").text = attr.type
        else:
            sel_el = ET.SubElement(basic_el, "dapSelection")
            pol_el = ET.SubElement(sel_el, "dapPolicy")
            ET.SubElement(pol_el, "value").text = "match-all"

        if rec.action:
            act_el = ET.SubElement(rec_el, "action")
            ET.SubElement(act_el, "value").text = rec.action

    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="unicode") + "\n"


def _describe_record_brief(rec: DapXmlRecord) -> str:
    parts = [f"logical_op={rec.logical_op}"]
    if rec.criteria:
        for idx, crit in enumerate(rec.criteria):
            parts.append(f"criteria[{idx}]: {crit.match}, {len(crit.attributes)} attr(s)")
    else:
        parts.append("criteria: match-all (default)")
    if rec.lua:
        parts.append("lua")
    if rec.action:
        parts.append(f"action={rec.action}")
    return ", ".join(parts)


def diff_dap_xml(
    live: dict[str, DapXmlRecord],
    desired: dict[str, DapXmlRecord],
) -> tuple[list[str], list[str]]:
    """Compute human-readable per-record diff lines between live and desired dap.xml.

    Returns (before_lines, diff_lines).
    """
    before: list[str] = []
    diffs: list[str] = []
    all_names = sorted(set(live) | set(desired))

    for name in all_names:
        lrec = live.get(name)
        wrec = desired.get(name)
        lrec = lrec.normalized() if lrec is not None else None
        wrec = wrec.normalized() if wrec is not None else None

        if lrec == wrec:
            continue

        if lrec is None and wrec is not None:
            diffs.append(f"DAP {name}: add record ({_describe_record_brief(wrec)})")
            for idx, crit in enumerate(wrec.criteria):
                for attr in crit.attributes:
                    diffs.append(f"DAP {name}: criteria[{idx}] add attr {attr.display()}")
            continue

        if lrec is not None and wrec is None:
            before.append(f"DAP {name}: {_describe_record_brief(lrec)}")
            diffs.append(f"DAP {name}: remove record")
            continue

        assert lrec is not None and wrec is not None
        before.append(f"DAP {name}: {_describe_record_brief(lrec)}")

        if lrec.logical_op != wrec.logical_op:
            diffs.append(f"DAP {name}: logical_op {lrec.logical_op} -> {wrec.logical_op}")
        if lrec.action != wrec.action:
            diffs.append(
                f"DAP {name}: action {lrec.action or '(none)'} -> {wrec.action or '(none)'}"
            )
        if lrec.lua != wrec.lua:
            if not lrec.lua and wrec.lua:
                diffs.append(f"DAP {name}: add lua expression")
            elif lrec.lua and not wrec.lua:
                diffs.append(f"DAP {name}: remove lua expression")
            else:
                diffs.append(f"DAP {name}: update lua expression")

        max_c = max(len(lrec.criteria), len(wrec.criteria))
        for idx in range(max_c):
            lc = lrec.criteria[idx] if idx < len(lrec.criteria) else None
            wc = wrec.criteria[idx] if idx < len(wrec.criteria) else None
            if lc == wc:
                continue
            if lc is None and wc is not None:
                diffs.append(f"DAP {name}: criteria[{idx}] add ({wc.match})")
                for attr in wc.attributes:
                    diffs.append(f"DAP {name}: criteria[{idx}] add attr {attr.display()}")
                continue
            if lc is not None and wc is None:
                diffs.append(f"DAP {name}: criteria[{idx}] remove ({lc.match})")
                continue
            assert lc is not None and wc is not None
            if lc.match != wc.match:
                diffs.append(f"DAP {name}: criteria[{idx}].match {lc.match} -> {wc.match}")
            old_set = list(lc.attributes)
            new_set = list(wc.attributes)
            for attr in old_set:
                if attr not in new_set:
                    diffs.append(f"DAP {name}: criteria[{idx}] remove attr {attr.display()}")
            for attr in new_set:
                if attr not in old_set:
                    diffs.append(f"DAP {name}: criteria[{idx}] add attr {attr.display()}")

    return before, diffs


def _uses_structured_selection(desired: dict[str, Any]) -> bool:
    for rec in desired.get("records") or []:
        if isinstance(rec, dict) and rec.get("selection") is not None:
            return True
    return False


def _uses_raw_xml(desired: dict[str, Any]) -> bool:
    return bool(desired.get("dap_xml_file") or desired.get("dap_xml_content") is not None)


def _resolve_raw_xml(desired: dict[str, Any]) -> str | None:
    if desired.get("dap_xml_content") is not None:
        return str(desired["dap_xml_content"])
    local_file = desired.get("dap_xml_file")
    if local_file:
        p = Path(local_file)
        if p.exists():
            return p.read_text(encoding="utf-8")
    return None


def _build_structured_xml_records(
    desired: dict[str, Any],
    live_xml_records: dict[str, DapXmlRecord],
    prune_unmanaged: bool,
    ignore_patterns: list[str],
) -> list[DapXmlRecord]:
    """Assemble the ordered list of DapXmlRecord objects to write into disk0:/dap.xml."""
    declared_present: list[DapXmlRecord] = []
    declared_names: set[str] = set()
    absent_names: set[str] = set()

    for rec in desired.get("records") or []:
        name = rec["name"]
        declared_names.add(name)
        if rec.get("state", "present") == "absent":
            absent_names.add(name)
            continue
        declared_present.append(_xml_record_from_yaml(rec))

    out: list[DapXmlRecord] = []
    # Preserve DfltAccessPolicy first if not explicitly declared
    if "DfltAccessPolicy" not in declared_names:
        if "DfltAccessPolicy" in live_xml_records:
            out.append(live_xml_records["DfltAccessPolicy"])
        else:
            out.append(DapXmlRecord(name="DfltAccessPolicy", logical_op="and"))

    out.extend(declared_present)

    # Preserve unmanaged / ignored live XML records when not pruned
    for name in sorted(live_xml_records):
        if name in declared_names or name in _BUILTIN_DAP_RECORDS or name in absent_names:
            continue
        if not prune_unmanaged or any(
            matches_ignore_pattern(name, pat) for pat in ignore_patterns
        ):
            out.append(live_xml_records[name])

    return out


def _quote_dap_text(text: str) -> str:
    """Wrap text in double quotes for ASA DAP description/user-message CLI."""
    stripped = text.strip()
    if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
        return stripped
    escaped = stripped.replace('"', "")
    return f'"{escaped}"'


def _unquote_dap_text(text: str) -> str:
    stripped = text.strip()
    if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
        return stripped[1:-1]
    return stripped


def _canonical_cli_line(line: str) -> str:
    """Normalize a dynamic-access-policy-record CLI subcommand for drift comparison."""
    ln = _norm(line)
    if ln.startswith("description "):
        return f"description {_quote_dap_text(ln[len('description ') :])}"
    if ln.startswith("user-message "):
        return f"user-message {_quote_dap_text(ln[len('user-message ') :])}"
    return ln


def _canonical_cli_set(lines: list[str]) -> set[str]:
    """Return comparable CLI lines, omitting ASA's implicit default 'action continue'."""
    out: set[str] = set()
    for raw in lines:
        nested = _is_webvpn_child(raw)
        ln = _canonical_cli_line(raw)
        if not ln or ln == "action continue" or ln == "webvpn":
            continue
        out.add(("  " + ln) if nested else ln)
    return out


def _cli_update_commands(name: str, live: list[str], want: list[str]) -> list[str]:
    """Build record update commands, handling the nested webvpn sub-mode."""
    live_top, live_web = _split_cli_lines(live)
    want_top, want_web = _split_cli_lines(want)
    live_top_set = _canonical_cli_set(live_top)
    want_top_set = _canonical_cli_set(want_top)
    sub: list[str] = []
    for old in live_top:
        old_c = _canonical_cli_line(old)
        if old_c == "action continue":
            continue
        if old_c not in want_top_set:
            sub.append(f" no {old_c}")
    for new in want_top:
        new_c = _canonical_cli_line(new)
        if new_c not in live_top_set:
            sub.append(f" {new_c}")

    live_web_set = {_norm(x) for x in live_web}
    want_web_set = {_norm(x) for x in want_web}
    if live_web_set != want_web_set:
        if not want_web:
            sub.append(" no webvpn")
        else:
            sub.append(" webvpn")
            for old in live_web:
                if _norm(old) not in want_web_set:
                    sub.append("  " + _webvpn_negation(_norm(old)))
            for new in want_web:
                if _norm(new) not in live_web_set:
                    sub.append("  " + _norm(new))
            sub.append(" exit")
    return [f"dynamic-access-policy-record {name}", *sub, "exit"]


def _cli_add_commands(name: str, want: list[str]) -> list[str]:
    top, web = _split_cli_lines(want)
    cmds = [f"dynamic-access-policy-record {name}", *[f" {ln}" for ln in top]]
    if web:
        cmds.append(" webvpn")
        cmds.extend(f"  {ln}" for ln in web)
        cmds.append(" exit")
    cmds.append("exit")
    return cmds


def _cli_display_lines(lines: list[str]) -> list[str]:
    top, web = _split_cli_lines(lines)
    out = [f" {ln}" for ln in top]
    if web:
        out.append(" webvpn")
        out.extend(f"  {ln}" for ln in web)
        out.append(" exit")
    return out


def _build_record_lines(rec: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    if rec.get("description"):
        lines.append(f"description {_quote_dap_text(str(rec['description']))}")
    if rec.get("priority") is not None:
        lines.append(f"priority {rec['priority']}")
    action = rec.get("action")
    # ASA hides 'action continue' from running-config because it is the default
    if action and action != "continue":
        lines.append(f"action {action}")
    if rec.get("user_message"):
        lines.append(f"user-message {_quote_dap_text(str(rec['user_message']))}")
    for acl in rec.get("network_acls") or []:
        lines.append(f"network-acl {acl}")
    for extra in rec.get("attributes") or []:
        lines.append(_norm(extra))
    wv = rec.get("webvpn")
    if isinstance(wv, dict):
        web_lines = _webvpn_from_yaml(wv)
        if web_lines:
            lines.append("webvpn")
            lines.extend("  " + ln for ln in web_lines)
    return lines


def _extract_dap_acl_refs(desired: Any) -> list[ExtractedReference]:
    if not isinstance(desired, dict):
        return []
    out: list[ExtractedReference] = []
    for idx, rec in enumerate(desired.get("records") or []):
        if not isinstance(rec, dict) or rec.get("state", "present") == "absent":
            continue
        rname = str(rec.get("name") or f"records[{idx}]")
        for aidx, acl in enumerate(rec.get("network_acls") or []):
            if isinstance(acl, str) and acl:
                out.append(
                    ExtractedReference(
                        value=acl,
                        item=rname,
                        field="network_acls",
                        path=f"records[{idx}].network_acls[{aidx}]",
                    )
                )
        for lidx, attr in enumerate(rec.get("attributes") or []):
            if not isinstance(attr, str):
                continue
            m = _DAP_ATTR_ACL_RE.match(attr.strip())
            if m:
                out.append(
                    ExtractedReference(
                        value=m.group(1),
                        item=rname,
                        field="attributes",
                        path=f"records[{idx}].attributes[{lidx}]",
                    )
                )
        wv = rec.get("webvpn")
        if isinstance(wv, dict):
            for widx, acl in enumerate(wv.get("appl_acls") or []):
                if isinstance(acl, str) and acl:
                    out.append(
                        ExtractedReference(
                            value=acl,
                            item=rname,
                            field="webvpn.appl_acls",
                            path=f"records[{idx}].webvpn.appl_acls[{widx}]",
                        )
                    )
    return out


def _parse_cli_record_to_yaml(name: str, lines: list[str]) -> dict[str, Any]:
    """Parse live CLI lines under 'dynamic-access-policy-record <name>' into structured fields."""
    entry: dict[str, Any] = {"name": name}
    network_acls: list[str] = []
    extra_attrs: list[str] = []
    top, web = _split_cli_lines(lines)
    if web or any(ln.strip() == "webvpn" for ln in lines):
        entry["webvpn"] = _webvpn_to_yaml(web)
    for raw in top:
        ln = _norm(raw)
        if not ln:
            continue
        if ln.startswith("description "):
            entry["description"] = _unquote_dap_text(ln[len("description ") :])
        elif ln.startswith("priority "):
            val = ln[len("priority ") :].strip()
            if val.isdigit():
                entry["priority"] = int(val)
            else:
                extra_attrs.append(ln)
        elif ln.startswith("action "):
            val = ln[len("action ") :].strip()
            if val in _VALID_ACTIONS:
                entry["action"] = val
            else:
                extra_attrs.append(ln)
        elif ln.startswith("user-message "):
            entry["user_message"] = _unquote_dap_text(ln[len("user-message ") :])
        elif ln.startswith("network-acl "):
            network_acls.append(ln[len("network-acl ") :].strip())
        else:
            extra_attrs.append(ln)
    if network_acls:
        entry["network_acls"] = network_acls
    if extra_attrs:
        entry["attributes"] = extra_attrs
    return entry


def _selection_to_yaml(xrec: DapXmlRecord) -> dict[str, Any]:
    """Convert a parsed DapXmlRecord into the YAML 'selection' mapping."""
    rec = xrec.normalized()
    sel: dict[str, Any] = {"logical_op": rec.logical_op}
    if rec.criteria:
        crit_list: list[dict[str, Any]] = []
        for crit in rec.criteria:
            attrs_out: list[dict[str, Any]] = []
            for attr in crit.attributes:
                a_dict: dict[str, Any] = {
                    "name": attr.name,
                    "value": attr.value,
                    "operator": attr.operator,
                }
                if attr.type == "caseless":
                    a_dict["caseless"] = True
                elif attr.type:
                    a_dict["type"] = attr.type
                attrs_out.append(a_dict)
            crit_list.append({"match": crit.match, "attributes": attrs_out})
        sel["criteria"] = crit_list
    if rec.lua:
        sel["lua"] = rec.lua
    return sel


class DapPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA Dynamic Access Policies (CLI + disk0:/dap.xml)."""

    name = "dap"
    depends_on: tuple[str, ...] = ("access-list", "group-policy", "tunnel-group")
    field_references = (
        FieldReference(target_section="access-list", extractor=_extract_dap_acl_refs),
    )

    def __init__(self) -> None:
        super().__init__()
        self._pending_xml: str | None = None
        self._pending_xml_file: str | None = None

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA dap section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "prune_unmanaged": {"type": "boolean", "default": True},
                "ignore": {"type": "array", "items": {"type": "string", "minLength": 1}},
                "dap_xml_file": {"type": "string", "minLength": 1},
                "dap_xml_content": {"type": "string", "minLength": 1},
                "records": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "state": {"type": "string", "enum": ["present", "absent"]},
                            "description": {"type": "string"},
                            "priority": {"type": "integer", "minimum": 0},
                            "action": {
                                "type": "string",
                                "enum": ["continue", "terminate", "quarantine"],
                            },
                            "user_message": {"type": "string"},
                            "network_acls": {"type": "array", "items": {"type": "string"}},
                            "attributes": {"type": "array", "items": {"type": "string"}},
                            "webvpn": {
                                "type": "object",
                                "additionalProperties": False,
                                "properties": {
                                    "appl_acls": {
                                        "type": "array",
                                        "items": {"type": "string", "minLength": 1},
                                    },
                                    "url_list": {
                                        "type": "object",
                                        "additionalProperties": False,
                                        "properties": {
                                            "none": {"type": "boolean"},
                                            "values": {
                                                "type": "array",
                                                "items": {"type": "string", "minLength": 1},
                                            },
                                        },
                                    },
                                    "port_forward": {
                                        "type": "object",
                                        "additionalProperties": False,
                                        "properties": {
                                            "mode": {
                                                "type": "string",
                                                "enum": ["enable", "disable", "auto-start"],
                                            },
                                            "lists": {
                                                "type": "array",
                                                "items": {"type": "string", "minLength": 1},
                                            },
                                        },
                                    },
                                    "file_browsing": {
                                        "type": "string",
                                        "enum": ["enable", "disable"],
                                    },
                                    "file_entry": {
                                        "type": "string",
                                        "enum": ["enable", "disable"],
                                    },
                                    "http_proxy": {
                                        "type": "string",
                                        "enum": ["enable", "disable", "auto-start"],
                                    },
                                    "url_entry": {
                                        "type": "string",
                                        "enum": ["enable", "disable"],
                                    },
                                    "svc_ask": {
                                        "type": "object",
                                        "additionalProperties": False,
                                        "properties": {
                                            "mode": {"type": "string", "enum": ["enable", "none"]},
                                            "default": {
                                                "type": "string",
                                                "enum": ["svc", "webvpn"],
                                            },
                                        },
                                    },
                                    "always_on_vpn": {
                                        "type": "string",
                                        "enum": ["disable", "profile-setting"],
                                    },
                                    "attributes": {"type": "array", "items": {"type": "string"}},
                                },
                            },
                            "selection": {
                                "type": "object",
                                "additionalProperties": False,
                                "properties": {
                                    "logical_op": {
                                        "type": "string",
                                        "enum": ["and", "or"],
                                        "default": "and",
                                    },
                                    "criteria": {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "additionalProperties": False,
                                            "properties": {
                                                "match": {
                                                    "type": "string",
                                                    "enum": [
                            "match-all",
                            "match-any",
                            "match-none",
                        ],
                                                    "default": "match-all",
                                                },
                                                "attributes": {
                                                    "type": "array",
                                                    "items": {
                                                        "type": "object",
                                                        "additionalProperties": False,
                                                        "required": ["name", "value"],
                                                        "properties": {
                                                            "name": {
                                                                "type": "string",
                                                                "minLength": 1,
                                                            },
                                                            "value": {"type": "string"},
                                                            "operator": {
                                                                "type": "string",
                                                                "enum": [
                                                                    "EQ",
                                                                    "NE",
                                                                    "LT",
                                                                    "LE",
                                                                    "GT",
                                                                    "GE",
                                                                ],
                                                                "default": "EQ",
                                                            },
                                                            "type": {
                                                                "type": "string",
                                                                "enum": [
                                                                    "",
                                                                    "string",
                                                                    "caseless",
                                                                    "integer",
                                                                    "hex",
                                                                    "version",
                                                                ],
                                                            },
                                                            "caseless": {"type": "boolean"},
                                                        },
                                                    },
                                                },
                                            },
                                        },
                                    },
                                    "lua": {"type": "string", "minLength": 1},
                                },
                            },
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
            return [ValidationIssue(section=self.name, message="dap section must be a mapping")]

        has_raw = _uses_raw_xml(desired)
        has_structured = _uses_structured_selection(desired)

        if desired.get("dap_xml_file") and desired.get("dap_xml_content") is not None:
            issues.append(
                ValidationIssue(
                    section=self.name,
                    message="Specify only one of 'dap_xml_file' or 'dap_xml_content'",
                )
            )
        if has_raw and has_structured:
            issues.append(
                ValidationIssue(
                    section=self.name,
                    message=(
                        "Cannot mix legacy 'dap_xml_file'/'dap_xml_content' with structured "
                        "per-record 'selection'; use one mode or the other"
                    ),
                )
            )

        xml_content = desired.get("dap_xml_content")
        if desired.get("dap_xml_file"):
            p = Path(desired["dap_xml_file"])
            if not p.exists():
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path="dap_xml_file",
                        message=f"DAP XML file not found: {p}",
                    )
                )
            else:
                xml_content = p.read_text(encoding="utf-8")

        parsed_raw: ParsedDapXml | None = None
        if xml_content is not None:
            try:
                ET.fromstring(xml_content)
            except ET.ParseError as exc:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path="dap_xml_content",
                        message=f"Invalid dap.xml XML syntax: {exc}",
                    )
                )
            else:
                parsed_raw = parse_dap_xml(xml_content)

        seen: set[str] = set()
        present_cli_names: set[str] = set()
        for idx, rec in enumerate(desired.get("records") or []):
            if not isinstance(rec, dict):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"records[{idx}]",
                        message="DAP record must be a mapping",
                    )
                )
                continue
            name = rec.get("name", "")
            if name in seen:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"records[{idx}].name",
                        message=f"Duplicate DAP record {name!r}",
                    )
                )
            seen.add(name)
            state = rec.get("state", "present")
            if state == "absent" and name in _BUILTIN_DAP_RECORDS:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=f"records[{idx}].name",
                        message=f"Cannot delete built-in DAP record {name!r}",
                    )
                )
            if state != "absent":
                present_cli_names.add(name)

            wv = rec.get("webvpn")
            if wv is not None:
                wpath = f"records[{idx}].webvpn"
                if not isinstance(wv, dict):
                    issues.append(
                        ValidationIssue(
                            section=self.name, path=wpath, message="webvpn must be a mapping"
                        )
                    )
                else:
                    ul = wv.get("url_list")
                    if isinstance(ul, dict) and ul.get("none") and ul.get("values"):
                        issues.append(
                            ValidationIssue(
                                section=self.name,
                                path=f"{wpath}.url_list",
                                message="url_list: 'none' and 'values' are mutually exclusive",
                            )
                        )
                    pf = wv.get("port_forward")
                    if isinstance(pf, dict):
                        if pf.get("lists") and pf.get("mode") not in {"enable", "auto-start"}:
                            issues.append(
                                ValidationIssue(
                                    section=self.name,
                                    path=f"{wpath}.port_forward",
                                    message=(
                                        "port_forward lists require mode 'enable' or 'auto-start'"
                                    ),
                                )
                            )
                        if pf.get("mode") in {"enable", "auto-start"} and not pf.get("lists"):
                            issues.append(
                                ValidationIssue(
                                    section=self.name,
                                    path=f"{wpath}.port_forward",
                                    message=(
                                        "port_forward mode 'enable'/'auto-start' needs at least "
                                        "one list in 'lists' (the ASA rejects it otherwise)"
                                    ),
                                )
                            )
                    for extra in rec.get("attributes") or []:
                        if isinstance(extra, str) and extra.strip() == "webvpn":
                            issues.append(
                                ValidationIssue(
                                    section=self.name,
                                    path=f"records[{idx}].attributes",
                                    message=(
                                        "Declare the DAP webvpn block under 'webvpn', not in "
                                        "raw 'attributes'"
                                    ),
                                )
                            )

            sel_chk = rec.get("selection")
            if isinstance(sel_chk, dict):
                for cidx, crit in enumerate(sel_chk.get("criteria") or []):
                    if not isinstance(crit, dict):
                        continue
                    for aidx, attr in enumerate(crit.get("attributes") or []):
                        if not isinstance(attr, dict) or not attr.get("name"):
                            continue
                        aname = str(attr["name"])
                        if not _known_attribute_name(aname):
                            issues.append(
                                ValidationIssue(
                                    section=self.name,
                                    severity="warning",
                                    path=(
                                        f"records[{idx}].selection.criteria[{cidx}]"
                                        f".attributes[{aidx}].name"
                                    ),
                                    message=(
                                        f"DAP attribute {aname!r} is not in the documented "
                                        "Cisco AAA/endpoint attribute list; it is still "
                                        "written to disk0:/dap.xml as-is"
                                    ),
                                )
                            )

            sel = rec.get("selection")
            if sel is not None:
                if not isinstance(sel, dict):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"records[{idx}].selection",
                            message="selection must be a mapping",
                        )
                    )
                    continue
                lop = sel.get("logical_op", "and")
                if lop not in _VALID_LOGICAL_OPS:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"records[{idx}].selection.logical_op",
                            message=(
                                f"logical_op must be one of {sorted(_VALID_LOGICAL_OPS)}, "
                                f"got {lop!r}"
                            ),
                        )
                    )
                for cidx, crit in enumerate(sel.get("criteria") or []):
                    if not isinstance(crit, dict):
                        issues.append(
                            ValidationIssue(
                                section=self.name,
                                path=f"records[{idx}].selection.criteria[{cidx}]",
                                message="criterion must be a mapping",
                            )
                        )
                        continue
                    match_mode = crit.get("match", "match-all")
                    if match_mode not in _VALID_MATCH_MODES:
                        issues.append(
                            ValidationIssue(
                                section=self.name,
                                path=f"records[{idx}].selection.criteria[{cidx}].match",
                                message=(
                                    f"criteria match must be one of {sorted(_VALID_MATCH_MODES)}, "
                                    f"got {match_mode!r}"
                                ),
                            )
                        )
                    for aidx, attr in enumerate(crit.get("attributes") or []):
                        apath = f"records[{idx}].selection.criteria[{cidx}].attributes[{aidx}]"
                        if not isinstance(attr, dict):
                            issues.append(
                                ValidationIssue(
                                    section=self.name,
                                    path=apath,
                                    message="attribute must be a mapping",
                                )
                            )
                            continue
                        if not attr.get("name"):
                            issues.append(
                                ValidationIssue(
                                    section=self.name,
                                    path=f"{apath}.name",
                                    message="attribute name is required",
                                )
                            )
                        op = attr.get("operator", "EQ")
                        if op not in _VALID_OPERATORS:
                            issues.append(
                                ValidationIssue(
                                    section=self.name,
                                    path=f"{apath}.operator",
                                    message=(
                                        f"operator must be one of {sorted(_VALID_OPERATORS)}, "
                                        f"got {op!r}"
                                    ),
                                )
                            )
                        if "type" in attr and "caseless" in attr:
                            issues.append(
                                ValidationIssue(
                                    section=self.name,
                                    path=apath,
                                    message="Specify either 'type' or 'caseless', not both",
                                )
                            )
                        if "type" in attr and attr["type"] not in _VALID_ATTR_TYPES:
                            issues.append(
                                ValidationIssue(
                                    section=self.name,
                                    path=f"{apath}.type",
                                    message=(
                                        "attribute type must be one of "
                                        f"{sorted(_VALID_ATTR_TYPES)}, "
                                        f"got {attr['type']!r}"
                                    ),
                                )
                            )

        # CLI <-> XML consistency check when raw XML uses standard <dapName><value> records
        if parsed_raw is not None and parsed_raw.records and "records" in desired:
            xml_names = {n for n in parsed_raw.records if n not in _BUILTIN_DAP_RECORDS}
            cli_names = {n for n in present_cli_names if n not in _BUILTIN_DAP_RECORDS}
            for missing_cli in sorted(xml_names - cli_names):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path="dap_xml_content",
                        message=(
                            f"DAP record {missing_cli!r} is defined in dap.xml but missing "
                            "from CLI 'records'"
                        ),
                    )
                )
            for missing_xml in sorted(cli_names - xml_names):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path="records",
                        message=(
                            f"DAP record {missing_xml!r} is defined in CLI 'records' but missing "
                            "from dap.xml"
                        ),
                    )
                )

        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        cli_out = session.send_command("show running-config dynamic-access-policy-record")
        records = parse_dap_records(cli_out)
        # Read disk0:/dap.xml without raising if file does not yet exist
        xml_out = session.send_command("more disk0:/dap.xml", check=False)
        if not xml_out or "%Error" in xml_out or "ERROR:" in xml_out:
            xml_live = ""
        else:
            xml_live = xml_out
        return {"records": records, "dap_xml": xml_live}

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        self._pending_xml = None
        self._pending_xml_file = None
        changes: list[Change] = []

        prune_unmanaged = bool(desired.get("prune_unmanaged", True))
        ignore_patterns = [p for p in (desired.get("ignore") or []) if isinstance(p, str)]
        live_records: dict[str, list[str]] = dict(current.get("records") or {})
        live_xml = current.get("dap_xml") or ""
        live_parsed = parse_dap_xml(live_xml)

        # 1. Check disk0:/dap.xml (raw mode OR structured mode)
        if _uses_raw_xml(desired):
            want_xml = _resolve_raw_xml(desired)
            if want_xml is not None:
                want_canon = _canonical_xml(want_xml)
                live_canon = _canonical_xml(live_xml)
                if want_canon != live_canon:
                    self._pending_xml = want_xml
                    self._pending_xml_file = desired.get("dap_xml_file")
                    action = ChangeAction.ADD if not live_canon else ChangeAction.UPDATE
                    scp_cmd = (
                        f"! scp dap.xml -> disk0:/dap.xml (sha256:{_sha256_short(want_canon)})"
                    )
                    cmds = [scp_cmd, "dynamic-access-policy-config activate"]
                    changes.append(
                        self.make_change(
                            action=action,
                            section=self.name,
                            target="disk0:/dap.xml",
                            commands=cmds,
                            before=[f"sha256:{_sha256_short(live_canon)}"] if live_canon else [],
                            after=[f"sha256:{_sha256_short(want_canon)}"],
                            phase="forward",
                            risks=[
                                RiskFlag(
                                    code="SCP_TRANSFER",
                                    severity=RiskSeverity.LOW,
                                    message="Uploading disk0:/dap.xml via SCP and activating DAP",
                                    section=self.name,
                                    commands=cmds,
                                )
                            ],
                        )
                    )
        else:
            # Structured mode runs when any record declares 'selection', OR when
            # live disk0:/dap.xml already exists and records are being managed/pruned.
            structured_active = _uses_structured_selection(desired)
            declared_names_for_xml = {
                r["name"] for r in (desired.get("records") or []) if isinstance(r, dict)
            }
            absent_names_for_xml = {
                r["name"]
                for r in (desired.get("records") or [])
                if isinstance(r, dict) and r.get("state", "present") == "absent"
            }
            live_xml_needs_prune = bool(live_parsed.records) and (
                bool(absent_names_for_xml & set(live_parsed.records))
                or (
                    prune_unmanaged
                    and "records" in desired
                    and any(
                        n not in declared_names_for_xml
                        and n not in _BUILTIN_DAP_RECORDS
                        and not any(matches_ignore_pattern(n, pat) for pat in ignore_patterns)
                        for n in live_parsed.records
                    )
                )
            )

            if structured_active or live_xml_needs_prune:
                xml_rec_list = _build_structured_xml_records(
                    desired, live_parsed.records, prune_unmanaged, ignore_patterns
                )
                want_map = {r.name: r.normalized() for r in xml_rec_list}
                before_lines, diff_lines = diff_dap_xml(live_parsed.records, want_map)
                # Also rewrite if live file was unparseable XML
                if diff_lines or live_parsed.parse_error is not None:
                    want_xml = generate_dap_xml(xml_rec_list)
                    want_canon = _canonical_xml(want_xml)
                    self._pending_xml = want_xml
                    self._pending_xml_file = None
                    action = (
                        ChangeAction.ADD
                        if not live_xml.strip()
                        else ChangeAction.UPDATE
                    )
                    scp_cmd = (
                        f"! scp dap.xml -> disk0:/dap.xml (sha256:{_sha256_short(want_canon)})"
                    )
                    diff_comments = [f"! {ln}" for ln in diff_lines]
                    cmds = [*diff_comments, scp_cmd, "dynamic-access-policy-config activate"]
                    after_lines = diff_lines or [f"sha256:{_sha256_short(want_canon)}"]
                    changes.append(
                        self.make_change(
                            action=action,
                            section=self.name,
                            target="disk0:/dap.xml",
                            commands=cmds,
                            before=before_lines,
                            after=after_lines,
                            phase="forward",
                            risks=[
                                RiskFlag(
                                    code="SCP_TRANSFER",
                                    severity=RiskSeverity.LOW,
                                    message="Uploading disk0:/dap.xml via SCP and activating DAP",
                                    section=self.name,
                                    commands=cmds,
                                )
                            ],
                        )
                    )

        # 2. Check dynamic-access-policy-record CLI blocks
        declared_names: set[str] = set()
        for rec in desired.get("records") or []:
            name = rec["name"]
            declared_names.add(name)
            state = rec.get("state", "present")
            live = live_records.get(name)

            if state == "absent":
                if live is None:
                    continue
                cmds = [f"no dynamic-access-policy-record {name}"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"dynamic-access-policy-record {name}",
                        commands=cmds,
                        before=[f"dynamic-access-policy-record {name}", *_cli_display_lines(live)],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="REMOVAL",
                                severity=RiskSeverity.MEDIUM,
                                message=f"Removing DAP record {name}",
                                section=self.name,
                                commands=cmds,
                            )
                        ],
                    )
                )
                continue

            want_lines = _build_record_lines(rec)
            if live is None:
                cmds = _cli_add_commands(name, want_lines)
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=f"dynamic-access-policy-record {name}",
                        commands=cmds,
                        before=[],
                        after=cmds[:-1],
                        phase="forward",
                    )
                )
            elif _canonical_cli_set(want_lines) != _canonical_cli_set(live):
                cmds = _cli_update_commands(name, live, want_lines)
                changes.append(
                    self.make_change(
                        action=ChangeAction.UPDATE,
                        section=self.name,
                        target=f"dynamic-access-policy-record {name}",
                        commands=cmds,
                        before=[
                            f"dynamic-access-policy-record {name}",
                            *_cli_display_lines(live),
                        ],
                        after=[
                            f"dynamic-access-policy-record {name}",
                            *_cli_display_lines(want_lines),
                        ],
                        phase="forward",
                    )
                )

        if prune_unmanaged and (
            "records" in desired
            or (not desired.get("dap_xml_file") and desired.get("dap_xml_content") is None)
        ):
            for name in sorted(live_records):
                if name in declared_names or name in _BUILTIN_DAP_RECORDS:
                    continue
                if any(matches_ignore_pattern(name, pat) for pat in ignore_patterns):
                    continue
                live = live_records[name]
                cmds = [f"no dynamic-access-policy-record {name}"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=f"dynamic-access-policy-record {name}",
                        commands=cmds,
                        before=[f"dynamic-access-policy-record {name}", *_cli_display_lines(live)],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="REMOVAL",
                                severity=RiskSeverity.HIGH,
                                message=f"Removing undeclared DAP record {name}",
                                section=self.name,
                                commands=cmds,
                            )
                        ],
                    )
                )

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        cli_cmds: list[str] = []
        needs_scp = False
        for change in plan.changes:
            if change.target == "disk0:/dap.xml":
                needs_scp = True
            else:
                cli_cmds.extend(change.commands)

        outputs: list[str] = []
        try:
            # Apply CLI dynamic-access-policy-record changes before activating dap.xml
            if cli_cmds:
                outputs.append(session.send_config(cli_cmds))
            if needs_scp:
                if self._pending_xml_file:
                    session.file_transfer(
                        source_file=self._pending_xml_file,
                        dest_file="dap.xml",
                        direction="put",
                    )
                elif self._pending_xml is not None:
                    with tempfile.NamedTemporaryFile(
                        mode="w", suffix=".xml", encoding="utf-8", delete=True
                    ) as tmp:
                        tmp.write(self._pending_xml)
                        tmp.flush()
                        session.file_transfer(
                            source_file=tmp.name,
                            dest_file="dap.xml",
                            direction="put",
                        )
                act_out = session.send_command("dynamic-access-policy-config activate", check=False)
                if act_out:
                    outputs.append(act_out)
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
            output="\n".join(o for o in outputs if o),
        )

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict):
            return None, [], []
        out: dict[str, Any] = {}
        warnings: list[str] = []
        records_raw: dict[str, list[str]] = current.get("records") or {}
        xml_live = (current.get("dap_xml") or "").strip()

        by_name: dict[str, dict[str, Any]] = {}
        for name in sorted(records_raw):
            by_name[name] = _parse_cli_record_to_yaml(name, list(records_raw[name] or []))

        if xml_live:
            parsed = parse_dap_xml(xml_live)
            if parsed.parse_error or parsed.unknown_elements:
                reason = (
                    f"XML parse error: {parsed.parse_error}"
                    if parsed.parse_error
                    else "unmodelled elements: " + ", ".join(sorted(set(parsed.unknown_elements)))
                )
                warnings.append(
                    f"dap: disk0:/dap.xml could not be fully modelled ({reason}); "
                    "exported in raw 'dap_xml_content' mode."
                )
                out["dap_xml_content"] = xml_live
            else:
                for name, xrec in parsed.records.items():
                    norm_xrec = xrec.normalized()
                    is_default_builtin = (
                        name in _BUILTIN_DAP_RECORDS
                        and norm_xrec.logical_op == "and"
                        and not norm_xrec.criteria
                        and not norm_xrec.lua
                        and not norm_xrec.action
                    )
                    if name not in by_name:
                        if is_default_builtin:
                            continue
                        by_name[name] = {"name": name}
                    if not is_default_builtin:
                        by_name[name]["selection"] = _selection_to_yaml(norm_xrec)
                        if norm_xrec.action and "action" not in by_name[name]:
                            by_name[name]["action"] = norm_xrec.action

        if by_name:
            out["records"] = [by_name[k] for k in sorted(by_name)]
        return (out if out else None), [], warnings
