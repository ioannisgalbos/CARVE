"""Tier-2 plugin for Cisco ASA WebVPN / AnyConnect configuration.

Manages the 'webvpn' block (enabled interfaces, AnyConnect images, AnyConnect
profiles, tunnel-group-list, certificate-group-map) and stages missing local
profile/image files onto disk0: via SCP before referencing them in CLI.
"""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from carve.core.confirmations import (
    GuardedOperation,
    check_confirmation,
    format_guarded_error,
)
from carve.core.errors import CarveError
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
from carve.core.references import ExtractedReference, FieldReference
from carve.platforms.cisco_asa.plugins._common import AsaTier2Plugin, parse_indented_blocks
from carve.transport.session import SessionProtocol

_ANYCONNECT_NS = "http://schemas.xmlsoap.org/encoding/"
_SHA512_RE = re.compile(r"verify\s+/SHA-512\s+\([^)]*\)\s*=\s*([0-9a-fA-F]{128})")
_HASH_CACHE: dict[tuple[str, int, int], str] = {}


def _local_sha512(path: str) -> str | None:
    """SHA-512 of a local file, cached by path, mtime and size."""
    try:
        st = Path(path).stat()
    except OSError:
        return None
    key = (str(Path(path).resolve()), st.st_mtime_ns, st.st_size)
    cached = _HASH_CACHE.get(key)
    if cached is not None:
        return cached
    digest = hashlib.sha512()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    value = digest.hexdigest()
    _HASH_CACHE[key] = value
    return value


def _parse_sha512(output: str) -> str | None:
    m = _SHA512_RE.search(output or "")
    return m.group(1).lower() if m else None


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def validate_profile_xml(text: str) -> tuple[list[str], list[str], list[str]]:
    """Validate an AnyConnect/Secure Client profile.

    Returns (errors, warnings, usergroups).
    """
    errors: list[str] = []
    warnings: list[str] = []
    groups: list[str] = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        return [f"profile is not well-formed XML: {exc}"], warnings, groups
    if root.tag != f"{{{_ANYCONNECT_NS}}}AnyConnectProfile":
        errors.append(
            "root element must be <AnyConnectProfile> in namespace "
            f"{_ANYCONNECT_NS} (got {root.tag!r})"
        )
    names: dict[str, int] = {}
    for entry in root.iter():
        if _local_name(entry.tag) != "HostEntry":
            continue
        children = {_local_name(c.tag): c for c in entry}
        for field in ("HostName", "HostAddress"):
            child = children.get(field)
            if child is None or not (child.text or "").strip():
                errors.append(f"HostEntry is missing a non-empty <{field}>")
        for field in ("HostAddress", "HostName", "UserGroup"):
            child = children.get(field)
            if child is None or child.text is None:
                continue
            if child.text != child.text.strip():
                errors.append(f"<{field}> has leading or trailing whitespace: {child.text!r}")
        host = children.get("HostName")
        if host is not None and (host.text or "").strip():
            key = host.text.strip()
            names[key] = names.get(key, 0) + 1
        ug = children.get("UserGroup")
        if ug is not None and (ug.text or "").strip():
            groups.append(ug.text.strip())
    for name, count in names.items():
        if count > 1:
            warnings.append(f"duplicate HostName {name!r} ({count} entries)")
    return errors, warnings, groups


def _declared_group_names(sections: dict[str, Any]) -> set[str] | None:
    tg = sections.get("tunnel-group") if sections else None
    if tg is None:
        return None
    items = tg
    if isinstance(tg, dict):
        items = tg.get("tunnel_groups") or tg.get("groups") or []
    names: set[str] = set()
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict):
                continue
            for key in ("group_aliases", "group_urls"):
                for val in item.get(key) or []:
                    if isinstance(val, str) and val.strip():
                        names.add(val.strip())
                        names.add(val.strip().rstrip("/").rsplit("/", 1)[-1])
    return names


def _parent_dir(path: str) -> str | None:
    rest = path.split(":/", 1)[-1].lstrip("/")
    if "/" not in rest:
        return None
    fs = path.split(":", 1)[0] if ":" in path else "disk0"
    return f"{fs}:/{rest.rsplit('/', 1)[0]}"


def _file_on_device(path: str, current: dict[str, Any]) -> bool:
    """True when the declared file is present in the fetched disk listings."""
    name = _disk_basename(path)
    hashes = current.get("file_hashes") or {}
    if path in hashes or name in hashes:
        return True
    parent = _parent_dir(path)
    listings = current.get("dir_listings") or {}
    listing = listings.get(parent, "") if parent else (current.get("disk_listing") or "")
    for line in listing.splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[-1] == name:
            return True
    return False


_IMAGE_RE = re.compile(r"^anyconnect\s+image\s+(\S+)(?:\s+(\d+))?$")
_PROFILE_RE = re.compile(r"^anyconnect\s+profiles\s+(\S+)\s+(\S+)$")
_CERT_MAP_RE = re.compile(r"^certificate-group-map\s+(\S+)\s+(\d+)\s+(\S+)$")


def _norm(text: str) -> str:
    return " ".join(text.strip().split())


def _disk_basename(path: str) -> str:
    return path.split(":/")[-1].lstrip("/")


def parse_webvpn(output: str) -> dict[str, Any]:
    """Parse 'show running-config webvpn' into structured state."""
    state: dict[str, Any] = {
        "enable_interfaces": [],
        "anyconnect_enable": False,
        "tunnel_group_list_enable": False,
        "anyconnect_images": [],
        "anyconnect_profiles": [],
        "certificate_group_maps": [],
        "extra_lines": [],
    }
    blocks = parse_indented_blocks(output, "webvpn")
    for header, children in blocks:
        if header.strip() != "webvpn":
            continue
        for raw in children:
            line = _norm(raw)
            if line.startswith("enable "):
                iface = line[len("enable ") :].strip()
                if iface not in state["enable_interfaces"]:
                    state["enable_interfaces"].append(iface)
            elif line == "anyconnect enable":
                state["anyconnect_enable"] = True
            elif line == "tunnel-group-list enable":
                state["tunnel_group_list_enable"] = True
            elif m_img := _IMAGE_RE.match(line):
                state["anyconnect_images"].append(
                    {
                        "path": m_img.group(1),
                        "order": int(m_img.group(2)) if m_img.group(2) else 1,
                    }
                )
            elif m_prof := _PROFILE_RE.match(line):
                state["anyconnect_profiles"].append(
                    {"name": m_prof.group(1), "path": m_prof.group(2)}
                )
            elif m_cm := _CERT_MAP_RE.match(line):
                state["certificate_group_maps"].append(
                    {
                        "cert_map": m_cm.group(1),
                        "priority": int(m_cm.group(2)),
                        "tunnel_group": m_cm.group(3),
                    }
                )
            else:
                state["extra_lines"].append(line)
    return state


def _extract_webvpn_tg_refs(desired: Any) -> list[ExtractedReference]:
    if not isinstance(desired, dict):
        return []
    out: list[ExtractedReference] = []
    for idx, item in enumerate(desired.get("certificate_group_maps") or []):
        if not isinstance(item, dict):
            continue
        tg = item.get("tunnel_group")
        if isinstance(tg, str) and tg:
            out.append(
                ExtractedReference(
                    value=tg,
                    item=str(item.get("cert_map") or f"certificate_group_maps[{idx}]"),
                    field="tunnel_group",
                    path=f"certificate_group_maps[{idx}].tunnel_group",
                )
            )
    return out


class WebvpnPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA WebVPN and AnyConnect."""

    name = "webvpn"
    depends_on: tuple[str, ...] = ("interface", "tunnel-group", "cert-map", "group-policy")
    field_references = (
        FieldReference(target_section="tunnel-group", extractor=_extract_webvpn_tg_refs),
    )

    def __init__(self) -> None:
        super().__init__()
        self._pending_uploads: list[tuple[str, str]] = []

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA webvpn section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "enable_interfaces": {"type": "array", "items": {"type": "string"}},
                "anyconnect_enable": {"type": "boolean"},
                "tunnel_group_list_enable": {"type": "boolean"},
                "anyconnect_images": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["path"],
                        "properties": {
                            "path": {"type": "string", "minLength": 1},
                            "order": {"type": "integer", "minimum": 1},
                            "local_path": {"type": "string"},
                            "state": {"type": "string", "enum": ["present", "absent"]},
                            "delete_file": {"type": "boolean"},
                        },
                    },
                },
                "anyconnect_profiles": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name", "path"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "path": {"type": "string", "minLength": 1},
                            "local_path": {"type": "string"},
                            "state": {"type": "string", "enum": ["present", "absent"]},
                            "delete_file": {"type": "boolean"},
                        },
                    },
                },
                "certificate_group_maps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["cert_map", "priority", "tunnel_group"],
                        "properties": {
                            "cert_map": {"type": "string", "minLength": 1},
                            "priority": {"type": "integer", "minimum": 1, "maximum": 65535},
                            "tunnel_group": {"type": "string", "minLength": 1},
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
            return [ValidationIssue(section=self.name, message="webvpn section must be a mapping")]

        known_groups = _declared_group_names(getattr(context, "sections", {}) or {})
        for field in ("anyconnect_images", "anyconnect_profiles"):
            for idx, item in enumerate(desired.get(field) or []):
                if not isinstance(item, dict):
                    continue
                path = item.get("path", "")
                if not (path.startswith("disk0:/") or path.startswith("flash:/")):
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"{field}[{idx}].path",
                            message=(
                                "ASA file path must start with 'disk0:/' "
                                f"or 'flash:/' (got {path!r})"
                            ),
                        )
                    )
                local_path = item.get("local_path")
                if not local_path:
                    continue
                if not Path(local_path).is_file():
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"{field}[{idx}].local_path",
                            message=f"Local file not found for SCP staging: {local_path}",
                        )
                    )
                    continue
                if field != "anyconnect_profiles":
                    continue
                try:
                    text = Path(local_path).read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError) as exc:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"{field}[{idx}].local_path",
                            message=f"Cannot read profile XML: {exc}",
                        )
                    )
                    continue
                errors, warnings, groups = validate_profile_xml(text)
                for msg in errors:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"{field}[{idx}].local_path",
                            message=msg,
                        )
                    )
                for msg in warnings:
                    issues.append(
                        ValidationIssue(
                            section=self.name,
                            path=f"{field}[{idx}].local_path",
                            message=msg,
                            severity="warning",
                        )
                    )
                if known_groups is not None:
                    for group in groups:
                        if group not in known_groups:
                            issues.append(
                                ValidationIssue(
                                    section=self.name,
                                    path=f"{field}[{idx}].local_path",
                                    message=(
                                        f"UserGroup {group!r} does not match a declared "
                                        "tunnel-group group-alias or group-url"
                                    ),
                                    severity="warning",
                                )
                            )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        webvpn_out = session.send_command("show running-config all webvpn")
        state = parse_webvpn(webvpn_out)
        dir_out = session.send_command("dir disk0:", check=False)
        state["disk_listing"] = dir_out or ""
        state["dir_listings"] = {"disk0:": dir_out or ""}
        hashes: dict[str, str] = {}
        dirs: list[str] = []

        def _scan(prefix: str, listing: str) -> None:
            for line in (listing or "").splitlines():
                parts = line.split()
                if len(parts) < 6:
                    continue
                name = parts[-1]
                if parts[1].startswith("d"):
                    dirs.append(f"{prefix}/{name}")
                    continue
                if not parts[1].startswith("-"):
                    continue
                full = f"{prefix}/{name}"
                out = session.send_command(f"verify /sha-512 {full}", check=False)
                digest = _parse_sha512(out or "")
                if digest:
                    hashes[full] = digest
                    if prefix == "disk0:":
                        hashes[name] = digest

        _scan("disk0:", dir_out or "")
        for directory in list(dirs):
            sub = session.send_command(f"dir {directory}", check=False) or ""
            state["dir_listings"][directory] = sub
            _scan(directory, sub)
        state["directories"] = dirs
        state["file_hashes"] = hashes
        return state

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        self._pending_uploads.clear()
        changes: list[Change] = []
        disk_listing = current.get("disk_listing") or ""

        # Stage local files that are missing on disk0: or whose SHA-512 differs.
        hashes = current.get("file_hashes") or {}
        listings = current.get("dir_listings") or {}
        for field in ("anyconnect_images", "anyconnect_profiles"):
            for item in desired.get(field) or []:
                if not isinstance(item, dict) or item.get("state", "present") == "absent":
                    continue
                parent = _parent_dir(item.get("path", ""))
                if parent:
                    known_dirs = current.get("directories") or []
                    if parent not in known_dirs and parent not in listings:
                        raise CarveError(
                            f"Declared path {item['path']} is in {parent}, "
                            "which does not exist on the device"
                        )
                local_path = item.get("local_path")
                if not local_path or not Path(local_path).is_file():
                    continue
                remote_name = _disk_basename(item["path"])
                local_hash = _local_sha512(local_path)
                remote_hash = hashes.get(item["path"]) or hashes.get(remote_name)
                if parent:
                    listing = listings.get(parent) or ""
                    present = remote_hash is not None or remote_name in listing
                else:
                    present = remote_hash is not None or remote_name in disk_listing
                if present and remote_hash and local_hash and remote_hash == local_hash:
                    continue
                if present and remote_hash is None and remote_name in disk_listing:
                    # Hash unavailable: keep previous missing-only behaviour.
                    continue
                if present and local_hash and remote_hash and remote_hash != local_hash:
                    action = ChangeAction.UPDATE
                    reason = "content differs"
                elif not present:
                    action = ChangeAction.ADD
                    reason = "missing on device"
                else:
                    continue
                cmd = f"! scp {local_path} -> {item['path']}"
                severity = (
                    RiskSeverity.HIGH if field == "anyconnect_images" else RiskSeverity.MEDIUM
                )
                if action == ChangeAction.ADD and field == "anyconnect_profiles":
                    severity = RiskSeverity.LOW
                if action == ChangeAction.ADD and field == "anyconnect_images":
                    severity = RiskSeverity.HIGH
                changes.append(
                    self.make_change(
                        action=action,
                        section=self.name,
                        target=item["path"],
                        commands=[cmd],
                        before=[item["path"]] if present else [],
                        after=[item["path"]],
                        phase="forward",
                        risks=[
                            RiskFlag(
                                code="SCP_TRANSFER",
                                severity=severity,
                                message=(
                                    f"Uploading {remote_name} to disk0: via SCP ({reason})"
                                ),
                                section=self.name,
                                commands=[cmd],
                            )
                        ],
                    )
                )

        # Compute webvpn CLI delta
        absent_files: list[tuple[str, str]] = []
        sub_cmds: list[str] = []
        if "enable_interfaces" in desired:
            want_if = set(desired["enable_interfaces"] or [])
            live_if = set(current.get("enable_interfaces") or [])
            for iface in sorted(want_if - live_if):
                sub_cmds.append(f" enable {iface}")
            for iface in sorted(live_if - want_if):
                sub_cmds.append(f" no enable {iface}")

        if "anyconnect_images" in desired:
            want_imgs = [
                (i["path"], int(i.get("order", idx + 1)))
                for idx, i in enumerate(desired["anyconnect_images"] or [])
                if isinstance(i, dict) and i.get("state", "present") != "absent"
            ]
            for i in desired["anyconnect_images"] or []:
                if isinstance(i, dict) and i.get("state") == "absent" and i.get("delete_file"):
                    if _file_on_device(i["path"], current):
                        absent_files.append(("image", i["path"]))
            live_imgs = [
                (i["path"], int(i.get("order", 1)))
                for i in (current.get("anyconnect_images") or [])
            ]
            for path, order in live_imgs:
                if (path, order) not in want_imgs:
                    sub_cmds.append(f" no anyconnect image {path} {order}")
            for path, order in want_imgs:
                if (path, order) not in live_imgs:
                    sub_cmds.append(f" anyconnect image {path} {order}")

        if "anyconnect_profiles" in desired:
            want_profs = [
                (p["name"], p["path"])
                for p in (desired["anyconnect_profiles"] or [])
                if isinstance(p, dict) and p.get("state", "present") != "absent"
            ]
            for p in desired["anyconnect_profiles"] or []:
                if isinstance(p, dict) and p.get("state") == "absent" and p.get("delete_file"):
                    if _file_on_device(p["path"], current):
                        absent_files.append(("profile", p["path"]))
            live_profs = [
                (p["name"], p["path"]) for p in (current.get("anyconnect_profiles") or [])
            ]
            for name, path in live_profs:
                if (name, path) not in want_profs:
                    sub_cmds.append(f" no anyconnect profiles {name} {path}")
            for name, path in want_profs:
                if (name, path) not in live_profs:
                    sub_cmds.append(f" anyconnect profiles {name} {path}")

        if "anyconnect_enable" in desired:
            want_ac = bool(desired["anyconnect_enable"])
            if want_ac != bool(current.get("anyconnect_enable")):
                sub_cmds.append(" anyconnect enable" if want_ac else " no anyconnect enable")

        if "tunnel_group_list_enable" in desired:
            want_tgl = bool(desired["tunnel_group_list_enable"])
            if want_tgl != bool(current.get("tunnel_group_list_enable")):
                sub_cmds.append(
                    " tunnel-group-list enable" if want_tgl else " no tunnel-group-list enable"
                )

        if "certificate_group_maps" in desired:
            want_cm = [
                (c["cert_map"], int(c["priority"]), c["tunnel_group"])
                for c in (desired["certificate_group_maps"] or [])
            ]
            live_cm = [
                (c["cert_map"], int(c["priority"]), c["tunnel_group"])
                for c in (current.get("certificate_group_maps") or [])
            ]
            for cm, prio, tg in live_cm:
                if (cm, prio, tg) not in want_cm:
                    sub_cmds.append(f" no certificate-group-map {cm} {prio} {tg}")
            for cm, prio, tg in want_cm:
                if (cm, prio, tg) not in live_cm:
                    sub_cmds.append(f" certificate-group-map {cm} {prio} {tg}")

        if sub_cmds:
            cmds = ["webvpn", *sub_cmds, "exit"]
            is_new = not current.get("enable_interfaces") and not current.get("anyconnect_enable")
            changes.append(
                self.make_change(
                    action=ChangeAction.ADD if is_new else ChangeAction.UPDATE,
                    section=self.name,
                    target="webvpn",
                    commands=cmds,
                    before=[],
                    after=cmds[:-1],
                    phase="forward",
                    risks=[
                        RiskFlag(
                            code="VPN_ACCESS",
                            severity=RiskSeverity.MEDIUM,
                            message="Modifying WebVPN / AnyConnect configuration",
                            section=self.name,
                            commands=cmds,
                        )
                    ],
                )
            )

        if absent_files:
            confirmations = context.confirm_removals if context else {}
            matched = context.matched_confirmations if context else None
            unconfirmed: list[GuardedOperation] = []
            del_cmds: list[str] = []
            for kind, path in absent_files:
                item_name = _disk_basename(path)
                cmd = f"! delete /noconfirm {path}"
                del_cmds.append(cmd)
                if not check_confirmation(confirmations, self.name, item_name, matched):
                    unconfirmed.append(
                        GuardedOperation(
                            section=self.name,
                            item=item_name,
                            reason=f"Deleting {kind} file {path} from the device",
                            commands=(cmd,),
                        )
                    )
            if unconfirmed:
                raise CarveError(format_guarded_error([], unconfirmed))
            changes.append(
                self.make_change(
                    action=ChangeAction.DELETE,
                    section=self.name,
                    target="disk0 files",
                    commands=del_cmds,
                    before=del_cmds,
                    after=[],
                    phase="reverse",
                    risks=[
                        RiskFlag(
                            code="FILE_DELETE",
                            severity=RiskSeverity.HIGH,
                            message="Deleting AnyConnect image or profile files from disk0:",
                            section=self.name,
                            commands=del_cmds,
                        )
                    ],
                )
            )

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        cli_cmds: list[str] = []
        uploads: list[tuple[str, str]] = []
        deletes: list[str] = []
        for change in plan.changes:
            for cmd in change.commands:
                if cmd.startswith("! scp "):
                    spec = cmd[len("! scp ") :]
                    local_path, remote = spec.split(" -> ", 1)
                    uploads.append((local_path, remote))
                elif cmd.startswith("! delete "):
                    deletes.append(cmd[len("! ") :])
                else:
                    cli_cmds.append(cmd)
        try:
            for local_path, remote in uploads:
                dest = remote.split(":/", 1)[-1].lstrip("/")
                session.file_transfer(
                    source_file=local_path,
                    dest_file=dest,
                    direction="put",
                )
            output = session.send_config(cli_cmds) if cli_cmds else ""
            for cmd in deletes:
                session.send_command(cmd, check=False)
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
        if not isinstance(current, dict):
            return None, [], []
        out: dict[str, Any] = {}
        if current.get("enable_interfaces"):
            out["enable_interfaces"] = list(current["enable_interfaces"])
        if current.get("anyconnect_enable"):
            out["anyconnect_enable"] = True
        if current.get("tunnel_group_list_enable"):
            out["tunnel_group_list_enable"] = True
        if current.get("anyconnect_images"):
            out["anyconnect_images"] = [dict(img) for img in current["anyconnect_images"]]
        if current.get("anyconnect_profiles"):
            out["anyconnect_profiles"] = [dict(p) for p in current["anyconnect_profiles"]]
        if current.get("certificate_group_maps"):
            out["certificate_group_maps"] = [
                dict(m) for m in current["certificate_group_maps"]
            ]
        return (out if out else None), [], []
