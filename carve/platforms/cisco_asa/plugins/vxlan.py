"""Tier-2 plugin for Cisco ASA VXLAN (vxlan port, nve 1, interface vniN).

Owns:
- Global VXLAN UDP port: 'vxlan port <number>'
- VTEP NVE instance: 'nve 1' (encapsulation vxlan, source-interface, peer ip,
  mcast-group)
- VNI interfaces: 'interface vni<N>' (description, segment-id, vtep-nve,
  nameif, security-level, ip address, bridge-group, shutdown)

Supported on both hardware ASA and ASAv (including KVM/VMware/AWS/Azure).
"""

from __future__ import annotations

import re
from typing import Any

from carve.core.confirmations import (
    GuardedOperation,
    check_confirmation,
    format_guarded_error,
)
from carve.core.errors import ConfigError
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
    is_valid_netmask,
    parse_indented_blocks,
)
from carve.transport.session import SessionProtocol

_VXLAN_PORT_RE = re.compile(r"^vxlan\s+port\s+(\d+)$")
_VNI_HEADER_RE = re.compile(r"^interface\s+vni\s*(\d+)$", re.IGNORECASE)


def parse_vxlan(output: str) -> dict[str, Any]:
    """Parse running-config for vxlan port, nve 1, and interface vni<N>."""
    state: dict[str, Any] = {
        "port": None,
        "nve": None,
        "vni_interfaces": {},
    }
    for raw in (output or "").splitlines():
        line = raw.strip()
        if m := _VXLAN_PORT_RE.match(line):
            state["port"] = int(m.group(1))

    nve_blocks = parse_indented_blocks(output, "nve ")
    if nve_blocks:
        header, children = nve_blocks[0]
        nve_id_str = header[len("nve ") :].strip()
        nve_id = int(nve_id_str) if nve_id_str.isdigit() else 1
        nve: dict[str, Any] = {
            "id": nve_id,
            "encapsulation": None,
            "source_interface": None,
            "peer_ip": None,
            "mcast_group": None,
        }
        for line in children:
            if line.startswith("encapsulation "):
                nve["encapsulation"] = line[len("encapsulation ") :].strip()
            elif line.startswith("source-interface "):
                nve["source_interface"] = line[len("source-interface ") :].strip()
            elif line.startswith("peer ip "):
                nve["peer_ip"] = line[len("peer ip ") :].strip()
            elif line.startswith("mcast-group "):
                nve["mcast_group"] = line[len("mcast-group ") :].strip()
        state["nve"] = nve

    for header, children in parse_indented_blocks(output, "interface "):
        m = _VNI_HEADER_RE.match(header.strip())
        if not m:
            continue
        vni_id = int(m.group(1))
        vni: dict[str, Any] = {
            "id": vni_id,
            "description": None,
            "segment_id": None,
            "vtep_nve": None,
            "nameif": None,
            "security_level": None,
            "ip_address": None,
            "netmask": None,
            "standby_ip": None,
            "bridge_group": None,
            "shutdown": False,
        }
        for line in children:
            if line == "shutdown":
                vni["shutdown"] = True
            elif line == "no shutdown":
                vni["shutdown"] = False
            elif line.startswith("description "):
                vni["description"] = line[len("description ") :].strip()
            elif line.startswith("segment-id "):
                val = line[len("segment-id ") :].strip()
                if val.isdigit():
                    vni["segment_id"] = int(val)
            elif line.startswith("vtep-nve "):
                val = line[len("vtep-nve ") :].strip()
                if val.isdigit():
                    vni["vtep_nve"] = int(val)
            elif line.startswith("nameif "):
                vni["nameif"] = line[len("nameif ") :].strip()
            elif line.startswith("security-level "):
                val = line[len("security-level ") :].strip()
                if val.isdigit():
                    vni["security_level"] = int(val)
            elif line.startswith("bridge-group "):
                val = line[len("bridge-group ") :].strip()
                if val.isdigit():
                    vni["bridge_group"] = int(val)
            elif line.startswith("ip address "):
                parts = line.split()
                if len(parts) >= 4:
                    vni["ip_address"] = parts[2]
                    vni["netmask"] = parts[3]
                    if len(parts) >= 6 and parts[4] == "standby":
                        vni["standby_ip"] = parts[5]
        state["vni_interfaces"][vni_id] = vni
    return state


class VxlanPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA VXLAN (vxlan port, nve 1, interface vniN)."""

    name = "vxlan"
    depends_on: tuple[str, ...] = ("interface",)
    field_references: tuple[FieldReference, ...] = (
        FieldReference(
            target_section="interface",
            target_field="nameif",
            extractor=lambda desired: VxlanPlugin._extract_source_interface_refs(desired),
        ),
        FieldReference(
            target_section="interface",
            target_field="name",
            extractor=lambda desired: VxlanPlugin._extract_vni_bvi_refs(desired),
        ),
    )

    @staticmethod
    def _extract_source_interface_refs(desired: Any) -> list[ExtractedReference]:
        if not isinstance(desired, dict):
            return []
        nve = desired.get("nve")
        if not isinstance(nve, dict) or nve.get("state", "present") == "absent":
            return []
        src = nve.get("source_interface")
        if isinstance(src, str) and src:
            return [
                ExtractedReference(
                    value=src,
                    item=f"nve {nve.get('id', 1)}",
                    field="source_interface",
                    path="nve.source_interface",
                )
            ]
        return []

    @staticmethod
    def _extract_vni_bvi_refs(desired: Any) -> list[ExtractedReference]:
        if not isinstance(desired, dict):
            return []
        refs: list[ExtractedReference] = []
        for idx, item in enumerate(desired.get("vni_interfaces") or []):
            if not isinstance(item, dict) or item.get("state", "present") == "absent":
                continue
            bg = item.get("bridge_group")
            if isinstance(bg, int) and not isinstance(bg, bool):
                refs.append(
                    ExtractedReference(
                        value=f"BVI{bg}",
                        item=f"vni{item.get('id', idx)}",
                        field="bridge_group",
                        path=f"vni_interfaces[{idx}].bridge_group",
                    )
                )
        return refs

    def schema(self) -> dict[str, Any]:
        nve_schema = {
            "type": ["object", "null"],
            "additionalProperties": False,
            "properties": {
                "id": {"type": "integer", "enum": [1], "default": 1},
                "state": {"type": "string", "enum": ["present", "absent"]},
                "encapsulation": {"type": ["string", "null"], "enum": ["vxlan", None]},
                "source_interface": {"type": ["string", "null"], "minLength": 1},
                "peer_ip": {"type": ["string", "null"]},
                "mcast_group": {"type": ["string", "null"]},
            },
        }
        vni_schema = {
            "type": "object",
            "additionalProperties": False,
            "required": ["id"],
            "properties": {
                "id": {"type": "integer", "minimum": 1, "maximum": 10000},
                "state": {"type": "string", "enum": ["present", "absent"]},
                "description": {"type": ["string", "null"]},
                "segment_id": {"type": ["integer", "null"], "minimum": 1, "maximum": 16777215},
                "vtep_nve": {"type": ["integer", "null"], "enum": [1, None]},
                "nameif": {"type": ["string", "null"], "maxLength": 48},
                "security_level": {"type": ["integer", "null"], "minimum": 0, "maximum": 100},
                "ip_address": {"type": ["string", "null"]},
                "netmask": {"type": ["string", "null"]},
                "standby_ip": {"type": ["string", "null"]},
                "bridge_group": {"type": ["integer", "null"], "minimum": 1, "maximum": 250},
                "shutdown": {"type": "boolean"},
            },
        }
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA vxlan section",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "port": {"type": ["integer", "null"], "minimum": 1024, "maximum": 65535},
                "nve": nve_schema,
                "vni_interfaces": {"type": "array", "items": vni_schema},
                "confirm_remove": {"type": "array", "items": {"type": "string"}},
            },
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, dict):
            return [ValidationIssue(section=self.name, message="vxlan section must be a mapping")]

        nve = desired.get("nve")
        if isinstance(nve, dict) and nve.get("state", "present") == "present":
            if nve.get("peer_ip") and not is_valid_ipv4(nve["peer_ip"]):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        message=f"Invalid peer_ip {nve['peer_ip']!r}",
                        path="nve.peer_ip",
                    )
                )
            if nve.get("mcast_group") and not is_valid_ipv4(nve["mcast_group"]):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        message=f"Invalid mcast_group {nve['mcast_group']!r}",
                        path="nve.mcast_group",
                    )
                )

        seen_ids: set[int] = set()
        for idx, item in enumerate(desired.get("vni_interfaces") or []):
            vid = item.get("id")
            if vid in seen_ids:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        message=f"Duplicate VNI interface id {vid}",
                        path=f"vni_interfaces[{idx}].id",
                    )
                )
            else:
                seen_ids.add(vid)
            if item.get("ip_address") and not is_valid_ipv4(item["ip_address"]):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        message=f"Invalid ip_address {item['ip_address']!r} on vni{vid}",
                        path=f"vni_interfaces[{idx}].ip_address",
                    )
                )
            if item.get("netmask") and not is_valid_netmask(item["netmask"]):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        message=f"Invalid netmask {item['netmask']!r} on vni{vid}",
                        path=f"vni_interfaces[{idx}].netmask",
                    )
                )
            if bool(item.get("ip_address")) != bool(item.get("netmask")):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        message=f"vni{vid}: ip_address and netmask must be set together",
                        path=f"vni_interfaces[{idx}]",
                    )
                )
            if item.get("ip_address") and item.get("bridge_group") is not None:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        message=f"vni{vid}: cannot set both ip_address and bridge_group",
                        path=f"vni_interfaces[{idx}]",
                    )
                )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        # Fetch both nve/vxlan and vni interfaces from running-config.
        output = session.send_command("show running-config")
        return parse_vxlan(output)

    def plan(
        self,
        desired: Any,
        current: dict[str, Any],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        confirmations = context.confirm_removals if context else {}
        matched = context.matched_confirmations if context else None
        changes: list[Change] = []
        unconfirmed: list[GuardedOperation] = []

        # 1. Global vxlan port
        # ASA 9.20 hides the default UDP port (4789) from 'show running-config'.
        default_vxlan_port = 4789
        live_port = current.get("port")
        effective_live_port = live_port if live_port is not None else default_vxlan_port
        if "port" in desired:
            desired_port = desired["port"]
            if desired_port is not None and desired_port != effective_live_port:
                cmd = f"vxlan port {desired_port}"
                action = ChangeAction.ADD if live_port is None else ChangeAction.UPDATE
                risks = (
                    [
                        RiskFlag(
                            code="VXLAN_DISRUPTION",
                            severity=RiskSeverity.HIGH,
                            message="Changing global vxlan port interrupts active VXLAN tunnels",
                            section=self.name,
                            commands=[cmd],
                        )
                    ]
                    if live_port is not None
                    else []
                )
                changes.append(
                    self.make_change(
                        action=action,
                        section=self.name,
                        target="vxlan port",
                        commands=[cmd],
                        before=[f"vxlan port {live_port}"] if live_port else [],
                        after=[cmd],
                        phase="forward",
                        risks=risks,
                    )
                )
            elif desired_port is None and live_port not in (None, default_vxlan_port):
                cmd = "no vxlan port"
                if not check_confirmation(confirmations, self.name, "port", matched):
                    unconfirmed.append(
                        GuardedOperation(
                            section=self.name,
                            item="port",
                            reason=(
                                "Resetting global vxlan port to default interrupts active "
                                "VXLAN tunnels."
                            ),
                            commands=(cmd,),
                        )
                    )
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target="vxlan port",
                        commands=[cmd],
                        before=[f"vxlan port {current['port']}"],
                        after=[],
                        phase="reverse",
                        risks=[
                            RiskFlag(
                                code="VXLAN_DISRUPTION",
                                severity=RiskSeverity.HIGH,
                                message=(
                                        "Resetting vxlan port to default interrupts active "
                                        "VXLAN tunnels"
                                    ),
                                section=self.name,
                                commands=[cmd],
                            )
                        ],
                    )
                )

        # 2. VTEP NVE instance (nve 1)
        if "nve" in desired and desired["nve"] is not None:
            des_nve = desired["nve"]
            nve_id = des_nve.get("id", 1)
            live_nve = current.get("nve")
            if des_nve.get("state") == "absent":
                if live_nve is not None:
                    cmd = f"no nve {nve_id}"
                    nve_item = f"nve{nve_id}"
                    if not check_confirmation(confirmations, self.name, nve_item, matched):
                        unconfirmed.append(
                            GuardedOperation(
                                section=self.name,
                                item=nve_item,
                                reason=(
                                    f"Deleting nve {nve_id} tears down the VXLAN VTEP "
                                    "and drops all VXLAN tunnels."
                                ),
                                commands=(cmd,),
                            )
                        )
                    changes.append(
                        self.make_change(
                            action=ChangeAction.DELETE,
                            section=self.name,
                            target=f"nve {nve_id}",
                            commands=[cmd],
                            before=[f"nve {nve_id}"],
                            after=[],
                            phase="reverse",
                            risks=[
                                RiskFlag(
                                    code="VXLAN_DISRUPTION",
                                    severity=RiskSeverity.HIGH,
                                    message=f"Deleting nve {nve_id} tears down the VXLAN VTEP",
                                    section=self.name,
                                    commands=[cmd],
                                )
                            ],
                        )
                    )
            else:
                sub: list[str] = []
                lv = live_nve or {}
                if "encapsulation" in des_nve and des_nve["encapsulation"] != lv.get(
                    "encapsulation"
                ):
                    if des_nve["encapsulation"]:
                        sub.append(f" encapsulation {des_nve['encapsulation']}")
                    elif lv.get("encapsulation"):
                        sub.append(f" no encapsulation {lv['encapsulation']}")
                if "source_interface" in des_nve and des_nve["source_interface"] != lv.get(
                    "source_interface"
                ):
                    if des_nve["source_interface"]:
                        sub.append(f" source-interface {des_nve['source_interface']}")
                    elif lv.get("source_interface"):
                        sub.append(" no source-interface")
                if "peer_ip" in des_nve and des_nve["peer_ip"] != lv.get("peer_ip"):
                    if des_nve["peer_ip"]:
                        sub.append(f" peer ip {des_nve['peer_ip']}")
                    elif lv.get("peer_ip"):
                        sub.append(" no peer ip")
                if "mcast_group" in des_nve and des_nve["mcast_group"] != lv.get("mcast_group"):
                    if des_nve["mcast_group"]:
                        sub.append(f" mcast-group {des_nve['mcast_group']}")
                    elif lv.get("mcast_group"):
                        sub.append(" no mcast-group")
                if live_nve is None or sub:
                    cmds = [f"nve {nve_id}", *sub, "exit"]
                    changes.append(
                        self.make_change(
                            action=ChangeAction.ADD if live_nve is None else ChangeAction.UPDATE,
                            section=self.name,
                            target=f"nve {nve_id}",
                            commands=cmds,
                            before=[f"nve {nve_id}"] if live_nve else [],
                            after=cmds,
                            phase="forward",
                        )
                    )

        # 3. VNI interfaces
        live_vnis: dict[int, dict[str, Any]] = current.get("vni_interfaces") or {}
        for item in desired.get("vni_interfaces") or []:
            vid = item["id"]
            live = live_vnis.get(vid)
            if item.get("state") == "absent":
                if live is not None:
                    cmd = f"no interface vni{vid}"
                    vni_item = f"vni{vid}"
                    if not check_confirmation(confirmations, self.name, vni_item, matched):
                        unconfirmed.append(
                            GuardedOperation(
                                section=self.name,
                                item=vni_item,
                                reason=(
                                    f"Deleting interface vni{vid} drops VXLAN segment traffic."
                                ),
                                commands=(cmd,),
                            )
                        )
                    changes.append(
                        self.make_change(
                            action=ChangeAction.DELETE,
                            section=self.name,
                            target=f"interface vni{vid}",
                            commands=[cmd],
                            before=[f"interface vni{vid}"],
                            metadata={"nameif": live["nameif"]} if live.get("nameif") else {},
                            after=[],
                            phase="reverse",
                            risks=[
                                RiskFlag(
                                    code="VXLAN_DISRUPTION",
                                    severity=RiskSeverity.HIGH,
                                    message=(
                                        f"Deleting interface vni{vid} drops VXLAN segment traffic"
                                    ),
                                    section=self.name,
                                    commands=[cmd],
                                )
                            ],
                        )
                    )
                continue

            sub = []
            lv = live or {}
            if "description" in item and item["description"] != lv.get("description"):
                if item["description"]:
                    sub.append(f" description {item['description']}")
                elif lv.get("description"):
                    sub.append(" no description")
            if "segment_id" in item and item["segment_id"] != lv.get("segment_id"):
                if item["segment_id"] is not None:
                    sub.append(f" segment-id {item['segment_id']}")
                elif lv.get("segment_id") is not None:
                    sub.append(" no segment-id")
            if "vtep_nve" in item and item["vtep_nve"] != lv.get("vtep_nve"):
                if item["vtep_nve"] is not None:
                    sub.append(f" vtep-nve {item['vtep_nve']}")
                elif lv.get("vtep_nve") is not None:
                    sub.append(" no vtep-nve")
            if "bridge_group" in item and item["bridge_group"] != lv.get("bridge_group"):
                if item["bridge_group"] is not None:
                    sub.append(f" bridge-group {item['bridge_group']}")
                elif lv.get("bridge_group") is not None:
                    sub.append(f" no bridge-group {lv['bridge_group']}")
            if "nameif" in item and item["nameif"] != lv.get("nameif"):
                if item["nameif"]:
                    sub.append(f" nameif {item['nameif']}")
                elif lv.get("nameif"):
                    sub.append(" no nameif")
                    if item.get("security_level") is None and lv.get("security_level") is not None:
                        sub.append(" no security-level")
            if "security_level" in item and item["security_level"] != lv.get("security_level"):
                if item["security_level"] is not None:
                    sub.append(f" security-level {item['security_level']}")
            if "ip_address" in item or "netmask" in item or "standby_ip" in item:
                des_ip = item.get("ip_address")
                des_mask = item.get("netmask")
                des_stby = item.get("standby_ip")
                if (
                    des_ip != lv.get("ip_address")
                    or des_mask != lv.get("netmask")
                    or des_stby != lv.get("standby_ip")
                ):
                    if des_ip and des_mask:
                        cmd = f" ip address {des_ip} {des_mask}"
                        if des_stby:
                            cmd += f" standby {des_stby}"
                        sub.append(cmd)
                    elif lv.get("ip_address"):
                        sub.append(" no ip address")
            if "shutdown" in item and bool(item["shutdown"]) != bool(lv.get("shutdown", False)):
                sub.append(" shutdown" if item["shutdown"] else " no shutdown")

            if live is None or sub:
                cmds = [f"interface vni{vid}", *sub, "exit"]
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD if live is None else ChangeAction.UPDATE,
                        section=self.name,
                        target=f"interface vni{vid}",
                        commands=cmds,
                        before=[f"interface vni{vid}"] if live else [],
                        after=cmds,
                        phase="forward",
                    )
                )

        if not changes:
            return self.empty_plan(self.name)
        if unconfirmed:
            raise ConfigError(format_guarded_error([], unconfirmed))

        return SectionPlan(section=self.name, tier=2, changes=changes)

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict):
            return None, [], []
        has_any = bool(
            current.get("port") is not None
            or current.get("nve")
            or current.get("vni_interfaces")
        )
        if not has_any:
            return None, [], []
        out: dict[str, Any] = {}
        if current.get("port") is not None:
            out["port"] = current["port"]
        if current.get("nve"):
            nve = current["nve"]
            nve_out: dict[str, Any] = {"id": nve.get("id", 1)}
            for k in ("encapsulation", "source_interface", "peer_ip", "mcast_group"):
                if nve.get(k):
                    nve_out[k] = nve[k]
            out["nve"] = nve_out
        if current.get("vni_interfaces"):
            vnis = []
            for vid in sorted(current["vni_interfaces"]):
                v = current["vni_interfaces"][vid]
                entry: dict[str, Any] = {"id": vid}
                for k in (
                    "description",
                    "segment_id",
                    "vtep_nve",
                    "bridge_group",
                    "nameif",
                    "security_level",
                    "ip_address",
                    "netmask",
                    "standby_ip",
                ):
                    if v.get(k) is not None:
                        entry[k] = v[k]
                entry["shutdown"] = bool(v.get("shutdown"))
                vnis.append(entry)
            out["vni_interfaces"] = vnis
        return out, [], []
