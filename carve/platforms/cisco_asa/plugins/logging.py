"""Tier-2 plugin for Cisco ASA syslog logging.

Covers global logging settings, destinations (level or logging list), logging
lists, per-message overrides, rate limits, device-id, mail addresses, flash/FTP
buffer wrap and every `logging host` option (UDP/TCP, TLS `secure`,
`format emblem`, `reference-identity`, `analytics`, per-host timestamp).

`show running-config logging` hides defaults, so absent lines are compared
against the ASA defaults (facility 20, buffer-size 4096, queue 512,
asdm-buffer-size 100, hide username enabled, ...). `hosts`, `lists`,
`messages`, `rate_limits`, `classes`, `history_rate_limits` and
`recipient_addresses` are authoritative when present in YAML.

`hosts[].name` and `hosts[].collector` are documentation metadata only:
they never emit CLI and never take part in drift comparison.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from typing import Any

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
from carve.core.references import matches_ignore_pattern
from carve.platforms.cisco_asa.plugins._common import AsaTier2Plugin, is_asa_masked
from carve.transport.session import SessionProtocol

LEVELS: tuple[str, ...] = (
    "emergencies",
    "alerts",
    "critical",
    "errors",
    "warnings",
    "notifications",
    "informational",
    "debugging",
)
DESTINATIONS: tuple[str, ...] = (
    "console",
    "monitor",
    "buffered",
    "trap",
    "history",
    "asdm",
    "mail",
)
CLASSES: frozenset[str] = frozenset(
    {
        "auth",
        "bfd",
        "bgp",
        "bridge",
        "ca",
        "citrix",
        "config",
        "csd",
        "cts",
        "dap",
        "eigrp",
        "ha",
        "idb",
        "ids",
        "ip",
        "ipaa",
        "ipv6",
        "multicast",
        "np",
        "object-group-search",
        "ospf",
        "pbr",
        "rip",
        "rm",
        "routing",
        "rule-engine",
        "session",
        "sla",
        "snmp",
        "ssl",
        "svc",
        "sys",
        "tag-switching",
        "vm",
        "vpdn",
        "vpn",
        "vpnc",
        "vpnfo",
        "vpnlb",
        "webfo",
        "webvpn",
    }
)
COLLECTORS: tuple[str, ...] = (
    "splunk",
    "qradar",
    "sentinel",
    "elastic",
    "graylog",
    "arcsight",
    "syslog-ng",
    "rsyslog",
    "generic",
)
DEVICE_ID_TYPES: tuple[str, ...] = (
    "hostname",
    "ipaddress",
    "string",
    "context-name",
    "cluster-id",
)
MAX_HOSTS = 16
DEFAULTS: dict[str, Any] = {
    "facility": 20,
    "buffer_size": 4096,
    "queue": 512,
    "asdm_buffer_size": 100,
    "flash_maximum_allocation": 51200,
    "flash_minimum_free": 3076,
    "hide_username": True,
}
INT_RANGES: dict[str, tuple[int, int]] = {
    "facility": (16, 23),
    "buffer_size": (4096, 52428800),
    "queue": (0, 8192),
    "asdm_buffer_size": (100, 512),
    "flash_maximum_allocation": (4, 8370192),
    "flash_minimum_free": (0, 8370192),
}
INT_CLI = {
    "facility": "facility",
    "buffer_size": "buffer-size",
    "queue": "queue",
    "asdm_buffer_size": "asdm-buffer-size",
    "flash_maximum_allocation": "flash-maximum-allocation",
    "flash_minimum_free": "flash-minimum-free",
}
BOOL_CLI = {
    "enable": "enable",
    "standby": "standby",
    "emblem": "emblem",
    "permit_hostdown": "permit-hostdown",
    "debug_trace": "debug-trace",
    "flash_bufferwrap": "flash-bufferwrap",
    "ftp_bufferwrap": "ftp-bufferwrap",
    "tcp_block_reduction": "tcp-block-reduction",
}
LIST_KEYS = (
    "hosts",
    "lists",
    "messages",
    "rate_limits",
    "classes",
    "history_rate_limits",
    "recipient_addresses",
)
TOP_KEYS = {
    *BOOL_CLI,
    "timestamp",
    "hide_username",
    *INT_CLI,
    "device_id",
    *DESTINATIONS,
    "from_address",
    "ftp_server",
    *LIST_KEYS,
    "ignore",
}
_DEST_ALT = "|".join(DESTINATIONS)


def norm_level(value: Any) -> str | None:
    """Return the level name for a level name or number, else None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return LEVELS[value] if 0 <= value <= 7 else None
    if isinstance(value, str):
        v = value.strip().lower()
        if v in LEVELS:
            return v
        if len(v) == 1 and v.isdigit():
            return LEVELS[int(v)]
    return None


def _is_ip(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _compress_v6(value: Any) -> Any:
    if isinstance(value, str) and ":" in value:
        try:
            return ipaddress.IPv6Address(value).compressed
        except ValueError:
            return value
    return value


# --------------------------------------------------------------------------- hosts
def parse_host_line(line: str) -> dict[str, Any] | None:
    """Parse one `logging host` line as stored by the ASA.

    Stored forms: protocol is `6/<port>` (TCP) or `17/<port>` (UDP); UDP/514
    without options omits the protocol; `udp/514 format emblem` is stored as
    `format emblem`. Input forms `tcp/<port>` and `udp/<port>` are accepted too.
    """
    text = " ".join(line.strip().split())
    m = re.match(r"^logging host (\S+) (\S+)(.*)$", text)
    if not m:
        return None
    host: dict[str, Any] = {
        "interface": m.group(1),
        "address": _compress_v6(m.group(2)),
        "protocol": "udp",
        "port": None,
        "secure": False,
        "emblem": False,
        "reference_identity": None,
        "analytics": False,
        "lina_logging": False,
        "host_timestamp": None,
    }
    tokens = m.group(3).split()
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        pm = re.match(r"^(tcp|udp|6|17)/(\d+)$", tok)
        if pm:
            host["protocol"] = "tcp" if pm.group(1) in ("tcp", "6") else "udp"
            host["port"] = int(pm.group(2))
        elif tok == "format" and i + 1 < len(tokens) and tokens[i + 1] == "emblem":
            host["emblem"] = True
            i += 1
        elif tok == "secure":
            host["secure"] = True
        elif tok == "reference-identity" and i + 1 < len(tokens):
            host["reference_identity"] = tokens[i + 1]
            i += 1
        elif tok == "analytics":
            host["analytics"] = True
        elif tok == "lina-logging":
            host["lina_logging"] = True
        elif tok == "timestamp" and i + 1 < len(tokens):
            host["host_timestamp"] = tokens[i + 1]
            i += 1
        else:
            return None
        i += 1
    return host


def host_transport(host: dict[str, Any]) -> tuple[str, int]:
    """Return (protocol, port) with ASA defaults applied."""
    proto = host.get("protocol") or "udp"
    port = host.get("port")
    if port is None:
        port = 1470 if proto == "tcp" else 514
    return proto, int(port)


def render_host(host: dict[str, Any], negate: bool = False) -> str:
    """Render the line exactly as `show running-config logging` stores it."""
    proto, port = host_transport(host)
    parts = ["logging host", str(host["interface"]), str(host["address"])]
    analytics = bool(host.get("analytics"))
    ts = host.get("host_timestamp")
    if proto == "tcp":
        parts.append(f"6/{port}")
    elif port != 514 or analytics or ts:
        parts.append(f"17/{port}")
    if host.get("emblem"):
        parts += ["format", "emblem"]
    if host.get("secure"):
        parts.append("secure")
    if host.get("reference_identity"):
        parts += ["reference-identity", str(host["reference_identity"])]
    if analytics:
        parts.append("analytics")
        if host.get("lina_logging"):
            parts.append("lina-logging")
    if ts:
        parts += ["timestamp", str(ts)]
    line = " ".join(parts)
    return f"no {line}" if negate else line


def normalize_desired_host(raw: dict[str, Any]) -> dict[str, Any]:
    """Convert a YAML host entry (transport or protocol/port) to canonical form."""
    host: dict[str, Any] = {
        "interface": raw.get("interface"),
        "address": _compress_v6(raw.get("address")),
        "protocol": raw.get("protocol"),
        "port": raw.get("port"),
        "secure": bool(raw.get("secure", False)),
        "emblem": bool(raw.get("emblem", False)),
        "reference_identity": raw.get("reference_identity"),
        "analytics": bool(raw.get("analytics", False)),
        "lina_logging": bool(raw.get("lina_logging", False)),
        "host_timestamp": raw.get("host_timestamp"),
    }
    transport = raw.get("transport")
    if isinstance(transport, str):
        tm = re.match(r"^(tcp|udp|6|17)/(\d+)$", transport.strip())
        if tm:
            if host["protocol"] is None:
                host["protocol"] = "tcp" if tm.group(1) in ("tcp", "6") else "udp"
            if host["port"] is None:
                host["port"] = int(tm.group(2))
    if host["protocol"] is None:
        host["protocol"] = "tcp" if host["secure"] else "udp"
    host["protocol"], host["port"] = host_transport(host)
    return host


def host_key(host: dict[str, Any]) -> str:
    return render_host(host)


# --------------------------------------------------------------------------- parsing
def parse_logging_config(output: str) -> dict[str, Any]:
    """Parse `show running-config logging` into a structured state."""
    st: dict[str, Any] = {
        "enable": False,
        "timestamp": False,
        "standby": False,
        "emblem": False,
        "permit_hostdown": False,
        "debug_trace": False,
        "hide_username": True,
        "flash_bufferwrap": False,
        "ftp_bufferwrap": False,
        "tcp_block_reduction": False,
        "device_id": None,
        "destinations": {},
        "from_address": None,
        "ftp_server": None,
        "hosts": [],
        "lists": {},
        "messages": {},
        "rate_limits": {},
        "classes": {},
        "history_rate_limits": {},
        "recipient_addresses": {},
        "unparsed": [],
    }
    for key, val in DEFAULTS.items():
        if key != "hide_username":
            st[key] = val
    for raw in (output or "").splitlines():
        line = " ".join(raw.strip().split())
        if not line or line.startswith(("!", ":")):
            continue
        if not (line.startswith("logging ") or line.startswith("no logging ")):
            continue
        if not _parse_line(line, st):
            st["unparsed"].append(line)
    return st


def _list_entry(st: dict[str, Any], name: str) -> dict[str, Any]:
    return st["lists"].setdefault(
        name, {"name": name, "level": None, "messages": [], "classes": []}
    )


def _parse_line(line: str, st: dict[str, Any]) -> bool:
    negated = line.startswith("no ")
    rest = (line[3:] if negated else line)[len("logging ") :]

    simple = {
        "enable": "enable",
        "standby": "standby",
        "emblem": "emblem",
        "permit-hostdown": "permit_hostdown",
        "debug-trace": "debug_trace",
        "flash-bufferwrap": "flash_bufferwrap",
        "ftp-bufferwrap": "ftp_bufferwrap",
        "tcp-block-reduction": "tcp_block_reduction",
    }
    if rest in simple:
        st[simple[rest]] = not negated
        return True
    if rest == "hide username":
        st["hide_username"] = not negated
        return True
    if rest == "timestamp":
        st["timestamp"] = False if negated else True
        return True
    if rest == "timestamp rfc5424":
        st["timestamp"] = False if negated else "rfc5424"
        return True
    m = re.match(
        r"^(facility|buffer-size|queue|asdm-buffer-size|flash-maximum-allocation|"
        r"flash-minimum-free) (\d+)$",
        rest,
    )
    if m:
        key = m.group(1).replace("-", "_")
        st[key] = DEFAULTS[key] if negated else int(m.group(2))
        return True
    if rest.startswith("host "):
        h = parse_host_line(line)
        if h is None or negated:
            return h is not None
        st["hosts"].append(h)
        return True
    m = re.match(r"^device-id (hostname|context-name|cluster-id)$", rest)
    if m:
        st["device_id"] = None if negated else {"type": m.group(1)}
        return True
    m = re.match(r"^device-id ipaddress (\S+)( system)?$", rest)
    if m:
        st["device_id"] = (
            None
            if negated
            else {"type": "ipaddress", "interface": m.group(1), "system": bool(m.group(2))}
        )
        return True
    m = re.match(r"^device-id string (.+)$", rest)
    if m:
        st["device_id"] = None if negated else {"type": "string", "value": m.group(1)}
        return True
    if rest == "device-id":
        if negated:
            st["device_id"] = None
        return True
    m = re.match(rf"^({_DEST_ALT}) (\S+)$", rest)
    if m:
        dest, val = m.group(1), m.group(2)
        if negated:
            st["destinations"].pop(dest, None)
        else:
            st["destinations"][dest] = norm_level(val) or val
        return True
    m = re.match(rf"^({_DEST_ALT})$", rest)
    if m:
        if negated:
            st["destinations"].pop(m.group(1), None)
        return True
    m = re.match(r"^list (\S+) level (\S+)(?: class (\S+))?$", rest)
    if m:
        entry = _list_entry(st, m.group(1))
        lvl = norm_level(m.group(2)) or m.group(2)
        if m.group(3):
            item = {"class": m.group(3), "level": lvl}
            if negated:
                if item in entry["classes"]:
                    entry["classes"].remove(item)
            elif item not in entry["classes"]:
                entry["classes"].append(item)
        else:
            entry["level"] = None if negated else lvl
        return True
    m = re.match(r"^list (\S+) message (\d+(?:-\d+)?)$", rest)
    if m:
        entry = _list_entry(st, m.group(1))
        mid = m.group(2)
        if negated:
            if mid in entry["messages"]:
                entry["messages"].remove(mid)
        elif mid not in entry["messages"]:
            entry["messages"].append(mid)
        return True
    m = re.match(r"^list (\S+)$", rest)
    if m:
        if negated:
            st["lists"].pop(m.group(1), None)
        return True
    m = re.match(r"^message (\d+) level (\S+)$", rest)
    if m:
        mid = int(m.group(1))
        entry = st["messages"].setdefault(mid, {"id": mid})
        if negated:
            entry.pop("level", None)
        else:
            entry["level"] = norm_level(m.group(2)) or m.group(2)
        return True
    m = re.match(r"^message (\d+) standby$", rest)
    if m:
        mid = int(m.group(1))
        st["messages"].setdefault(mid, {"id": mid})["standby"] = not negated
        return True
    m = re.match(r"^message (\d+)$", rest)
    if m:
        mid = int(m.group(1))
        st["messages"].setdefault(mid, {"id": mid})["enabled"] = not negated
        return True
    m = re.match(r"^rate-limit (\d+) (\d+) level (\S+)$", rest)
    if m:
        key = ("level", norm_level(m.group(3)) or m.group(3))
        if negated:
            st["rate_limits"].pop(key, None)
        else:
            st["rate_limits"][key] = {
                "limit": int(m.group(1)),
                "interval": int(m.group(2)),
                "level": key[1],
            }
        return True
    m = re.match(r"^rate-limit (\d+) (\d+) message (\d+)$", rest)
    if m:
        key = ("message", int(m.group(3)))
        if negated:
            st["rate_limits"].pop(key, None)
        else:
            st["rate_limits"][key] = {
                "limit": int(m.group(1)),
                "interval": int(m.group(2)),
                "message": key[1],
            }
        return True
    m = re.match(r"^rate-limit unlimited (?:level (\S+)|message (\d+))$", rest)
    if m:
        key = (
            ("level", norm_level(m.group(1)) or m.group(1))
            if m.group(1)
            else ("message", int(m.group(2)))
        )
        if negated:
            st["rate_limits"].pop(key, None)
        else:
            st["rate_limits"][key] = {"unlimited": True, key[0]: key[1]}
        return True
    m = re.match(r"^rate-limit dynamic block (\d+)$", rest)
    if m:
        if negated:
            st["rate_limits"].pop(("dynamic",), None)
        else:
            st["rate_limits"][("dynamic",)] = {"dynamic_block": int(m.group(1))}
        return True
    m = re.match(rf"^class (\S+) ({_DEST_ALT}) (\S+)$", rest)
    if m:
        key = (m.group(1), m.group(2))
        if negated:
            st["classes"].pop(key, None)
        else:
            st["classes"][key] = {
                "class": m.group(1),
                "destination": m.group(2),
                "level": norm_level(m.group(3)) or m.group(3),
            }
        return True
    m = re.match(r"^history rate-limit (\d+) (\d+) level (\S+)$", rest)
    if m:
        lvl = norm_level(m.group(3)) or m.group(3)
        if negated:
            st["history_rate_limits"].pop(lvl, None)
        else:
            st["history_rate_limits"][lvl] = {
                "limit": int(m.group(1)),
                "interval": int(m.group(2)),
                "level": lvl,
            }
        return True
    m = re.match(r"^from-address (\S+)$", rest)
    if m:
        st["from_address"] = None if negated else m.group(1)
        return True
    m = re.match(r"^recipient-address (\S+)(?: level (\S+))?$", rest)
    if m:
        addr = m.group(1)
        if negated:
            st["recipient_addresses"].pop(addr, None)
        else:
            st["recipient_addresses"][addr] = {
                "address": addr,
                "level": (norm_level(m.group(2)) or m.group(2)) if m.group(2) else "errors",
            }
        return True
    m = re.match(r"^ftp-server (\S+) (\S+) (\S+) (\S+)(?: ([08]) (\S+)| (\S+))?$", rest)
    if m and not negated:
        pw = m.group(6) if m.group(6) is not None else m.group(7)
        st["ftp_server"] = {
            "interface": m.group(1),
            "server": m.group(2),
            "path": m.group(3),
            "username": m.group(4),
            "password": pw,
        }
        return True
    if rest.startswith("ftp-server") and negated:
        st["ftp_server"] = None
        return True
    return False


# --------------------------------------------------------------------------- rendering
def render_device_id(dev: dict[str, Any]) -> str:
    t = dev.get("type")
    if t == "ipaddress":
        suffix = " system" if dev.get("system") else ""
        return f"logging device-id ipaddress {dev.get('interface')}{suffix}"
    if t == "string":
        return f"logging device-id string {dev.get('value')}"
    return f"logging device-id {t}"


def render_rate_limit(rl: dict[str, Any], negate: bool = False) -> str:
    if "dynamic_block" in rl:
        body = f"logging rate-limit dynamic block {rl['dynamic_block']}"
    else:
        target = f"level {rl['level']}" if "level" in rl else f"message {rl['message']}"
        if rl.get("unlimited"):
            body = f"logging rate-limit unlimited {target}"
        else:
            body = f"logging rate-limit {rl['limit']} {rl['interval']} {target}"
    return f"no {body}" if negate else body


def _dest_value(val: Any) -> str:
    return norm_level(val) or str(val)


def _msg_entries(desired: dict[str, Any]) -> tuple[list[Any], list[str]]:
    raw = desired.get("messages")
    if raw is None:
        return [], []
    if isinstance(raw, dict):
        return list(raw.get("entries") or []), [str(x) for x in (raw.get("ignore") or [])]
    return list(raw), []


def _list_items(desired: dict[str, Any], key: str) -> list[Any] | None:
    if key not in desired:
        return None
    val = desired[key]
    if isinstance(val, dict):
        return list(val.get("entries") or [])
    return list(val or [])


class LoggingPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA syslog logging."""

    name = "logging"
    depends_on: tuple[str, ...] = ("interface",)

    def __init__(self) -> None:
        super().__init__()
        self._unmasked: dict[tuple[str, str], list[str]] = {}

    # ------------------------------------------------------------------ schema
    def schema(self) -> dict[str, Any]:
        level = {"type": ["string", "integer"]}
        dest = {"type": ["string", "integer", "null"]}
        host = {
            "type": "object",
            "additionalProperties": False,
            "required": ["interface", "address"],
            "properties": {
                "name": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Free label, e.g. splunk-hf-01 (metadata only, no CLI).",
                },
                "collector": {
                    "type": "string",
                    "enum": list(COLLECTORS),
                    "default": "generic",
                    "description": "Collector type metadata (splunk, qradar, ...); emits no CLI.",
                },
                "interface": {"type": "string", "minLength": 1},
                "address": {"type": "string", "minLength": 1},
                "transport": {"type": "string", "pattern": r"^(tcp|udp|6|17)/\d+$"},
                "protocol": {"type": "string", "enum": ["udp", "tcp"]},
                "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                "secure": {"type": "boolean", "default": False},
                "emblem": {"type": "boolean", "default": False},
                "reference_identity": {"type": "string", "minLength": 1},
                "analytics": {"type": "boolean", "default": False},
                "lina_logging": {"type": "boolean", "default": False},
                "host_timestamp": {"type": "string", "enum": ["legacy", "rfc5424"]},
            },
        }
        props: dict[str, Any] = {
            "enable": {"type": "boolean"},
            "timestamp": {"oneOf": [{"type": "boolean"}, {"type": "string", "enum": ["rfc5424"]}]},
            "standby": {"type": "boolean"},
            "emblem": {"type": "boolean"},
            "permit_hostdown": {"type": "boolean"},
            "debug_trace": {"type": "boolean"},
            "hide_username": {"type": "boolean"},
            "flash_bufferwrap": {"type": "boolean"},
            "ftp_bufferwrap": {"type": "boolean"},
            "tcp_block_reduction": {"type": "boolean"},
        }
        for key, (lo, hi) in INT_RANGES.items():
            props[key] = {"type": "integer", "minimum": lo, "maximum": hi}
        props.update(
            {
                "device_id": {
                    "type": ["object", "null"],
                    "additionalProperties": False,
                    "required": ["type"],
                    "properties": {
                        "type": {"type": "string", "enum": list(DEVICE_ID_TYPES)},
                        "interface": {"type": "string", "minLength": 1},
                        "system": {"type": "boolean"},
                        "value": {"type": "string", "minLength": 1},
                    },
                },
                **{d: dest for d in DESTINATIONS},
                "from_address": {"type": ["string", "null"]},
                "recipient_addresses": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["address"],
                        "properties": {"address": {"type": "string"}, "level": level},
                    },
                },
                "history_rate_limits": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["level"],
                        "properties": {
                            "limit": {"type": "integer"},
                            "interval": {"type": "integer"},
                            "level": level,
                        },
                    },
                },
                "lists": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1, "maxLength": 31},
                            "level": level,
                            "messages": {
                                "type": "array",
                                "items": {"type": ["string", "integer"]},
                            },
                            "classes": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "additionalProperties": False,
                                    "required": ["class", "level"],
                                    "properties": {"class": {"type": "string"}, "level": level},
                                },
                            },
                        },
                    },
                },
                "messages": {
                    "oneOf": [
                        {"type": "array", "items": {"$ref": "#/$defs/message"}},
                        {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {
                                "entries": {
                                    "type": "array",
                                    "items": {"$ref": "#/$defs/message"},
                                },
                                "ignore": {
                                    "type": "array",
                                    "items": {"type": ["string", "integer"]},
                                },
                            },
                        },
                    ]
                },
                "rate_limits": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "limit": {"type": "integer", "minimum": 1},
                            "interval": {"type": "integer", "minimum": 1},
                            "unlimited": {"type": "boolean"},
                            "dynamic_block": {"type": "integer", "minimum": 1, "maximum": 100},
                            "level": level,
                            "message": {"type": "integer"},
                        },
                    },
                },
                "classes": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["class", "destination", "level"],
                        "properties": {
                            "class": {"type": "string"},
                            "destination": {"type": "string", "enum": list(DESTINATIONS)},
                            "level": level,
                        },
                    },
                },
                "ftp_server": {
                    "type": ["object", "null"],
                    "additionalProperties": False,
                    "required": ["interface", "server", "path", "username"],
                    "properties": {
                        "interface": {"type": "string"},
                        "server": {"type": "string"},
                        "path": {"type": "string"},
                        "username": {"type": "string"},
                        "password": {"type": "string"},
                    },
                },
                "hosts": {"type": "array", "items": host},
                "ignore": {"type": "array", "items": {"type": "string"}},
            }
        )
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA logging section",
            "description": (
                "Cisco ASA syslog logging: destinations, hosts (UDP/TCP/TLS), lists, "
                "messages and rate limits."
            ),
            "type": "object",
            "additionalProperties": False,
            "properties": props,
            "$defs": {
                "message": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["id"],
                    "properties": {
                        "id": {"type": "integer"},
                        "enabled": {"type": "boolean"},
                        "level": {"type": ["string", "integer", "null"]},
                        "standby": {"type": "boolean"},
                    },
                }
            },
        }

    # ---------------------------------------------------------------- validate
    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues

        def err(msg: str, path: str | None = None, severity: str = "error") -> None:
            issues.append(
                ValidationIssue(section=self.name, message=msg, path=path, severity=severity)  # type: ignore[arg-type]
            )

        if not isinstance(desired, dict):
            err("logging section must be a mapping")
            return issues
        for key in desired:
            if key not in TOP_KEYS:
                err(f"Unknown logging option {key!r}", str(key))

        ts = desired.get("timestamp")
        if ts is not None and not (isinstance(ts, bool) or ts == "rfc5424"):
            err("timestamp must be true, false or 'rfc5424'", "timestamp")

        dev = desired.get("device_id")
        if isinstance(dev, dict):
            t = dev.get("type")
            if t == "ipaddress" and not dev.get("interface"):
                err("device_id type ipaddress requires 'interface'", "device_id.interface")
            if t == "string" and not dev.get("value"):
                err("device_id type string requires 'value'", "device_id.value")
            if t != "ipaddress" and (dev.get("interface") or dev.get("system")):
                err("'interface'/'system' only apply to device_id type ipaddress", "device_id")
            if t != "string" and dev.get("value"):
                err("'value' only applies to device_id type string", "device_id.value")

        list_names: set[str] = set()
        for idx, lst in enumerate(_list_items(desired, "lists") or []):
            p = f"lists[{idx}]"
            if not isinstance(lst, dict) or not lst.get("name"):
                err("logging list requires a name", p)
                continue
            list_names.add(lst["name"])
            if lst.get("level") is not None and norm_level(lst["level"]) is None:
                err(f"Invalid level {lst['level']!r}", f"{p}.level")
            for midx, mid in enumerate(lst.get("messages") or []):
                if not re.match(r"^\d+(-\d+)?$", str(mid)):
                    err(f"Invalid message id or range {mid!r}", f"{p}.messages[{midx}]")
            for cidx, cl in enumerate(lst.get("classes") or []):
                if not isinstance(cl, dict) or cl.get("class") not in CLASSES:
                    bad = cl.get("class") if isinstance(cl, dict) else cl
                    err(f"Unknown logging class {bad!r}", f"{p}.classes[{cidx}]")
                elif norm_level(cl.get("level")) is None:
                    err(f"Invalid level {cl.get('level')!r}", f"{p}.classes[{cidx}].level")
            if lst.get("level") is None and not lst.get("messages") and not lst.get("classes"):
                err("logging list needs a level, messages or classes", p)

        for d in DESTINATIONS:
            if d not in desired or desired[d] is None:
                continue
            val = desired[d]
            if norm_level(val) is None and "lists" in desired and str(val) not in list_names:
                err(
                    f"{d} {val!r} is neither a level nor a logging list defined in 'lists'",
                    d,
                    "warning",
                )

        entries, ign = _msg_entries(desired)
        for idx, msg in enumerate(entries):
            if not isinstance(msg, dict) or not isinstance(msg.get("id"), int):
                err("message entry requires integer 'id'", f"messages[{idx}]")
                continue
            if msg.get("level") is not None and norm_level(msg["level"]) is None:
                err(f"Invalid level {msg['level']!r}", f"messages[{idx}].level")
        for pat in ign:
            if not pat.strip():
                err("ignore pattern must not be empty", "messages.ignore")

        for idx, rl in enumerate(_list_items(desired, "rate_limits") or []):
            p = f"rate_limits[{idx}]"
            if not isinstance(rl, dict):
                err("rate limit must be a mapping", p)
                continue
            if "dynamic_block" in rl:
                if any(k in rl for k in ("limit", "interval", "level", "message", "unlimited")):
                    err("dynamic_block cannot be combined with other rate-limit fields", p)
                continue
            has_level = "level" in rl
            has_msg = "message" in rl
            if has_level == has_msg:
                err("rate limit needs exactly one of 'level' or 'message'", p)
            if has_level and norm_level(rl["level"]) is None:
                err(f"Invalid level {rl['level']!r}", f"{p}.level")
            if not rl.get("unlimited") and ("limit" not in rl or "interval" not in rl):
                err("rate limit needs 'limit' and 'interval', or 'unlimited: true'", p)

        for idx, cl in enumerate(_list_items(desired, "classes") or []):
            if isinstance(cl, dict):
                if cl.get("class") not in CLASSES:
                    err(f"Unknown logging class {cl.get('class')!r}", f"classes[{idx}].class")
                if norm_level(cl.get("level")) is None:
                    err(f"Invalid level {cl.get('level')!r}", f"classes[{idx}].level")

        for idx, hr in enumerate(_list_items(desired, "history_rate_limits") or []):
            if isinstance(hr, dict) and norm_level(hr.get("level")) is None:
                err(f"Invalid level {hr.get('level')!r}", f"history_rate_limits[{idx}].level")
        for idx, rc in enumerate(_list_items(desired, "recipient_addresses") or []):
            if (
                isinstance(rc, dict)
                and rc.get("level") is not None
                and norm_level(rc["level"]) is None
            ):
                err(f"Invalid level {rc['level']!r}", f"recipient_addresses[{idx}].level")

        ftp = desired.get("ftp_server")
        if isinstance(ftp, dict) and not ftp.get("password"):
            err(
                "ftp_server needs a 'password' (use '{{ secret:<KEY> }}')",
                "ftp_server.password",
                "warning",
            )

        hosts = _list_items(desired, "hosts")
        tcp_hosts: list[str] = []
        splunk_hosts: list[tuple[str, dict[str, Any]]] = []
        seen: dict[str, int] = {}
        for idx, raw in enumerate(hosts or []):
            p = f"hosts[{idx}]"
            if not isinstance(raw, dict):
                err("host must be a mapping", p)
                continue
            if not raw.get("interface") or not raw.get("address"):
                err("host requires 'interface' and 'address'", p)
                continue
            if not _is_ip(raw.get("address")):
                err(
                    f"Host address {raw.get('address')!r} is not a valid IPv4 or IPv6 address",
                    f"{p}.address",
                )
            coll = raw.get("collector", "generic")
            if coll not in COLLECTORS:
                err(
                    f"Unknown collector {coll!r} (expected one of {', '.join(COLLECTORS)})",
                    f"{p}.collector",
                )
            proto = raw.get("protocol")
            port = raw.get("port")
            transport = raw.get("transport")
            if transport is not None:
                tm = re.match(r"^(tcp|udp|6|17)/(\d+)$", str(transport))
                if not tm:
                    err(
                        f"transport must look like 'udp/514' or 'tcp/6514', got {transport!r}",
                        f"{p}.transport",
                    )
                else:
                    tproto = "tcp" if tm.group(1) in ("tcp", "6") else "udp"
                    if proto is not None and proto != tproto:
                        err(f"protocol {proto!r} conflicts with transport {transport!r}", p)
                    if port is not None and port != int(tm.group(2)):
                        err(f"port {port!r} conflicts with transport {transport!r}", p)
                    proto = proto or tproto
                    port = port if port is not None else int(tm.group(2))
            if proto is None:
                proto = "tcp" if raw.get("secure") else "udp"
            if port is not None and not (1 <= int(port) <= 65535):
                err(f"port {port} out of range 1-65535", f"{p}.port")
            if raw.get("secure") and proto != "tcp":
                err("'secure' (TLS) requires TCP transport", p)
            if raw.get("emblem") and proto != "udp":
                err("'emblem' (format emblem) is only supported on UDP", p)
            if raw.get("reference_identity") and not raw.get("secure"):
                err("'reference_identity' requires 'secure: true'", p)
            if raw.get("lina_logging") and not raw.get("analytics"):
                err("'lina_logging' requires 'analytics: true'", p)
            if proto == "tcp" and port is None:
                err(
                    "TCP syslog host has no port; the ASA rejects 'tcp' without a port. "
                    "Set port 1470 or e.g. 6514",
                    p,
                    "warning",
                )
            label = raw.get("name") or f"{raw.get('interface')} {raw.get('address')}"
            if proto == "tcp":
                tcp_hosts.append(str(label))
            if coll == "splunk":
                splunk_hosts.append((str(label), {**raw, "protocol": proto}))
            key = host_key(normalize_desired_host(raw))
            if key in seen:
                err(f"Duplicate logging host (same as hosts[{seen[key]}])", p)
            else:
                seen[key] = idx
        if hosts is not None and len(hosts) > MAX_HOSTS:
            err(
                f"{len(hosts)} logging hosts configured; the ASA allows at most {MAX_HOSTS}",
                "hosts",
            )

        if tcp_hosts and not desired.get("permit_hostdown"):
            err(
                "TCP syslog host(s) "
                + ", ".join(tcp_hosts)
                + " without 'permit_hostdown: true': the ASA blocks new connections "
                "through it when a TCP syslog server is down",
                "permit_hostdown",
                "warning",
            )

        ts_on = ts is True or ts == "rfc5424"
        for label, raw in splunk_hosts:
            if not ts_on:
                err(
                    f"Splunk collector {label}: 'logging timestamp' is off; Splunk needs them",
                    "timestamp",
                    "warning",
                )
            if not desired.get("device_id"):
                err(
                    f"Splunk collector {label}: device-id is unset; Splunk cannot tell "
                    "firewalls apart",
                    "device_id",
                    "warning",
                )
            if raw.get("emblem"):
                err(
                    f"Splunk collector {label}: the Splunk Add-on for Cisco ASA expects "
                    "standard %ASA- syslog, not emblem",
                    "hosts",
                    "warning",
                )
            if raw.get("protocol") == "udp":
                err(
                    f"Splunk collector {label}: UDP syslog is unencrypted and unacknowledged; "
                    "consider TLS tcp/6514 secure, Splunk Connect for Syslog or a heavy forwarder",
                    "hosts",
                    "warning",
                )
        return issues

    # ------------------------------------------------------------------- fetch
    def fetch(self, session: SessionProtocol) -> dict[str, Any]:
        output = session.send_command("show running-config logging")
        return parse_logging_config(output)

    # -------------------------------------------------------------------- plan
    def plan(self, desired: Any, current: Any, context: PlanContext) -> SectionPlan:
        self._unmasked.clear()
        if not isinstance(desired, dict):
            return self.empty_plan(self.name)
        cur = (
            current
            if isinstance(current, dict) and "hosts" in current
            else parse_logging_config("")
        )
        fwd: list[Change] = []
        rev: list[Change] = []

        def add(
            action: ChangeAction,
            target: str,
            cmds: list[str],
            before: list[str],
            after: list[str],
            raw: list[str] | None = None,
            risks: list[RiskFlag] | None = None,
        ) -> None:
            ch = self.make_change(
                action=action,
                section=self.name,
                target=target,
                commands=cmds,
                before=before,
                after=after,
                risks=risks,
            )
            if raw is not None:
                self._unmasked[(ch.phase, target)] = raw
            (rev if action == ChangeAction.DELETE else fwd).append(ch)

        # lists first (destinations may reference them). The ASA refuses to modify
        # or delete a list while a destination uses it, so such destinations are
        # detached first and restored (or moved to their desired value) afterwards.
        want_lists = _list_items(desired, "lists")
        live_lists: dict[str, dict[str, Any]] = cur.get("lists", {})
        removed_lists: set[str] = set()
        handled_dests: set[str] = set()
        want_map: dict[str, dict[str, Any]] = {}
        if want_lists is not None:
            want_map = {
                lst["name"]: lst for lst in want_lists if isinstance(lst, dict) and lst.get("name")
            }
            removed_lists = {n for n in live_lists if n not in want_map}

        def final_dest(d: str) -> str | None:
            if d in desired:
                return None if desired[d] is None else _dest_value(desired[d])
            return cur["destinations"].get(d)

        for name, lst in want_map.items():
            cmds, before, after = self._plan_list(name, lst, live_lists.get(name))
            if not cmds:
                continue
            users = [
                d for d in DESTINATIONS if name in live_lists and cur["destinations"].get(d) == name
            ]
            pre = [f"no logging {d}" for d in users]
            post = [f"logging {d} {final_dest(d)}" for d in users if final_dest(d) is not None]
            handled_dests.update(users)
            risks = [
                RiskFlag(
                    code="LOGGING_LIST_REBIND",
                    severity=RiskSeverity.MEDIUM,
                    message=(
                        f"syslog to {d} pauses briefly while list {name} is updated"
                    ),
                    section=self.name,
                )
                for d in users
            ]
            add(
                ChangeAction.ADD if name not in live_lists else ChangeAction.UPDATE,
                f"logging list {name}",
                [*pre, *cmds, *post],
                before,
                after,
                risks=risks,
            )

        # destinations; removals that free a list being deleted go before list deletion
        for d in DESTINATIONS:
            if d not in desired or d in handled_dests:
                continue
            live = cur["destinations"].get(d)
            want = desired[d]
            want_n = None if want is None else _dest_value(want)
            if want_n == live:
                continue
            if want_n is None:
                add(
                    ChangeAction.DELETE,
                    f"logging {d}",
                    [f"no logging {d}"],
                    [f"logging {d} {live}"],
                    [],
                )
            else:
                add(
                    ChangeAction.ADD if live is None else ChangeAction.UPDATE,
                    f"logging {d}",
                    [f"logging {d} {want_n}"],
                    [] if live is None else [f"logging {d} {live}"],
                    [f"logging {d} {want_n}"],
                )
        for d in DESTINATIONS:
            live = cur["destinations"].get(d)
            if live not in removed_lists:
                continue
            fd = final_dest(d)
            if fd == live:
                # destination unmanaged or still pointing at the removed list: drop it
                pass
            elif d in handled_dests:
                continue
            elif fd is None and d in desired:
                continue
            elif fd is None:
                add(
                    ChangeAction.DELETE,
                    f"logging {d}",
                    [f"no logging {d}"],
                    [f"logging {d} {live}"],
                    [],
                )
            else:
                # move the destination to its new value before the list is deleted
                rev.append(
                    self.make_change(
                        action=ChangeAction.UPDATE,
                        section=self.name,
                        target=f"logging {d}",
                        commands=[f"logging {d} {fd}"],
                        before=[f"logging {d} {live}"],
                        after=[f"logging {d} {fd}"],
                        phase="reverse",
                    )
                )
        for name in sorted(removed_lists):
            users_no = [
                f"no logging {d}"
                for d in DESTINATIONS
                if cur["destinations"].get(d) == name and final_dest(d) == name
            ]
            add(
                ChangeAction.DELETE,
                f"logging list {name}",
                [*users_no, f"no logging list {name}"],
                self._render_list(live_lists[name]),
                [],
            )

        # booleans
        for key, cli in BOOL_CLI.items():
            if key not in desired:
                continue
            want = bool(desired[key])
            live = bool(cur.get(key))
            if want == live:
                continue
            if want:
                add(ChangeAction.ADD, f"logging {cli}", [f"logging {cli}"], [], [f"logging {cli}"])
            else:
                add(
                    ChangeAction.DELETE,
                    f"logging {cli}",
                    [f"no logging {cli}"],
                    [f"logging {cli}"],
                    [],
                )

        if "hide_username" in desired:
            want = bool(desired["hide_username"])
            live = bool(cur.get("hide_username", True))
            if want != live:
                if want:
                    add(
                        ChangeAction.UPDATE,
                        "logging hide username",
                        ["logging hide username"],
                        ["no logging hide username"],
                        [],
                    )
                else:
                    add(
                        ChangeAction.UPDATE,
                        "logging hide username",
                        ["no logging hide username"],
                        [],
                        ["no logging hide username"],
                    )

        if "timestamp" in desired:
            want = desired["timestamp"]
            want_v: Any = "rfc5424" if want == "rfc5424" else bool(want)
            live = cur.get("timestamp", False)
            if want_v != live:
                live_line = (
                    "logging timestamp rfc5424" if live == "rfc5424" else "logging timestamp"
                )
                if want_v is False:
                    add(
                        ChangeAction.DELETE,
                        "logging timestamp",
                        ["no logging timestamp"],
                        [live_line],
                        [],
                    )
                else:
                    cmd = (
                        "logging timestamp rfc5424" if want_v == "rfc5424" else "logging timestamp"
                    )
                    add(
                        ChangeAction.ADD if live is False else ChangeAction.UPDATE,
                        "logging timestamp",
                        [cmd],
                        [] if live is False else [live_line],
                        [cmd],
                    )

        for key, cli in INT_CLI.items():
            if key not in desired:
                continue
            want = int(desired[key])
            default = DEFAULTS[key]
            live = int(cur.get(key, default))
            if want == live:
                continue
            if want == default:
                add(
                    ChangeAction.UPDATE,
                    f"logging {cli}",
                    [f"no logging {cli}"],
                    [f"logging {cli} {live}"],
                    [],
                )
            else:
                add(
                    ChangeAction.ADD if live == default else ChangeAction.UPDATE,
                    f"logging {cli}",
                    [f"logging {cli} {want}"],
                    [] if live == default else [f"logging {cli} {live}"],
                    [f"logging {cli} {want}"],
                )

        if "device_id" in desired:
            wn = self._norm_device_id(desired["device_id"])
            live = cur.get("device_id")
            ln = self._norm_device_id(live)
            if wn != ln:
                if wn is None:
                    add(
                        ChangeAction.DELETE,
                        "logging device-id",
                        ["no logging device-id"],
                        [render_device_id(live)],
                        [],
                    )
                else:
                    add(
                        ChangeAction.ADD if ln is None else ChangeAction.UPDATE,
                        "logging device-id",
                        [render_device_id(wn)],
                        [] if ln is None else [render_device_id(ln)],
                        [render_device_id(wn)],
                    )

        if "from_address" in desired:
            want = desired["from_address"]
            live = cur.get("from_address")
            if want != live:
                if want is None:
                    add(
                        ChangeAction.DELETE,
                        "logging from-address",
                        ["no logging from-address"],
                        [f"logging from-address {live}"],
                        [],
                    )
                else:
                    add(
                        ChangeAction.ADD if live is None else ChangeAction.UPDATE,
                        "logging from-address",
                        [f"logging from-address {want}"],
                        [] if live is None else [f"logging from-address {live}"],
                        [f"logging from-address {want}"],
                    )

        # hosts (authoritative when present)
        want_hosts = _list_items(desired, "hosts")
        if want_hosts is not None:
            ignore = [p for p in (desired.get("ignore") or []) if isinstance(p, str)]
            live_hosts = {host_key(h): h for h in cur.get("hosts", [])}
            want_h: dict[str, dict[str, Any]] = {}
            for raw in want_hosts:
                if isinstance(raw, dict) and raw.get("interface") and raw.get("address"):
                    h = normalize_desired_host(raw)
                    want_h[host_key(h)] = h
            for key in want_h:
                if key not in live_hosts:
                    add(ChangeAction.ADD, key, [key], [], [key])
            for key, h in live_hosts.items():
                if key in want_h:
                    continue
                if any(
                    matches_ignore_pattern(h["address"], p) or matches_ignore_pattern(key, p)
                    for p in ignore
                ):
                    continue
                add(ChangeAction.DELETE, key, [render_host(h, negate=True)], [key], [])

        # messages (authoritative when present)
        if "messages" in desired:
            entries, ign = _msg_entries(desired)
            live_msgs: dict[int, dict[str, Any]] = cur.get("messages", {})
            want_msgs: dict[int, dict[str, Any]] = {
                e["id"]: e for e in entries if isinstance(e, dict) and isinstance(e.get("id"), int)
            }
            for mid, e in want_msgs.items():
                live = live_msgs.get(mid, {})
                cmds, before = self._plan_message(mid, e, live)
                if cmds:
                    add(
                        ChangeAction.UPDATE if live else ChangeAction.ADD,
                        f"logging message {mid}",
                        cmds,
                        before,
                        [c for c in cmds if not c.startswith("no ")],
                    )
            for mid, live in live_msgs.items():
                if mid in want_msgs or any(matches_ignore_pattern(str(mid), p) for p in ign):
                    continue
                cmds, before = self._plan_message(mid, {"id": mid}, live, reset=True)
                if cmds:
                    add(ChangeAction.DELETE, f"logging message {mid}", cmds, before, [])

        self._plan_keyed(
            desired,
            "rate_limits",
            cur.get("rate_limits", {}),
            self._norm_rate_limit,
            self._rate_key,
            lambda v: render_rate_limit(v),
            lambda v: render_rate_limit(v, negate=True),
            add,
        )
        self._plan_keyed(
            desired,
            "classes",
            cur.get("classes", {}),
            self._norm_class,
            lambda v: (v["class"], v["destination"]),
            lambda v: f"logging class {v['class']} {v['destination']} {v['level']}",
            lambda v: f"no logging class {v['class']} {v['destination']}",
            add,
            replace=True,
        )
        self._plan_keyed(
            desired,
            "history_rate_limits",
            cur.get("history_rate_limits", {}),
            self._norm_hist,
            lambda v: v["level"],
            lambda v: f"logging history rate-limit {v['limit']} {v['interval']} level {v['level']}",
            lambda v: (
                f"no logging history rate-limit {v['limit']} {v['interval']} "
                f"level {v['level']}"
            ),
            add,
            replace=True,
        )
        self._plan_keyed(
            desired,
            "recipient_addresses",
            cur.get("recipient_addresses", {}),
            self._norm_rcpt,
            lambda v: v["address"],
            lambda v: f"logging recipient-address {v['address']} level {v['level']}",
            lambda v: f"no logging recipient-address {v['address']}",
            add,
            replace=True,
        )

        if "ftp_server" in desired:
            self._plan_ftp(desired["ftp_server"], cur.get("ftp_server"), add)

        return SectionPlan(section=self.name, tier=self.tier, changes=[*fwd, *rev])

    @staticmethod
    def _plan_message(
        mid: int, e: dict[str, Any], live: dict[str, Any], reset: bool = False
    ) -> tuple[list[str], list[str]]:
        cmds: list[str] = []
        before: list[str] = []
        if "enabled" in e or reset:
            want_en = bool(e.get("enabled", True))
            live_en = live.get("enabled", True)
            if want_en != live_en:
                cmds.append(f"logging message {mid}" if want_en else f"no logging message {mid}")
                before.append(f"no logging message {mid}" if want_en else f"logging message {mid}")
        if "level" in e or reset:
            want_l = None if e.get("level") is None else norm_level(e["level"])
            live_l = live.get("level")
            if want_l != live_l:
                if want_l is None:
                    cmds.append(f"no logging message {mid} level {live_l}")
                else:
                    cmds.append(f"logging message {mid} level {want_l}")
                if live_l:
                    before.append(f"logging message {mid} level {live_l}")
        if "standby" in e or reset:
            want_s = bool(e.get("standby", True))
            live_s = live.get("standby", True)
            if want_s != live_s:
                cmds.append(
                    f"logging message {mid} standby"
                    if want_s
                    else f"no logging message {mid} standby"
                )
        return cmds, before

    # ---------------------------------------------------------- plan helpers
    @staticmethod
    def _norm_device_id(dev: Any) -> dict[str, Any] | None:
        if not isinstance(dev, dict):
            return None
        t = dev.get("type")
        out: dict[str, Any] = {"type": t}
        if t == "ipaddress":
            out["interface"] = dev.get("interface")
            out["system"] = bool(dev.get("system", False))
        elif t == "string":
            out["value"] = dev.get("value")
        return out

    @staticmethod
    def _norm_rate_limit(v: dict[str, Any]) -> dict[str, Any]:
        if "dynamic_block" in v:
            return {"dynamic_block": int(v["dynamic_block"])}
        out: dict[str, Any] = {}
        if v.get("unlimited"):
            out["unlimited"] = True
        else:
            out["limit"] = int(v["limit"])
            out["interval"] = int(v["interval"])
        if "level" in v:
            out["level"] = norm_level(v["level"])
        else:
            out["message"] = int(v["message"])
        return out

    @staticmethod
    def _rate_key(v: dict[str, Any]) -> tuple[Any, ...]:
        if "dynamic_block" in v:
            return ("dynamic",)
        return ("level", v["level"]) if "level" in v else ("message", v["message"])

    @staticmethod
    def _norm_class(v: dict[str, Any]) -> dict[str, Any]:
        return {
            "class": v["class"],
            "destination": v["destination"],
            "level": norm_level(v["level"]) or v["level"],
        }

    @staticmethod
    def _norm_hist(v: dict[str, Any]) -> dict[str, Any]:
        return {
            "limit": int(v.get("limit", 0)),
            "interval": int(v.get("interval", 0)),
            "level": norm_level(v["level"]) or v["level"],
        }

    @staticmethod
    def _norm_rcpt(v: dict[str, Any]) -> dict[str, Any]:
        lvl = v.get("level")
        return {
            "address": v["address"],
            "level": (norm_level(lvl) or lvl) if lvl is not None else "errors",
        }

    def _plan_keyed(
        self,
        desired: dict[str, Any],
        key: str,
        live_map: dict[Any, dict[str, Any]],
        norm: Callable[[dict[str, Any]], dict[str, Any]],
        keyfn: Callable[[dict[str, Any]], Any],
        render: Callable[[dict[str, Any]], str],
        render_no: Callable[[dict[str, Any]], str],
        add: Callable[..., None],
        replace: bool = False,
    ) -> None:
        items = _list_items(desired, key)
        if items is None:
            return
        want: dict[Any, dict[str, Any]] = {}
        for it in items:
            if isinstance(it, dict):
                try:
                    n = norm(it)
                except (KeyError, TypeError, ValueError):
                    continue
                want[keyfn(n)] = n
        for k, v in want.items():
            live = live_map.get(k)
            if live == v:
                continue
            cmds = [render(v)]
            if live is not None and not replace:
                cmds = [render_no(live), render(v)]
            add(
                ChangeAction.ADD if live is None else ChangeAction.UPDATE,
                render(v),
                cmds,
                [] if live is None else [render(live)],
                [render(v)],
            )
        for k, live in live_map.items():
            if k not in want:
                add(ChangeAction.DELETE, render(live), [render_no(live)], [render(live)], [])

    def _render_list(self, lst: dict[str, Any]) -> list[str]:
        name = lst["name"]
        out = []
        if lst.get("level"):
            out.append(f"logging list {name} level {lst['level']}")
        for c in lst.get("classes", []):
            out.append(f"logging list {name} level {c['level']} class {c['class']}")
        for m in lst.get("messages", []):
            out.append(f"logging list {name} message {m}")
        return out

    def _plan_list(
        self, name: str, want: dict[str, Any], live: dict[str, Any] | None
    ) -> tuple[list[str], list[str], list[str]]:
        cmds: list[str] = []
        w_level = norm_level(want["level"]) if want.get("level") is not None else None
        w_msgs = [str(m) for m in (want.get("messages") or [])]
        w_classes = [
            {"class": c["class"], "level": norm_level(c["level"]) or c["level"]}
            for c in (want.get("classes") or [])
            if isinstance(c, dict) and "class" in c and "level" in c
        ]
        after = self._render_list(
            {"name": name, "level": w_level, "messages": w_msgs, "classes": w_classes}
        )
        if live is None:
            return list(after), [], after
        before = self._render_list(live)
        if w_level != live.get("level"):
            if w_level is None:
                cmds.append(f"no logging list {name} level {live['level']}")
            else:
                cmds.append(f"logging list {name} level {w_level}")
        live_classes = live.get("classes", [])
        for c in live_classes:
            if c not in w_classes:
                cmds.append(f"no logging list {name} level {c['level']} class {c['class']}")
        for c in w_classes:
            if c not in live_classes:
                cmds.append(f"logging list {name} level {c['level']} class {c['class']}")
        live_msgs = [str(m) for m in live.get("messages", [])]
        for m in live_msgs:
            if m not in w_msgs:
                cmds.append(f"no logging list {name} message {m}")
        for m in w_msgs:
            if m not in live_msgs:
                cmds.append(f"logging list {name} message {m}")
        return cmds, before, after

    def _plan_ftp(self, want: Any, live: dict[str, Any] | None, add: Callable[..., None]) -> None:
        target = "logging ftp-server"
        if want is None:
            if live is None:
                return
            pw = live.get("password") or ""
            base = (
                f"logging ftp-server {live['interface']} {live['server']} "
                f"{live['path']} {live['username']}"
            )
            add(
                ChangeAction.DELETE,
                target,
                [f"no {base} 0 {REDACTED}"],
                [f"{base} {REDACTED}"],
                [],
                raw=[f"no {base} 0 {pw}"],
            )
            return
        if not isinstance(want, dict):
            return
        pw = str(want.get("password") or "")
        base = (
            f"logging ftp-server {want['interface']} {want['server']} "
            f"{want['path']} {want['username']}"
        )
        same = live is not None and all(
            live.get(k) == want.get(k) for k in ("interface", "server", "path", "username")
        )
        if (
            same
            and live is not None
            and (is_asa_masked(live.get("password")) or live.get("password") == pw)
        ):
            return
        before = (
            []
            if live is None
            else [
                f"logging ftp-server {live['interface']} {live['server']} "
                f"{live['path']} {live['username']} {REDACTED}"
            ]
        )
        add(
            ChangeAction.ADD if live is None else ChangeAction.UPDATE,
            target,
            [f"{base} {REDACTED}"],
            before,
            [f"{base} {REDACTED}"],
            raw=[f"{base} {pw}"],
        )

    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        masked = plan.commands()
        actual: list[str] = []
        for change in plan.changes:
            actual.extend(self._unmasked.get((change.phase, change.target), change.commands))
        try:
            output = session.send_config(actual) if actual else ""
        except Exception as exc:  # noqa: BLE001
            return SectionApplyResult(
                section=plan.section,
                phase=plan.phase,
                success=False,
                commands_sent=masked,
                error=str(exc),
            )
        return SectionApplyResult(
            section=plan.section, phase=plan.phase, commands_sent=masked, output=output
        )

    # ------------------------------------------------------------------ export
    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict) or "hosts" not in current:
            return None, [], []
        cur = current
        data: dict[str, Any] = {}
        secrets: list[ImportedSecret] = []
        for key in (
            "enable",
            "standby",
            "emblem",
            "permit_hostdown",
            "debug_trace",
            "flash_bufferwrap",
            "ftp_bufferwrap",
            "tcp_block_reduction",
        ):
            if cur.get(key):
                data[key] = True
        if cur.get("timestamp"):
            data["timestamp"] = cur["timestamp"]
        if cur.get("hide_username") is False:
            data["hide_username"] = False
        for key, default in DEFAULTS.items():
            if key != "hide_username" and cur.get(key, default) != default:
                data[key] = cur[key]
        if cur.get("device_id"):
            data["device_id"] = self._norm_device_id(cur["device_id"])
        for d in DESTINATIONS:
            if d in cur.get("destinations", {}):
                data[d] = cur["destinations"][d]
        if cur.get("from_address"):
            data["from_address"] = cur["from_address"]
        if cur.get("lists"):
            data["lists"] = []
            for lst in cur["lists"].values():
                item: dict[str, Any] = {"name": lst["name"]}
                if lst.get("level"):
                    item["level"] = lst["level"]
                if lst.get("classes"):
                    item["classes"] = [dict(c) for c in lst["classes"]]
                if lst.get("messages"):
                    item["messages"] = list(lst["messages"])
                data["lists"].append(item)
        if cur.get("messages"):
            data["messages"] = []
            for mid in sorted(cur["messages"]):
                m = cur["messages"][mid]
                item = {"id": mid}
                if "enabled" in m:
                    item["enabled"] = m["enabled"]
                if m.get("level"):
                    item["level"] = m["level"]
                if "standby" in m:
                    item["standby"] = m["standby"]
                data["messages"].append(item)
        for key in ("rate_limits", "classes", "history_rate_limits", "recipient_addresses"):
            if cur.get(key):
                data[key] = [dict(v) for v in cur[key].values()]
        if cur.get("ftp_server"):
            f = cur["ftp_server"]
            ph = secret_placeholder(host, self.name, "ftp_server_password")
            data["ftp_server"] = {
                "interface": f["interface"],
                "server": f["server"],
                "path": f["path"],
                "username": f["username"],
                "password": ph,
            }
            secrets.append(
                ImportedSecret(
                    section=self.name,
                    path="ftp_server.password",
                    placeholder=ph,
                    env_var=secret_env_var(ph),
                    reason="FTP password is masked on the live ASA; populate it before apply",
                )
            )
        if cur.get("hosts"):
            data["hosts"] = []
            for h in cur["hosts"]:
                proto, port = host_transport(h)
                item = {
                    "name": str(h["address"]),
                    "collector": "generic",
                    "interface": h["interface"],
                    "address": h["address"],
                    "protocol": proto,
                    "port": port,
                }
                for flag in ("secure", "emblem", "analytics", "lina_logging"):
                    if h.get(flag):
                        item[flag] = True
                if h.get("reference_identity"):
                    item["reference_identity"] = h["reference_identity"]
                if h.get("host_timestamp"):
                    item["host_timestamp"] = h["host_timestamp"]
                data["hosts"].append(item)
        warnings = []
        if cur.get("unparsed"):
            warnings.append("Unparsed logging lines: " + "; ".join(cur["unparsed"]))
        return (data or None), secrets, warnings
