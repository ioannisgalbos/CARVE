"""Cisco ASA logging plugin: host option parsing, validation, planning and import round-trip."""

from __future__ import annotations

from typing import Any

import jsonschema
import pytest

from carve.core.models import REDACTED, ChangeAction
from carve.core.plugin import PlanContext, ValidationContext
from carve.platforms.cisco_asa.plugins.logging import (
    LoggingPlugin,
    normalize_desired_host,
    parse_host_line,
    parse_logging_config,
    render_host,
)

# (stored line, expected canonical render, YAML entry)
HOST_CASES = [
    (
        "logging host inside 10.10.1.50",
        "logging host inside 10.10.1.50",
        {"interface": "inside", "address": "10.10.1.50"},
    ),
    (
        "logging host inside 10.10.1.50 udp/514",
        "logging host inside 10.10.1.50",
        {"interface": "inside", "address": "10.10.1.50", "transport": "udp/514"},
    ),
    (
        "logging host inside 10.10.1.51 6/1514",
        "logging host inside 10.10.1.51 6/1514",
        {"interface": "inside", "address": "10.10.1.51", "transport": "tcp/1514"},
    ),
    (
        "logging host inside 10.10.1.51 tcp/1514",
        "logging host inside 10.10.1.51 6/1514",
        {"interface": "inside", "address": "10.10.1.51", "protocol": "tcp", "port": 1514},
    ),
    (
        "logging host inside 10.10.1.52 6/6514 secure",
        "logging host inside 10.10.1.52 6/6514 secure",
        {"interface": "inside", "address": "10.10.1.52", "transport": "tcp/6514", "secure": True},
    ),
    (
        "logging host inside 10.10.1.57 6/6514 secure reference-identity REF1",
        "logging host inside 10.10.1.57 6/6514 secure reference-identity REF1",
        {
            "interface": "inside",
            "address": "10.10.1.57",
            "protocol": "tcp",
            "port": 6514,
            "secure": True,
            "reference_identity": "REF1",
        },
    ),
    (
        "logging host inside 10.10.1.53 format emblem",
        "logging host inside 10.10.1.53 format emblem",
        {"interface": "inside", "address": "10.10.1.53", "transport": "udp/514", "emblem": True},
    ),
    (
        "logging host inside 10.10.1.53 17/1514 format emblem",
        "logging host inside 10.10.1.53 17/1514 format emblem",
        {
            "interface": "inside",
            "address": "10.10.1.53",
            "protocol": "udp",
            "port": 1514,
            "emblem": True,
        },
    ),
    (
        "logging host inside 2001:db8::50",
        "logging host inside 2001:db8::50",
        {"interface": "inside", "address": "2001:0db8:0000::50"},
    ),
    (
        "logging host inside 10.10.1.58 6/1470 analytics",
        "logging host inside 10.10.1.58 6/1470 analytics",
        {
            "interface": "inside",
            "address": "10.10.1.58",
            "transport": "tcp/1470",
            "analytics": True,
        },
    ),
    (
        "logging host inside 10.10.1.61 6/6514 secure analytics",
        "logging host inside 10.10.1.61 6/6514 secure analytics",
        {
            "interface": "inside",
            "address": "10.10.1.61",
            "transport": "tcp/6514",
            "secure": True,
            "analytics": True,
        },
    ),
    (
        "logging host inside 10.10.1.59 17/514 analytics",
        "logging host inside 10.10.1.59 17/514 analytics",
        {"interface": "inside", "address": "10.10.1.59", "analytics": True},
    ),
    (
        "logging host inside 10.10.1.59 17/514 timestamp rfc5424",
        "logging host inside 10.10.1.59 17/514 timestamp rfc5424",
        {"interface": "inside", "address": "10.10.1.59", "host_timestamp": "rfc5424"},
    ),
    (
        "logging host inside 10.10.1.64 17/514 timestamp legacy",
        "logging host inside 10.10.1.64 17/514 timestamp legacy",
        {"interface": "inside", "address": "10.10.1.64", "host_timestamp": "legacy"},
    ),
    (
        "logging host inside 10.10.1.63 17/514 format emblem timestamp rfc5424",
        "logging host inside 10.10.1.63 17/514 format emblem timestamp rfc5424",
        {
            "interface": "inside",
            "address": "10.10.1.63",
            "emblem": True,
            "host_timestamp": "rfc5424",
        },
    ),
    (
        "logging host outside 198.51.100.20 17/1514",
        "logging host outside 198.51.100.20 17/1514",
        {"interface": "outside", "address": "198.51.100.20", "transport": "udp/1514"},
    ),
]


@pytest.mark.parametrize(("line", "stored", "entry"), HOST_CASES)
def test_host_option_combinations_parse_and_render(line: str, stored: str, entry: dict) -> None:
    parsed = parse_host_line(line)
    assert parsed is not None
    assert render_host(parsed) == stored
    assert render_host(normalize_desired_host(entry)) == stored
    assert render_host(parsed, negate=True) == f"no {stored}"


LIVE = """logging enable
logging timestamp rfc5424
logging standby
logging emblem
logging list SIEM level warnings
logging list SIEM message 106100
logging list SIEM message 302013-302018
logging list ARCHIVE level debugging
logging list ARCHIVE level warnings class auth
logging console informational
logging buffered debugging
logging trap SIEM
logging history warnings
logging mail errors
logging from-address asa@example.com
logging recipient-address archive@example.com level errors
logging queue 1024
logging device-id ipaddress inside system
logging host inside 10.10.1.50
logging host inside 10.10.1.52 6/6514 secure
logging host inside 10.10.1.53 format emblem
logging host inside 2001:db8::50
logging debug-trace
logging permit-hostdown
logging class auth console debugging
no logging message 111008
logging message 106023 level errors
logging rate-limit 10 60 level 6
logging rate-limit 5 1 message 106100
logging ftp-server inside 10.10.1.60 /logs ftpuser *****
"""


class _Session:
    def __init__(self, text: str) -> None:
        self.text = text
        self.sent: list[str] = []

    def send_command(self, command: str) -> str:
        return self.text

    def send_config(self, commands: list[str]) -> str:
        self.sent.extend(commands)
        return ""


def _cmds(plan: Any) -> list[str]:
    return [c for c in plan.commands()]


def test_import_round_trip_has_no_drift() -> None:
    plugin = LoggingPlugin()
    current = plugin.fetch(_Session(LIVE))
    assert current["unparsed"] == []
    exported, secrets, warnings = plugin.export_state(current, host="fw-edge-01")
    assert warnings == []
    jsonschema.validate(exported, plugin.schema())
    assert all(h["collector"] == "generic" and h["name"] == h["address"] for h in exported["hosts"])
    assert exported["ftp_server"]["password"].startswith("{{ secret:")
    assert secrets and secrets[0].path == "ftp_server.password"
    assert "*****" not in str(exported)
    assert _cmds(plugin.plan(exported, current, PlanContext())) == []


def test_hidden_defaults_do_not_cause_drift() -> None:
    plugin = LoggingPlugin()
    current = plugin.fetch(_Session(""))
    desired = {
        "enable": False,
        "facility": 20,
        "buffer_size": 4096,
        "queue": 512,
        "hide_username": True,
        "asdm_buffer_size": 100,
    }
    assert _cmds(plugin.plan(desired, current, PlanContext())) == []
    assert plugin.export_state(current)[0] is None


def test_removed_host_and_list_are_deleted_with_stored_syntax() -> None:
    plugin = LoggingPlugin()
    current = plugin.fetch(_Session(LIVE))
    exported, _, _ = plugin.export_state(current)
    exported["hosts"] = [h for h in exported["hosts"] if h["address"] != "10.10.1.52"]
    exported["lists"] = [lst for lst in exported["lists"] if lst["name"] != "ARCHIVE"]
    cmds = _cmds(plugin.plan(exported, current, PlanContext()))
    assert "no logging host inside 10.10.1.52 6/6514 secure" in cmds
    assert "no logging list ARCHIVE" in cmds
    assert not any("10.10.1.50" in c and c.startswith("no") for c in cmds)


def test_list_in_use_is_detached_before_removal() -> None:
    plugin = LoggingPlugin()
    current = plugin.fetch(_Session(LIVE))
    exported, _, _ = plugin.export_state(current)
    exported["lists"] = [lst for lst in exported["lists"] if lst["name"] != "SIEM"]
    exported["trap"] = "warnings"
    plan = plugin.plan(exported, current, PlanContext())
    cmds = _cmds(plan)
    assert cmds.index("logging trap warnings") < cmds.index("no logging list SIEM")

    exported["trap"] = None
    cmds = _cmds(plugin.plan(exported, current, PlanContext()))
    assert cmds.index("no logging trap") < cmds.index("no logging list SIEM")


def test_omitted_collections_are_unmanaged() -> None:
    plugin = LoggingPlugin()
    current = plugin.fetch(_Session(LIVE))
    assert _cmds(plugin.plan({"enable": True}, current, PlanContext())) == []


def test_messages_authoritative_with_ignore() -> None:
    plugin = LoggingPlugin()
    current = plugin.fetch(_Session(LIVE))
    cmds = _cmds(plugin.plan({"messages": []}, current, PlanContext()))
    assert "logging message 111008" in cmds
    assert "no logging message 106023 level errors" in cmds
    cmds = _cmds(
        plugin.plan(
            {"messages": {"entries": [], "ignore": ["111008", "106023"]}}, current, PlanContext()
        )
    )
    assert cmds == []
    cmds = _cmds(
        plugin.plan(
            {
                "messages": [
                    {"id": 111008, "enabled": False},
                    {"id": 106023, "level": 3},
                    {"id": 302014, "level": "debugging"},
                ]
            },
            current,
            PlanContext(),
        )
    )
    assert cmds == ["logging message 302014 level debugging"]


def test_timestamp_rfc5424_and_boolean_compat() -> None:
    plugin = LoggingPlugin()
    off = plugin.fetch(_Session(""))
    assert _cmds(plugin.plan({"timestamp": True}, off, PlanContext())) == ["logging timestamp"]
    assert _cmds(plugin.plan({"timestamp": "rfc5424"}, off, PlanContext())) == [
        "logging timestamp rfc5424"
    ]
    legacy = plugin.fetch(_Session("logging timestamp\n"))
    assert _cmds(plugin.plan({"timestamp": "rfc5424"}, legacy, PlanContext())) == [
        "logging timestamp rfc5424"
    ]
    rfc = plugin.fetch(_Session("logging timestamp rfc5424\n"))
    assert _cmds(plugin.plan({"timestamp": True}, rfc, PlanContext())) == ["logging timestamp"]
    assert _cmds(plugin.plan({"timestamp": False}, rfc, PlanContext())) == ["no logging timestamp"]


def test_collector_metadata_never_drifts_or_emits_cli() -> None:
    plugin = LoggingPlugin()
    current = plugin.fetch(_Session("logging host inside 10.10.1.50\n"))
    desired = {
        "hosts": [
            {
                "name": "splunk-hf-01",
                "collector": "splunk",
                "interface": "inside",
                "address": "10.10.1.50",
                "transport": "udp/514",
            }
        ]
    }
    assert _cmds(plugin.plan(desired, current, PlanContext())) == []


def _issues(desired: dict) -> list:
    return LoggingPlugin().validate(desired, ValidationContext())


def test_validate_host_combinations() -> None:
    errs = [
        i.message
        for i in _issues(
            {
                "hosts": [
                    {
                        "interface": "inside",
                        "address": "10.0.0.1",
                        "transport": "udp/514",
                        "secure": True,
                    },
                    {
                        "interface": "inside",
                        "address": "10.0.0.2",
                        "transport": "tcp/1470",
                        "emblem": True,
                    },
                    {"interface": "inside", "address": "10.0.0.3", "reference_identity": "R"},
                    {"interface": "inside", "address": "not-an-ip"},
                    {"interface": "inside", "address": "10.0.0.4", "collector": "splunkk"},
                ]
            }
        )
        if i.severity == "error"
    ]
    assert any("secure" in e and "TCP" in e for e in errs)
    assert any("emblem" in e for e in errs)
    assert any("reference_identity" in e for e in errs)
    assert any("not-an-ip" in e for e in errs)
    assert any("collector" in e for e in errs)


def test_validate_warns_tcp_without_permit_hostdown() -> None:
    warns = [
        i
        for i in _issues(
            {"hosts": [{"interface": "inside", "address": "10.0.0.1", "transport": "tcp/1470"}]}
        )
        if i.severity == "warning"
    ]
    assert any("permit_hostdown" in i.message for i in warns)
    warns = [
        i
        for i in _issues(
            {
                "permit_hostdown": True,
                "hosts": [{"interface": "inside", "address": "10.0.0.1", "transport": "tcp/1470"}],
            }
        )
        if i.severity == "warning"
    ]
    assert not any("permit_hostdown" in i.message for i in warns)


def test_splunk_hints_are_warnings_only() -> None:
    issues = _issues(
        {
            "hosts": [
                {
                    "name": "splunk-hf-01",
                    "collector": "splunk",
                    "interface": "inside",
                    "address": "10.0.0.1",
                    "transport": "udp/514",
                }
            ]
        }
    )
    assert all(i.severity == "warning" for i in issues)
    msgs = " ".join(i.message for i in issues)
    assert "timestamp" in msgs and "device-id" in msgs and "heavy forwarder" in msgs
    issues = _issues(
        {
            "timestamp": "rfc5424",
            "device_id": {"type": "hostname"},
            "permit_hostdown": True,
            "hosts": [
                {
                    "name": "splunk-tls",
                    "collector": "splunk",
                    "interface": "inside",
                    "address": "10.0.0.1",
                    "transport": "tcp/6514",
                    "secure": True,
                }
            ],
        }
    )
    assert issues == []


def test_ftp_password_is_masked_in_plan_and_sent_on_apply() -> None:
    plugin = LoggingPlugin()
    current = plugin.fetch(_Session(""))
    desired = {
        "ftp_server": {
            "interface": "inside",
            "server": "10.10.1.60",
            "path": "/logs",
            "username": "ftpuser",
            "password": "S3cretValue",
        }
    }
    plan = plugin.plan(desired, current, PlanContext())
    assert "S3cretValue" not in " ".join(plan.commands())
    assert REDACTED in " ".join(plan.commands())
    sess = _Session("")
    result = plugin.apply(plan, sess)
    assert sess.sent == ["logging ftp-server inside 10.10.1.60 /logs ftpuser S3cretValue"]
    assert "S3cretValue" not in " ".join(result.commands_sent)

    live = plugin.fetch(_Session("logging ftp-server inside 10.10.1.60 /logs ftpuser *****\n"))
    assert _cmds(plugin.plan(desired, live, PlanContext())) == []
    plan = plugin.plan({"ftp_server": None}, live, PlanContext())
    assert plan.changes[0].action == ChangeAction.DELETE
    assert "***** " not in " ".join(plan.commands())
    sess = _Session("")
    plugin.apply(plan, sess)
    assert sess.sent[0].startswith("no logging ftp-server inside 10.10.1.60 /logs ftpuser 0 ")


def test_parse_device_id_variants_and_levels() -> None:
    st = parse_logging_config(
        "logging device-id string LAB DEV\n"
        "logging rate-limit unlimited message 106100\n"
        "logging history rate-limit 5 10 level 4\n"
        "no logging hide username\n"
        "logging recipient-address ops@example.com\n"
    )
    assert st["device_id"] == {"type": "string", "value": "LAB DEV"}
    assert st["rate_limits"][("message", 106100)] == {"unlimited": True, "message": 106100}
    assert st["history_rate_limits"]["warnings"]["limit"] == 5
    assert st["hide_username"] is False
    assert st["recipient_addresses"]["ops@example.com"]["level"] == "errors"
    assert st["unparsed"] == []


def test_in_use_list_is_detached_before_modification() -> None:
    plugin = LoggingPlugin()
    current = plugin.fetch(_Session(LIVE))
    exported, _, _ = plugin.export_state(current)
    siem = next(lst for lst in exported["lists"] if lst["name"] == "SIEM")
    siem["level"] = "notifications"
    cmds = _cmds(plugin.plan(exported, current, PlanContext()))
    assert cmds.index("no logging trap") < cmds.index("logging list SIEM level notifications")
    assert cmds.index("logging list SIEM level notifications") < cmds.index("logging trap SIEM")
    # unchanged lists in use are left alone
    exported2, _, _ = plugin.export_state(current)
    assert _cmds(plugin.plan(exported2, current, PlanContext())) == []


BOUND_LIVE = """logging list SIEM level warnings
logging list SIEM message 106100
logging list SIEM level informational class auth
logging trap SIEM
logging buffered SIEM
logging asdm informational
"""


def _bound_plan(lists: list[dict], **extra: object) -> object:
    plugin = LoggingPlugin()
    current = plugin.fetch(_Session(BOUND_LIVE))
    return plugin.plan({"lists": lists, **extra}, current, PlanContext())


@pytest.mark.parametrize(
    ("lists", "expected"),
    [
        (
            [
                {
                    "name": "SIEM",
                    "level": "warnings",
                    "messages": [106100, 302020],
                    "classes": [{"class": "auth", "level": "informational"}],
                }
            ],
            ["logging list SIEM message 302020"],
        ),
        (
            [
                {
                    "name": "SIEM",
                    "level": "warnings",
                    "messages": [],
                    "classes": [{"class": "auth", "level": "informational"}],
                }
            ],
            ["no logging list SIEM message 106100"],
        ),
        (
            [
                {
                    "name": "SIEM",
                    "level": "notifications",
                    "messages": [106100],
                    "classes": [{"class": "auth", "level": "informational"}],
                }
            ],
            ["logging list SIEM level notifications"],
        ),
        (
            [
                {
                    "name": "SIEM",
                    "messages": [106100],
                    "classes": [{"class": "auth", "level": "informational"}],
                }
            ],
            ["no logging list SIEM level warnings"],
        ),
        (
            [
                {
                    "name": "SIEM",
                    "level": "warnings",
                    "messages": [106100],
                    "classes": [
                        {"class": "auth", "level": "informational"},
                        {"class": "vpn", "level": "errors"},
                    ],
                }
            ],
            ["logging list SIEM level errors class vpn"],
        ),
        (
            [{"name": "SIEM", "level": "warnings", "messages": [106100]}],
            ["no logging list SIEM level informational class auth"],
        ),
    ],
)
def test_bound_list_changes_unbind_and_rebind_every_destination(
    lists: list[dict], expected: list[str]
) -> None:
    plan = _bound_plan(lists)
    change = next(c for c in plan.changes if c.target == "logging list SIEM")
    assert change.commands[:2] == ["no logging console", "no logging buffered"] or set(
        change.commands[:2]
    ) == {"no logging trap", "no logging buffered"}
    for cmd in expected:
        assert cmd in change.commands
        idx = change.commands.index(cmd)
        assert idx > 1
        assert idx < len(change.commands) - 2
    assert set(change.commands[-2:]) == {"logging trap SIEM", "logging buffered SIEM"}
    risks = [r for r in change.risks if r.code == "LOGGING_LIST_REBIND"]
    assert len(risks) == 2
    assert all(r.severity.value == "medium" for r in risks)
    assert any(
        "syslog to trap pauses briefly while list SIEM is updated" == r.message for r in risks
    )
    # destinations are not planned separately
    assert not any(c.target in ("logging trap", "logging buffered") for c in plan.changes)


def test_bound_list_rebinds_destination_to_its_new_value() -> None:
    plan = _bound_plan(
        [
            {
                "name": "SIEM",
                "level": "errors",
                "messages": [106100],
                "classes": [{"class": "auth", "level": "informational"}],
            }
        ],
        trap="warnings",
        buffered=None,
    )
    change = next(c for c in plan.changes if c.target == "logging list SIEM")
    assert "logging trap warnings" in change.commands
    assert "logging trap SIEM" not in change.commands
    assert "logging buffered SIEM" not in change.commands
    assert change.commands.count("no logging buffered") == 1


def test_unbound_list_change_has_no_rebind_or_risk() -> None:
    plugin = LoggingPlugin()
    current = plugin.fetch(_Session("logging list ARCHIVE level debugging"))
    plan = plugin.plan(
        {"lists": [{"name": "ARCHIVE", "level": "warnings"}]}, current, PlanContext()
    )
    change = plan.changes[0]
    assert change.commands == ["logging list ARCHIVE level warnings"]
    assert change.risks == []


def test_removing_list_and_its_destination_unbinds_once() -> None:
    plugin = LoggingPlugin()
    current = plugin.fetch(_Session(LIVE))
    exported, _, _ = plugin.export_state(current)
    exported["lists"] = [lst for lst in exported["lists"] if lst["name"] != "SIEM"]
    exported["trap"] = None
    cmds = _cmds(plugin.plan(exported, current, PlanContext()))
    assert cmds.count("no logging trap") == 1
    assert cmds.index("no logging trap") < cmds.index("no logging list SIEM")


def test_removing_bound_list_with_destination_set_to_null_never_emits_none() -> None:
    plugin = LoggingPlugin()
    current = plugin.fetch(
        _Session("logging list SIEM level warnings\nlogging trap SIEM\nlogging buffered SIEM\n")
    )
    plan = plugin.plan({"lists": [], "trap": None, "buffered": "errors"}, current, PlanContext())
    cmds = _cmds(plan)
    assert not any("None" in c for c in cmds)
    assert cmds.count("no logging trap") == 1
    assert "logging buffered errors" in cmds
    assert cmds.index("logging buffered errors") < cmds.index("no logging list SIEM")


def test_history_rate_limit_removal_repeats_values() -> None:
    plugin = LoggingPlugin()
    current = plugin.fetch(_Session("logging history rate-limit 5 10 level 4\n"))
    cmds = _cmds(plugin.plan({"history_rate_limits": []}, current, PlanContext()))
    assert cmds == ["no logging history rate-limit 5 10 level warnings"]
