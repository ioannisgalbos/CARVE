"""Unit tests for DAP coverage additions: webvpn block, match-none, attribute warnings."""

from __future__ import annotations

from carve.core.plugin import PlanContext, ValidationContext, default_registry
from carve.core.references import validate_cross_references
from carve.platforms.cisco_asa.plugins.dap import (
    DapPlugin,
    _known_attribute_name,
    generate_dap_xml,
    parse_dap_records,
    parse_dap_xml,
)

LIVE_CLI = """dynamic-access-policy-record DfltAccessPolicy
dynamic-access-policy-record DAP_VPN_ENG
 description "Engineering VPN access"
 priority 10
 action quarantine
 webvpn
  appl-acl ACL_WEB_ENG
  file-browsing enable
  svc ask enable default svc
  always-on-vpn profile-setting
"""

LIVE_XML = """<dapRecordList>
  <dapRecord>
    <dapName><value>DfltAccessPolicy</value></dapName>
    <dapViewsRelation><value>and</value></dapViewsRelation>
    <dapBasicView><dapSelection><dapPolicy><value>match-all</value></dapPolicy></dapSelection></dapBasicView>
  </dapRecord>
  <dapRecord>
    <dapName><value>DAP_VPN_ENG</value></dapName>
    <dapViewsRelation><value>and</value></dapViewsRelation>
    <dapBasicView>
      <dapSelection>
        <dapPolicy><value>match-none</value></dapPolicy>
        <attr>
          <name>endpoint.os.version</name>
          <value>Windows 10</value>
          <operation>EQ</operation>
        </attr>
      </dapSelection>
    </dapBasicView>
    <action><value>quarantine</value></action>
  </dapRecord>
</dapRecordList>
"""

DESIRED = {
    "records": [
        {
            "name": "DAP_VPN_ENG",
            "description": "Engineering VPN access",
            "priority": 10,
            "action": "quarantine",
            "webvpn": {
                "appl_acls": ["ACL_WEB_ENG"],
                "file_browsing": "enable",
                "svc_ask": {"mode": "enable", "default": "svc"},
                "always_on_vpn": "profile-setting",
            },
            "selection": {
                "logical_op": "and",
                "criteria": [
                    {
                        "match": "match-none",
                        "attributes": [
                            {"name": "endpoint.os.version", "value": "Windows 10"}
                        ],
                    }
                ],
            },
        }
    ]
}


def _live() -> dict:
    return {"records": parse_dap_records(LIVE_CLI), "dap_xml": LIVE_XML}


def test_parse_keeps_webvpn_nesting():
    recs = parse_dap_records(LIVE_CLI)
    assert "webvpn" in recs["DAP_VPN_ENG"]
    assert "  appl-acl ACL_WEB_ENG" in recs["DAP_VPN_ENG"]
    assert "  svc ask enable default svc" in recs["DAP_VPN_ENG"]


def test_match_none_is_modelled_and_round_trips():
    parsed = parse_dap_xml(LIVE_XML)
    assert parsed.unknown_elements == []
    rec = parsed.records["DAP_VPN_ENG"]
    assert rec.criteria[0].match == "match-none"
    assert rec.action == "quarantine"
    plugin = DapPlugin()
    assert plugin.validate(DESIRED, ValidationContext()) == []
    xml = generate_dap_xml([rec])
    assert "<value>match-none</value>" in xml
    assert parse_dap_xml(xml).records["DAP_VPN_ENG"] == rec


def test_webvpn_and_match_none_zero_drift_and_import_roundtrip():
    plugin = DapPlugin()
    live = _live()
    sp = plugin.plan(DESIRED, live, PlanContext())
    assert sp.changes == []

    exported, _, warnings = plugin.export_state(live)
    assert warnings == []
    assert exported is not None
    eng = next(r for r in exported["records"] if r["name"] == "DAP_VPN_ENG")
    assert eng["webvpn"] == DESIRED["records"][0]["webvpn"]
    assert eng["action"] == "quarantine"
    assert eng["selection"]["criteria"][0]["match"] == "match-none"
    assert "attributes" not in eng
    assert plugin.plan(exported, live, PlanContext()).changes == []


def test_webvpn_add_uses_submode():
    plugin = DapPlugin()
    live = {"records": {"DfltAccessPolicy": []}, "dap_xml": ""}
    sp = plugin.plan(DESIRED, live, PlanContext())
    add = next(c for c in sp.changes if c.target == "dynamic-access-policy-record DAP_VPN_ENG")
    assert add.commands == [
        "dynamic-access-policy-record DAP_VPN_ENG",
        ' description "Engineering VPN access"',
        " priority 10",
        " action quarantine",
        " webvpn",
        "  appl-acl ACL_WEB_ENG",
        "  file-browsing enable",
        "  svc ask enable default svc",
        "  always-on-vpn profile-setting",
        " exit",
        "exit",
    ]


def test_webvpn_update_negates_inside_submode():
    plugin = DapPlugin()
    desired = {
        "records": [
            {
                "name": "DAP_VPN_ENG",
                "description": "Engineering VPN access",
                "priority": 10,
                "action": "quarantine",
                "webvpn": {
                    "appl_acls": ["ACL_WEB_OPS"],
                    "url_list": {"none": True},
                    "port_forward": {"mode": "disable"},
                    "http_proxy": "auto-start",
                },
            }
        ]
    }
    sp = plugin.plan(desired, _live(), PlanContext())
    upd = next(c for c in sp.changes if c.target == "dynamic-access-policy-record DAP_VPN_ENG")
    assert upd.commands == [
        "dynamic-access-policy-record DAP_VPN_ENG",
        " webvpn",
        "  no appl-acl ACL_WEB_ENG",
        "  no file-browsing enable",
        "  no svc ask",
        "  no always-on-vpn",
        "  appl-acl ACL_WEB_OPS",
        "  url-list none",
        "  port-forward disable",
        "  http-proxy auto-start",
        " exit",
        "exit",
    ]


def test_webvpn_removed_when_not_declared():
    plugin = DapPlugin()
    desired = {
        "records": [
            {
                "name": "DAP_VPN_ENG",
                "description": "Engineering VPN access",
                "priority": 10,
                "action": "quarantine",
            }
        ]
    }
    sp = plugin.plan(desired, _live(), PlanContext())
    upd = next(c for c in sp.changes if c.target == "dynamic-access-policy-record DAP_VPN_ENG")
    assert " no webvpn" in upd.commands


def test_webvpn_validation_and_appl_acl_reference():
    plugin = DapPlugin()
    issues = plugin.validate(
        {
            "records": [
                {
                    "name": "DAP_BAD",
                    "webvpn": {
                        "url_list": {"none": True, "values": ["BM"]},
                        "port_forward": {"mode": "enable"},
                    },
                    "attributes": ["webvpn"],
                }
            ]
        },
        ValidationContext(),
    )
    msgs = " ".join(i.message for i in issues)
    assert "mutually exclusive" in msgs
    assert "needs at least" in msgs
    assert "Declare the DAP webvpn block" in msgs

    reg = default_registry()
    ref_issues = validate_cross_references(
        plugins=[reg.get("cisco_asa", "access-list"), reg.get("cisco_asa", "dap")],
        sections={
            "access-list": [{"name": "ACL_EXISTING", "entries": []}],
            "dap": {"records": [{"name": "DAP_X", "webvpn": {"appl_acls": ["ACL_WEB_MISSING"]}}]},
        },
    )
    assert any("ACL_WEB_MISSING" in i.message for i in ref_issues)


def test_unknown_attribute_name_warns_but_is_kept():
    plugin = DapPlugin()
    desired = {
        "records": [
            {
                "name": "DAP_X",
                "selection": {
                    "criteria": [
                        {
                            "attributes": [
                                {"name": "endpoint.future.thing", "value": "x"},
                                {"name": "aaa.saml.memberOf", "value": "VPN-Engineers"},
                            ]
                        }
                    ]
                },
            }
        ]
    }
    issues = plugin.validate(desired, ValidationContext())
    assert [i.severity for i in issues] == ["warning"]
    assert "endpoint.future.thing" in issues[0].message
    assert _known_attribute_name("endpoint.cert[2].issuer.cn")
    assert _known_attribute_name('endpoint.registry["k"].value')


def test_webvpn_toggle_negation_includes_current_value():
    from carve.platforms.cisco_asa.plugins.dap import _webvpn_negation

    assert _webvpn_negation("http-proxy auto-start") == "no http-proxy auto-start"
    assert _webvpn_negation("url-entry disable") == "no url-entry disable"
    assert _webvpn_negation("file-entry disable") == "no file-entry disable"
    assert _webvpn_negation("port-forward disable") == "no port-forward"
    assert _webvpn_negation("svc ask enable default svc") == "no svc ask"
