"""Unit tests for structured Cisco ASA DAP XML management (disk0:/dap.xml + CLI)."""

from __future__ import annotations

from carve.core.plugin import PlanContext, ValidationContext, default_registry
from carve.core.references import validate_cross_references
from carve.platforms.cisco_asa.plugins.dap import (
    DapAttr,
    DapCriterion,
    DapPlugin,
    DapXmlRecord,
    diff_dap_xml,
    generate_dap_xml,
    parse_dap_xml,
)
from carve.transport.mock import MockSession


def _make_session(cli: str = "", dap_xml: str = "") -> MockSession:
    responses = {
        "show running-config dynamic-access-policy-record": cli,
        "more disk0:/dap.xml": (
            dap_xml
            if dap_xml
            else "%Error opening disk0:/dap.xml (No such file or directory)"
        ),
        "dynamic-access-policy-config activate": "",
    }
    return MockSession(responses=responses)


def test_generate_dap_xml_golden():
    records = [
        DapXmlRecord(name="DfltAccessPolicy", logical_op="and"),
        DapXmlRecord(
            name="DAP_VPN_ENGINEERS",
            logical_op="and",
            criteria=(
                DapCriterion(
                    match="match-all",
                    attributes=(
                        DapAttr(
                            name="aaa.ldap.memberOf",
                            value="CN=VPN-Engineers,OU=Groups,DC=example,DC=com",
                            operator="EQ",
                            type="caseless",
                        ),
                        DapAttr(
                            name="aaa.cisco.grouppolicy",
                            value="GP_CORP_VPN",
                            operator="EQ",
                        ),
                    ),
                ),
            ),
            lua='EVAL(endpoint.anyconnect.clientversion, "GE", "5.1.0", "version")',
            action="continue",
        ),
        DapXmlRecord(name="DAP_BASIC_FALLBACK", logical_op="and", action="continue"),
    ]
    xml = generate_dap_xml(records)
    expected = (
        "<dapRecordList>\n"
        "  <dapRecord>\n"
        "    <dapName>\n"
        "      <value>DfltAccessPolicy</value>\n"
        "    </dapName>\n"
        "    <dapViewsRelation>\n"
        "      <value>and</value>\n"
        "    </dapViewsRelation>\n"
        "    <dapBasicView>\n"
        "      <dapSelection>\n"
        "        <dapPolicy>\n"
        "          <value>match-all</value>\n"
        "        </dapPolicy>\n"
        "      </dapSelection>\n"
        "    </dapBasicView>\n"
        "  </dapRecord>\n"
        "  <dapRecord>\n"
        "    <dapName>\n"
        "      <value>DAP_VPN_ENGINEERS</value>\n"
        "    </dapName>\n"
        "    <dapViewsRelation>\n"
        "      <value>and</value>\n"
        "    </dapViewsRelation>\n"
        "    <advancedView>\n"
        '      <value>EVAL(endpoint.anyconnect.clientversion, "GE", "5.1.0", "version")</value>\n'
        "    </advancedView>\n"
        "    <dapBasicView>\n"
        "      <dapSelection>\n"
        "        <dapPolicy>\n"
        "          <value>match-all</value>\n"
        "        </dapPolicy>\n"
        "        <attr>\n"
        "          <name>aaa.ldap.memberOf</name>\n"
        "          <value>CN=VPN-Engineers,OU=Groups,DC=example,DC=com</value>\n"
        "          <operation>EQ</operation>\n"
        "          <type>caseless</type>\n"
        "        </attr>\n"
        "        <attr>\n"
        "          <name>aaa.cisco.grouppolicy</name>\n"
        "          <value>GP_CORP_VPN</value>\n"
        "          <operation>EQ</operation>\n"
        "        </attr>\n"
        "      </dapSelection>\n"
        "    </dapBasicView>\n"
        "    <action>\n"
        "      <value>continue</value>\n"
        "    </action>\n"
        "  </dapRecord>\n"
        "  <dapRecord>\n"
        "    <dapName>\n"
        "      <value>DAP_BASIC_FALLBACK</value>\n"
        "    </dapName>\n"
        "    <dapViewsRelation>\n"
        "      <value>and</value>\n"
        "    </dapViewsRelation>\n"
        "    <dapBasicView>\n"
        "      <dapSelection>\n"
        "        <dapPolicy>\n"
        "          <value>match-all</value>\n"
        "        </dapPolicy>\n"
        "      </dapSelection>\n"
        "    </dapBasicView>\n"
        "    <action>\n"
        "      <value>continue</value>\n"
        "    </action>\n"
        "  </dapRecord>\n"
        "</dapRecordList>\n"
    )
    assert xml == expected


def test_xml_escaping_and_parse_roundtrip():
    records = [
        DapXmlRecord(
            name="DAP_RD_TEAM",
            logical_op="or",
            criteria=(
                DapCriterion(
                    match="match-any",
                    attributes=(
                        DapAttr(
                            name="aaa.ldap.memberOf",
                            value="CN=R&D <Core>,OU=Groups,DC=example,DC=com",
                            operator="EQ",
                            type="caseless",
                        ),
                        DapAttr(
                            name="endpoint.anyconnect.clientversion",
                            value="5.1.0",
                            operator="GE",
                            type="version",
                        ),
                    ),
                ),
            ),
            lua='EVAL(aaa.ldap.department,"EQ","R&D <1>","string") and 1 < 2',
            action="continue",
        )
    ]
    xml = generate_dap_xml(records)
    assert "R&amp;D &lt;Core&gt;" in xml
    assert "1 &lt; 2" in xml

    parsed = parse_dap_xml(xml)
    assert parsed.parse_error is None
    assert parsed.unknown_elements == []
    assert parsed.records["DAP_RD_TEAM"] == records[0].normalized()


def test_parse_dap_xml_multiple_policies_in_single_selection():
    xml = """
    <dapRecordList>
      <dapRecord>
        <dapName><value>DAP_MULTI</value></dapName>
        <dapViewsRelation><value>and</value></dapViewsRelation>
        <dapBasicView>
          <dapSelection>
            <dapPolicy><value>match-any</value></dapPolicy>
            <attr>
              <name>aaa.cisco.tunnelgroup</name>
              <value>TG_REMOTE_A</value>
              <operation>EQ</operation>
            </attr>
            <dapPolicy><value>match-all</value></dapPolicy>
            <attr>
              <name>aaa.ldap.memberOf</name>
              <value>CN=VPN-Ops,OU=Groups,DC=example,DC=com</value>
              <operation>EQ</operation>
              <type></type>
            </attr>
          </dapSelection>
        </dapBasicView>
      </dapRecord>
    </dapRecordList>
    """
    parsed = parse_dap_xml(xml)
    assert parsed.parse_error is None
    assert parsed.unknown_elements == []
    rec = parsed.records["DAP_MULTI"]
    assert len(rec.criteria) == 2
    assert rec.criteria[0].match == "match-any"
    assert rec.criteria[1].match == "match-all"
    assert rec.criteria[1].attributes[0].type is None


def test_diff_dap_xml_per_record_readable_output():
    live = {
        "DfltAccessPolicy": DapXmlRecord(name="DfltAccessPolicy"),
        "DAP_ENG": DapXmlRecord(
            name="DAP_ENG",
            logical_op="and",
            criteria=(
                DapCriterion(
                    match="match-all",
                    attributes=(
                        DapAttr("aaa.ldap.memberOf", "CN=OldGroup,DC=example,DC=com", "EQ"),
                    ),
                ),
            ),
            action="continue",
        ),
        "DAP_LEGACY": DapXmlRecord(name="DAP_LEGACY", action="terminate"),
    }
    desired = {
        "DfltAccessPolicy": DapXmlRecord(name="DfltAccessPolicy"),
        "DAP_ENG": DapXmlRecord(
            name="DAP_ENG",
            logical_op="or",
            criteria=(
                DapCriterion(
                    match="match-any",
                    attributes=(
                        DapAttr(
                            "aaa.ldap.memberOf",
                            "CN=NewGroup,DC=example,DC=com",
                            "EQ",
                            "caseless",
                        ),
                    ),
                ),
            ),
            lua='EVAL(aaa.cisco.grouppolicy,"EQ","GP_ENG","string")',
            action="continue",
        ),
        "DAP_OPS": DapXmlRecord(name="DAP_OPS", action="continue"),
    }
    before, diffs = diff_dap_xml(live, desired)
    assert before
    joined = "\n".join(diffs)
    assert "DAP DAP_ENG: logical_op and -> or" in joined
    assert "DAP DAP_ENG: add lua expression" in joined
    assert "DAP DAP_ENG: criteria[0].match match-all -> match-any" in joined
    assert (
        "DAP DAP_ENG: criteria[0] remove attr "
        "aaa.ldap.memberOf EQ CN=OldGroup,DC=example,DC=com"
    ) in joined
    assert (
        "DAP DAP_ENG: criteria[0] add attr "
        "aaa.ldap.memberOf EQ CN=NewGroup,DC=example,DC=com (caseless)"
    ) in joined
    assert "DAP DAP_LEGACY: remove record" in joined
    assert "DAP DAP_OPS: add record" in joined


def test_structured_plan_apply_and_zero_drift_roundtrip():
    plugin = DapPlugin()
    desired = {
        "records": [
            {
                "name": "DAP_VPN_ENG",
                "description": "Engineering VPN",
                "priority": 10,
                "action": "continue",
                "network_acls": ["ACL_VPN_ENG"],
                "selection": {
                    "logical_op": "and",
                    "criteria": [
                        {
                            "match": "match-all",
                            "attributes": [
                                {
                                    "name": "aaa.ldap.memberOf",
                                    "value": "CN=VPN-Engineers,OU=Groups,DC=example,DC=com",
                                    "operator": "EQ",
                                    "caseless": True,
                                },
                                {
                                    "name": "aaa.cisco.grouppolicy",
                                    "value": "GP_CORP_VPN",
                                    "operator": "EQ",
                                },
                            ],
                        }
                    ],
                },
            }
        ]
    }
    assert plugin.validate(desired, ValidationContext()) == []

    # 1. Initial plan against baseline ASA (only DfltAccessPolicy, no dap.xml)
    session = _make_session(cli="dynamic-access-policy-record DfltAccessPolicy\n")
    live = plugin.fetch(session)
    sp = plugin.plan(desired, live, PlanContext())

    targets = [c.target for c in sp.changes]
    assert "disk0:/dap.xml" in targets
    assert "dynamic-access-policy-record DAP_VPN_ENG" in targets

    xml_change = next(c for c in sp.changes if c.target == "disk0:/dap.xml")
    assert any("DAP DAP_VPN_ENG: add record" in ln for ln in xml_change.after)
    assert any("aaa.ldap.memberOf EQ CN=VPN-Engineers" in ln for ln in xml_change.after)
    assert "dynamic-access-policy-config activate" in xml_change.commands

    # 2. Apply sends CLI config, SCP upload, and exec-mode activate
    res = plugin.apply(sp, session)
    assert res.success
    assert any("dynamic-access-policy-record DAP_VPN_ENG" in c for c in session.config_commands)
    assert len(session.transfers) == 1
    assert session.transfers[0]["dest"] == "dap.xml"
    assert "dynamic-access-policy-config activate" in session.commands

    # 3. Re-plan against updated live state -> 0 drift
    generated_xml = plugin._pending_xml
    assert generated_xml is not None
    live_after = {
        "records": {
            "DfltAccessPolicy": [],
            "DAP_VPN_ENG": [
                "description Engineering VPN",
                "priority 10",
                "action continue",
                "network-acl ACL_VPN_ENG",
            ],
        },
        "dap_xml": generated_xml,
    }
    sp2 = plugin.plan(desired, live_after, PlanContext())
    assert sp2.changes == []


def test_authoritative_pruning_removes_from_cli_and_xml_and_respects_ignore():
    plugin = DapPlugin()
    live_xml = generate_dap_xml(
        [
            DapXmlRecord(name="DfltAccessPolicy"),
            DapXmlRecord(name="DAP_KEEP", action="continue"),
            DapXmlRecord(name="DAP_STALE", action="terminate"),
            DapXmlRecord(name="DAP_IGNORED_1", action="continue"),
        ]
    )
    live = {
        "records": {
            "DfltAccessPolicy": [],
            "DAP_KEEP": ["action continue"],
            "DAP_STALE": ["action terminate"],
            "DAP_IGNORED_1": ["action continue"],
        },
        "dap_xml": live_xml,
    }
    desired = {
        "ignore": ["DAP_IGNORED_*"],
        "records": [
            {
                "name": "DAP_KEEP",
                "action": "continue",
                "selection": {"logical_op": "and", "criteria": []},
            }
        ],
    }
    sp = plugin.plan(desired, live, PlanContext())
    cli_deletes = [c.target for c in sp.changes if c.action.value == "delete"]
    assert cli_deletes == ["dynamic-access-policy-record DAP_STALE"]

    xml_change = next(c for c in sp.changes if c.target == "disk0:/dap.xml")
    assert any("DAP DAP_STALE: remove record" in ln for ln in xml_change.after)
    assert plugin._pending_xml is not None
    parsed_next = parse_dap_xml(plugin._pending_xml)
    assert "DfltAccessPolicy" in parsed_next.records
    assert "DAP_KEEP" in parsed_next.records
    assert "DAP_IGNORED_1" in parsed_next.records
    assert "DAP_STALE" not in parsed_next.records


def test_validation_errors_and_consistency_and_acl_references():
    plugin = DapPlugin()
    ctx = ValidationContext()

    # Mixing legacy raw XML and structured selection
    issues = plugin.validate(
        {
            "dap_xml_content": "<dapRecordList/>",
            "records": [
                {
                    "name": "DAP_A",
                    "selection": {"logical_op": "and", "criteria": []},
                }
            ],
        },
        ctx,
    )
    assert any("Cannot mix" in i.message for i in issues)

    # Raw XML <-> CLI record mismatch (DfltAccessPolicy exempted)
    raw_xml = generate_dap_xml(
        [
            DapXmlRecord(name="DfltAccessPolicy"),
            DapXmlRecord(name="DAP_ONLY_IN_XML"),
        ]
    )
    issues = plugin.validate(
        {
            "dap_xml_content": raw_xml,
            "records": [{"name": "DAP_ONLY_IN_CLI", "action": "continue"}],
        },
        ctx,
    )
    msgs = [i.message for i in issues]
    assert any("DAP_ONLY_IN_XML" in m and "missing from CLI" in m for m in msgs)
    assert any("DAP_ONLY_IN_CLI" in m and "missing from dap.xml" in m for m in msgs)

    # Invalid selection fields
    issues = plugin.validate(
        {
            "records": [
                {
                    "name": "DAP_BAD",
                    "selection": {
                        "logical_op": "xor",
                        "criteria": [
                            {
                                "match": "match-some",
                                "attributes": [
                                    {
                                        "name": "aaa.ldap.memberOf",
                                        "value": "CN=X",
                                        "operator": "LIKE",
                                        "type": "caseless",
                                        "caseless": True,
                                    }
                                ],
                            }
                        ],
                    },
                }
            ]
        },
        ctx,
    )
    msgs = " ".join(i.message for i in issues)
    assert "logical_op" in msgs
    assert "criteria match" in msgs
    assert "operator" in msgs
    assert "not both" in msgs

    # Cross-section network-acl reference check
    reg = default_registry()
    ref_issues = validate_cross_references(
        plugins=[reg.get("cisco_asa", "access-list"), reg.get("cisco_asa", "dap")],
        sections={
            "access-list": [{"name": "ACL_EXISTING", "rules": []}],
            "dap": {
                "records": [
                    {
                        "name": "DAP_ENG",
                        "network_acls": ["ACL_MISSING"],
                        "selection": {"logical_op": "and", "criteria": []},
                    }
                ]
            },
        },
    )
    assert any("ACL_MISSING" in i.message for i in ref_issues)


def test_import_structured_roundtrip_and_unknown_xml_fallback():
    plugin = DapPlugin()
    live_xml = generate_dap_xml(
        [
            DapXmlRecord(name="DfltAccessPolicy"),
            DapXmlRecord(
                name="DAP_VPN_ENG",
                logical_op="and",
                criteria=(
                    DapCriterion(
                        match="match-any",
                        attributes=(
                            DapAttr(
                                "aaa.ldap.memberOf",
                                "CN=VPN-Engineers,OU=Groups,DC=example,DC=com",
                                "EQ",
                                "caseless",
                            ),
                            DapAttr(
                                "endpoint.anyconnect.clientversion",
                                "5.1.0",
                                "GE",
                                "version",
                            ),
                        ),
                    ),
                ),
                lua='EVAL(aaa.cisco.grouppolicy,"EQ","GP_CORP_VPN","string")',
                action="continue",
            ),
        ]
    )
    live = {
        "records": {
            "DfltAccessPolicy": [],
            "DAP_VPN_ENG": [
                "description Engineering VPN",
                "priority 10",
                "action continue",
                "user-message Welcome engineers",
                "network-acl ACL_VPN_ENG",
            ],
        },
        "dap_xml": live_xml,
    }
    exported, secrets, warnings = plugin.export_state(live, host="asav-lab")
    assert secrets == []
    assert warnings == []
    assert exported is not None
    assert "dap_xml_content" not in exported

    by_name = {r["name"]: r for r in exported["records"]}
    assert "selection" not in by_name["DfltAccessPolicy"]
    eng = by_name["DAP_VPN_ENG"]
    assert eng["description"] == "Engineering VPN"
    assert eng["priority"] == 10
    assert eng["action"] == "continue"
    assert eng["user_message"] == "Welcome engineers"
    assert eng["network_acls"] == ["ACL_VPN_ENG"]
    assert eng["selection"]["logical_op"] == "and"
    assert eng["selection"]["criteria"][0]["match"] == "match-any"
    assert eng["selection"]["criteria"][0]["attributes"][0]["caseless"] is True
    assert eng["selection"]["criteria"][0]["attributes"][1]["type"] == "version"
    assert "EVAL(" in eng["selection"]["lua"]

    # Planning the imported YAML against the same live state must have 0 drift
    assert plugin.validate(exported, ValidationContext()) == []
    sp = plugin.plan(exported, live, PlanContext())
    assert sp.changes == []

    # Unknown XML element falls back to raw mode with warning
    unknown_xml = (
        "<dapRecordList><dapRecord>"
        "<dapName><value>DAP_CUSTOM</value></dapName>"
        "<dapViewsRelation><value>and</value></dapViewsRelation>"
        "<customVendorExtension>foo</customVendorExtension>"
        "</dapRecord></dapRecordList>"
    )
    exported_fb, _, warnings_fb = plugin.export_state(
        {"records": {"DAP_CUSTOM": ["action continue"]}, "dap_xml": unknown_xml},
        host="asav-lab",
    )
    assert exported_fb is not None
    assert exported_fb["dap_xml_content"] == unknown_xml
    assert len(warnings_fb) == 1
    assert "customVendorExtension" in warnings_fb[0]
