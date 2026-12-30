"""Unit tests for Phase 2: platform-neutral Tier-0 raw-CLI base layer."""

from __future__ import annotations

import json
import re
from pathlib import Path

import jsonschema
import yaml
from rich.console import Console

from carve.core.engine import Engine
from carve.core.models import REDACTED, ChangeAction, RiskSeverity
from carve.core.plugin import PlanContext, ValidationContext, default_registry
from carve.core.secrets import redact_structure
from carve.platforms.cisco_asa import load_builtin_specs
from carve.platforms.cisco_asa.raw import build_asa_raw_profile
from carve.raw import (
    NegationRule,
    OwnershipRule,
    RawCliPlugin,
    RawPlatformProfile,
    parse_config_tree,
)
from carve.reporting import render_plan
from carve.transport.mock import MockSession

ASA_REALISTIC_CONFIG = """\
: Saved
:
: Serial Number: 9A000000001
: Hardware:   ASAv, 2048 MB RAM
:
ASA Version 9.20(4)54
!
terminal width 511
hostname fw-edge-01
enable password $pbkdf2-sha512$5000$AAAA$BBBB pbkdf2
names
no mac-address auto
ftp mode passive
arp timeout 14400
no arp permit-nonconnected
arp rate-limit 8192
!
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 198.51.100.2 255.255.255.0
!
interface Management0/0
 management-only
 nameif management
 security-level 100
 ip address 192.0.2.10 255.255.255.0
!
object network WEB-01
 host 192.0.2.50
mtu outside 1500
no failover
no snmp-server location
no snmp-server contact
aaa authentication ssh console LOCAL
aaa authentication login-history
ssh scopy enable
ssh stricthostkeycheck
ssh timeout 5
ssh 192.0.2.0 255.255.255.0 management
crypto ipsec security-association pmtu-aging infinite
crypto ca trustpoint TP-TEST
 no validation-usage
 crl configure
crypto ca trustpool policy
 auto-import
telnet timeout 10
console timeout 0
threat-detection basic-threat
no threat-detection statistics tcp-intercept
username admin password $pbkdf2-sha512$5000$CCCC$DDDD pbkdf2 privilege 15
prompt hostname context
call-home
 profile License
  destination address http https://tools.cisco.com/its/service/oddce/services/DDCEService
  destination transport-method http
 profile CiscoTAC-1
  no active
  destination transport-method http
Cryptochecksum:deadbeef0123456789abcdef01234567
: end
"""


def _asa_raw_plugin() -> RawCliPlugin:
    return RawCliPlugin(build_asa_raw_profile(load_builtin_specs()))


# ------------------------------------------------------------------ tree parser
def test_parse_config_tree_nested_and_ephemeral():
    profile = build_asa_raw_profile(load_builtin_specs())
    tree = parse_config_tree(
        ASA_REALISTIC_CONFIG, ephemeral_patterns=profile.ephemeral_patterns
    )
    roots = tree.root_lines()
    # Ephemeral lines stripped
    assert ": Saved" not in roots
    assert "!" not in roots
    assert "ASA Version 9.20(4)54" not in roots
    assert "terminal width 511" not in roots
    assert not any(r.startswith("Cryptochecksum:") for r in roots)
    assert ": end" not in roots

    # 3-level nested block parsed accurately
    ch = tree.merged_root("call-home")
    assert ch is not None
    assert [c.line for c in ch.children] == ["profile License", "profile CiscoTAC-1"]
    assert ch.children[0].children[0].line == (
        "destination address http https://tools.cisco.com/its/service/oddce/services/DDCEService"
    )
    assert ch.children[1].children[0].line == "no active"


def test_parse_config_tree_merges_duplicate_parents():
    cfg = """\
object network WEB-01
 host 192.0.2.10
object network WEB-01
 nat (inside,outside) static 198.51.100.10
"""
    tree = parse_config_tree(cfg)
    assert len(tree.find_roots("object network WEB-01")) == 2
    merged = tree.merged_root("object network WEB-01")
    assert merged is not None
    assert [c.line for c in merged.children] == [
        "host 192.0.2.10",
        "nat (inside,outside) static 198.51.100.10",
    ]


# ------------------------------------------------------------------ schema
def test_raw_schema_is_valid_draft_2020_12():
    plugin = _asa_raw_plugin()
    schema = plugin.schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    v = jsonschema.Draft202012Validator(schema)

    # Valid document with lines, nested blocks, and absent
    valid = {
        "lines": ["ftp mode passive", "arp timeout 14400"],
        "blocks": [
            {
                "parent": "call-home",
                "children": [
                    {
                        "parent": "profile License",
                        "children": ["destination transport-method http"],
                    }
                ],
            }
        ],
        "absent": ["telnet timeout 10"],
    }
    assert list(v.iter_errors(valid)) == []

    # Invalid: unknown top-level key
    assert list(v.iter_errors({"unknown": []}))
    # Invalid: block missing parent
    assert list(v.iter_errors({"blocks": [{"children": ["foo"]}]}))
    # Invalid: empty string
    assert list(v.iter_errors({"lines": [""]}))


# ------------------------------------------------------------------ ownership
def test_ownership_rejects_tier1_and_tier2_lines():
    plugin = _asa_raw_plugin()
    desired = {
        "lines": [
            "hostname fw-01",
            "ntp server 192.0.2.123",
            "ssh 192.0.2.0 255.255.255.0 management",
            "no ssh 192.0.2.0 255.255.255.0 management",
            "no snmp-server location",
            "username admin password secret privilege 15",
            "enable password secret",
            "access-list OUTSIDE_IN extended permit ip any any",
            "ftp mode passive",  # allowed!
            "ssh stricthostkeycheck",  # allowed (not modeled by ssh.yaml)!
        ],
        "blocks": [
            {"parent": "interface GigabitEthernet0/0", "children": ["no shutdown"]},
            {"parent": "object network WEB-01", "children": ["host 192.0.2.10"]},
            {"parent": "crypto ca trustpoint TP-1", "children": ["no validation-usage"]},
            {
                "parent": "sla monitor 10",
                "children": ["type echo protocol ipIcmpEcho 198.51.100.1 interface outside"],
            },  # allowed!
        ],
        "absent": [
            "mtu outside 1500",
            "ftp mode passive",  # conflict with lines!
        ],
    }
    issues = plugin.validate(desired, ValidationContext())
    msgs = [i.message for i in issues]

    assert any("'hostname'" in m for m in msgs)
    assert any("'ntp'" in m for m in msgs)
    assert any("'ssh'" in m for m in msgs)
    assert any("'snmp'" in m for m in msgs)
    assert any("'username'" in m for m in msgs)
    assert any("'access-list'" in m for m in msgs)
    assert any("'interface'" in m for m in msgs)
    assert any("'object-network'" in m for m in msgs)
    assert any("'crypto-pki'" in m for m in msgs)
    assert any("'mtu'" in m for m in msgs)
    # Conflict between lines and absent
    assert any("both present" in m for m in msgs)
    # Allowed lines did NOT produce ownership errors
    assert not any("ssh stricthostkeycheck" in m for m in msgs)
    assert not any("sla monitor 10" in m for m in msgs)
    # Secret in validation message is masked
    assert not any("password secret" in m for m in msgs)
    assert any(REDACTED in m for m in msgs)


def test_validate_rejects_ephemeral_lines():
    plugin = _asa_raw_plugin()
    issues = plugin.validate(
        {"lines": ["!", "ASA Version 9.20(4)54", "terminal width 511"]},
        ValidationContext(),
    )
    assert len(issues) == 3
    assert all("ephemeral" in i.message for i in issues)


# ------------------------------------------------------------------ diff & negation
def test_plan_adds_lines_and_leaves_unrelated_lines_alone():
    plugin = _asa_raw_plugin()
    tree = parse_config_tree(
        "ftp mode passive\narp timeout 14400\nprompt hostname context\n"
    )
    desired = {"lines": ["ftp mode passive", "no pager"]}
    sp = plugin.plan(desired, tree, PlanContext())
    assert len(sp.changes) == 1
    ch = sp.changes[0]
    assert ch.action == ChangeAction.ADD
    assert ch.commands == ["no pager"]


def test_plan_block_diffs_children_and_removes_extra_only_inside_owned_parent():
    plugin = _asa_raw_plugin()
    cfg = """\
crypto ikev2 policy 10
 encryption aes-128
 integrity sha1
 group 14
 lifetime seconds 86400
crypto ikev2 policy 20
 encryption aes-256
"""
    tree = parse_config_tree(cfg)
    desired = {
        "blocks": [
            {
                "parent": "crypto ikev2 policy 10",
                "children": [
                    "encryption aes-256",
                    "integrity sha256",
                    "group 14",
                ],
            }
        ]
    }
    sp = plugin.plan(desired, tree, PlanContext())
    assert len(sp.changes) == 1
    ch = sp.changes[0]
    assert ch.action == ChangeAction.UPDATE
    assert ch.target == "crypto ikev2 policy 10"
    assert ch.commands[0] == "crypto ikev2 policy 10"
    assert " encryption aes-256" in ch.commands
    assert " integrity sha256" in ch.commands
    assert " no encryption aes-128" in ch.commands
    assert " no integrity sha1" in ch.commands
    # ASA negation override for lifetime seconds
    assert " no lifetime seconds" in ch.commands
    assert ch.commands[-1] == "exit"
    # Unrelated policy 20 was NOT touched
    assert not any("policy 20" in c for c in ch.commands)


def test_asa_negation_overrides():
    profile = build_asa_raw_profile(load_builtin_specs())
    assert profile.negate("sysopt connection tcpmss 1380") == "no sysopt connection tcpmss 1380"
    assert (
        profile.negate("sysopt connection tcpmss minimum 536")
        == "no sysopt connection tcpmss minimum 536"
    )
    assert profile.negate("fragment size 200 outside") == "no fragment size 200 outside"
    assert profile.negate("fragment chain 200 inside") == "no fragment chain 200 inside"
    assert profile.negate("fragment timeout 5 outside") == "no fragment timeout 5 outside"
    assert profile.negate("description Old text") == "no description"
    assert profile.negate("lifetime seconds 86400") == "no lifetime seconds"
    assert profile.negate("no active") == "active"
    assert profile.negate("ftp mode passive") == "no ftp mode passive"


def test_plan_nested_3_level_block_diff():
    plugin = _asa_raw_plugin()
    cfg = """\
call-home
 profile License
  destination transport-method http
 profile CiscoTAC-1
  no active
  destination transport-method http
"""
    tree = parse_config_tree(cfg)
    desired = {
        "blocks": [
            {
                "parent": "call-home",
                "children": [
                    {
                        "parent": "profile License",
                        "children": ["destination transport-method http"],
                    },
                    {
                        "parent": "profile CiscoTAC-1",
                        "children": ["destination transport-method http"],
                    },
                ],
            }
        ]
    }
    sp = plugin.plan(desired, tree, PlanContext())
    assert len(sp.changes) == 1
    cmds = sp.changes[0].commands
    assert cmds == [
        "call-home",
        " profile CiscoTAC-1",
        "  active",
        " exit",
        "exit",
    ]


# ------------------------------------------------------------------ MGMT_ACCESS guards
def test_mgmt_access_guards_on_all_sensitive_patterns():
    plugin = _asa_raw_plugin()
    sensitive_present = """\
ssh stricthostkeycheck
http server idle-timeout 20
aaa authentication login-history
username temp password secret
enable password secret
interface Management0/0
 management-only
crypto key generate rsa modulus 2048
"""
    tree = parse_config_tree(sensitive_present)

    # Removal via absent raises HIGH MGMT_ACCESS for every single one
    desired_absent = {
        "absent": [
            "ssh stricthostkeycheck",
            "http server idle-timeout 20",
            "aaa authentication login-history",
            "username temp password secret",
            "enable password secret",
            "interface Management0/0",
            "crypto key generate rsa modulus 2048",
        ]
    }
    sp = plugin.plan(desired_absent, tree, PlanContext())
    assert len(sp.changes) == 7
    for ch in sp.changes:
        assert ch.action == ChangeAction.DELETE
        assert ch.phase == "reverse"
        mgmt_risks = [r for r in ch.risks if r.code == "MGMT_ACCESS"]
        assert len(mgmt_risks) == 1, f"Missing MGMT_ACCESS on {ch.target}"
        assert mgmt_risks[0].severity == RiskSeverity.HIGH

    # Adding a sensitive raw line also raises HIGH MGMT_ACCESS
    sp_add = plugin.plan(
        {"lines": ["crypto key zeroize rsa"]}, parse_config_tree(""), PlanContext()
    )
    assert len(sp_add.changes) == 1
    assert sp_add.changes[0].risks[0].code == "MGMT_ACCESS"
    assert sp_add.changes[0].risks[0].severity == RiskSeverity.HIGH

    # Non-management removal raises MEDIUM REMOVAL
    sp_non_mgmt = plugin.plan(
        {"absent": ["ftp mode passive"]},
        parse_config_tree("ftp mode passive\n"),
        PlanContext(),
    )
    assert sp_non_mgmt.changes[0].risks[0].code == "REMOVAL"
    assert sp_non_mgmt.changes[0].risks[0].severity == RiskSeverity.MEDIUM


# ------------------------------------------------------------------ secret masking
def test_secret_ref_resolution_and_masking_end_to_end(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CARVE_TEST_PSK", "SuperSecretPsk99!")
    monkeypatch.setenv("CARVE_SSH_PW", "LabPass123!")

    root = tmp_path / "cfg"
    (root / "devices").mkdir(parents=True)
    (root / "carve.yaml").write_text(
        yaml.safe_dump({"secrets": {"backend": "env"}}), encoding="utf-8"
    )
    (root / "inventory.yaml").write_text(
        yaml.safe_dump(
            {
                "hosts": {
                    "fw-01": {
                        "platform": "cisco_asa",
                        "environment": "staging",
                        "connection": {
                            "host": "192.0.2.1",
                            "username": "carve",
                            "password": "{{ secret:CARVE_SSH_PW }}",
                        },
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    (root / "devices" / "fw-01.yaml").write_text(
        yaml.safe_dump(
            {
                "raw": {
                    "lines": ["tacacs-server key {{ secret:CARVE_TEST_PSK }}"],
                    "blocks": [
                        {
                            "parent": "sla monitor 10",
                            "children": ["password {{ secret:CARVE_TEST_PSK }}"],
                        }
                    ],
                }
            }
        ),
        encoding="utf-8",
    )

    class _UpdatingSession(MockSession):
        sent: list[str]

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.sent = []

        def send_config(self, commands, check=True):
            self.sent.extend(commands)
            out = super().send_config(commands, check=check)
            self.running_config = (
                "tacacs-server key *****\n"
                "sla monitor 10\n"
                " password *****\n"
            )
            return out

    session = _UpdatingSession(host="fw-01", running_config="")
    engine = Engine(root, session_factory=lambda _dev: session)

    report = engine.validate(host="fw-01")
    assert report.valid, [i.message for i in report.issues]

    plans = engine.plan(host="fw-01", sections=["raw"])
    assert len(plans) == 1
    plan = plans[0]
    secrets = engine.secret_values()
    buf = Console(record=True, width=120)
    render_plan(plan, buf)
    plan_text = buf.export_text()
    plan_json = json.dumps(redact_structure(plan.model_dump(mode='json'), secrets))

    # Secret never appears in plan model, text, or JSON
    assert "SuperSecretPsk99!" not in plan_text
    assert "SuperSecretPsk99!" not in plan_json
    assert "SuperSecretPsk99!" not in json.dumps(plan.model_dump(mode="json"))
    assert REDACTED in plan_text

    # Apply sends the real resolved secret to the device, but masks commands_sent
    results = engine.apply(host="fw-01", sections=["raw"], write_memory=False, snapshot=False)
    assert len(results) == 1
    res = results[0]
    assert res.success
    sent_to_device = session.sent
    assert "tacacs-server key SuperSecretPsk99!" in sent_to_device
    assert " password SuperSecretPsk99!" in sent_to_device
    assert all("SuperSecretPsk99!" not in c for s in res.sections for c in s.commands_sent)


# ------------------------------------------------------------------ import round-trip
def test_raw_import_captures_only_unmodelled_and_replans_zero_drift(tmp_path: Path):
    plugin = _asa_raw_plugin()
    session = MockSession(host="asav-test", running_config=ASA_REALISTIC_CONFIG)
    current = plugin.fetch(session)

    exported, secrets, warnings = plugin.export_state(current, host="asav-test")
    assert exported is not None
    assert warnings == []
    assert secrets == []

    # Owned lines must NOT be in raw export
    exported_lines = exported.get("lines", [])
    exported_parents = [b["parent"] for b in exported.get("blocks", [])]
    for owned in [
        "hostname fw-edge-01",
        "mtu outside 1500",
        "no failover",
        "no snmp-server location",
        "aaa authentication ssh console LOCAL",
        "ssh scopy enable",
        "threat-detection basic-threat",
        "no threat-detection statistics tcp-intercept",
    ]:
        assert owned not in exported_lines
    for owned_parent in [
        "interface GigabitEthernet0/0",
        "interface Management0/0",
        "object network WEB-01",
        "crypto ca trustpoint TP-TEST",
    ]:
        assert owned_parent not in exported_parents

    # Unmodelled lines & blocks ARE in raw export
    assert "ftp mode passive" in exported_lines
    assert "arp timeout 14400" in exported_lines
    assert "ssh stricthostkeycheck" in exported_lines
    assert "aaa authentication login-history" in exported_lines
    assert "prompt hostname context" in exported_lines
    assert "call-home" in exported_parents
    assert "crypto ca trustpool policy" in exported_parents

    # Schema valid & ownership valid
    jsonschema.Draft202012Validator(plugin.schema()).validate(exported)
    assert plugin.validate(exported, ValidationContext()) == []

    # Re-plan immediately -> ZERO drift!
    sp = plugin.plan(exported, current, PlanContext())
    assert not sp.has_changes
    verify_res = plugin.verify(exported, session)
    assert verify_res.in_sync


# ------------------------------------------------------------------ platform-neutrality
def test_raw_plugin_is_platform_neutral_for_ios():
    ios_profile = RawPlatformProfile(
        platform="cisco_ios",
        ephemeral_patterns=(re.compile(r"^!$"), re.compile(r"^version\b")),
        ownership_rules=(
            OwnershipRule("hostname", re.compile(r"^hostname\s+")),
        ),
        negation_overrides=(
            NegationRule(re.compile(r"^description\s+.+$"), "no description"),
        ),
    )
    plugin = RawCliPlugin(ios_profile)
    assert plugin.platform == "cisco_ios"
    assert plugin.tier == 0

    ios_cfg = """\
version 17.9
!
hostname rtr-core-01
ip cef
router ospf 1
 router-id 192.0.2.1
 network 192.0.2.0 0.0.0.255 area 0
!
"""
    session = MockSession(host="rtr-core-01", running_config=ios_cfg)
    tree = plugin.fetch(session)
    exported, _, _ = plugin.export_state(tree, host="rtr-core-01")
    assert exported is not None
    assert "ip cef" in exported["lines"]
    assert "hostname rtr-core-01" not in exported["lines"]
    assert exported["blocks"][0]["parent"] == "router ospf 1"
    assert plugin.verify(exported, session).in_sync


def test_raw_plugin_registered_in_default_registry():
    reg = default_registry()
    assert reg.has("cisco_asa", "raw")
    p = reg.get("cisco_asa", "raw")
    assert p.tier == 0
    assert p.depends_on == ()


def test_asa_masked_secret_in_live_config_causes_no_drift():
    plugin = _asa_raw_plugin()
    live = """\
crypto ikev1 key *****
crypto ikev2 policy 10
 pre-shared-key *****
"""
    tree = parse_config_tree(live)
    desired = {
        "lines": ["crypto ikev1 key SuperSecretPsk99!"],
        "blocks": [
            {
                "parent": "crypto ikev2 policy 10",
                "children": ["pre-shared-key SuperSecretPsk99!"],
            }
        ],
    }
    sp = plugin.plan(desired, tree, PlanContext())
    assert not sp.has_changes
