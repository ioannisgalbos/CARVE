"""Comprehensive unit tests for Phase 1 ASA day-0 and common-gap sections.

Covers all 12 Phase 1 sections:
  Tier-1 specs (10): hostname, clock, icmp, mtu, dhcpd, dhcprelay,
                     threat-detection, aaa, sysopt, fragment
  Tier-2 plugins (2): username, banner

Tests validate, plan, apply, 0-drift re-plan (including ASA 9.20 pbkdf2/encrypted
hashed passwords and multi-line banners), import round-trip, JSON Schema export,
secret masking, and high-severity MGMT_ACCESS risk flags.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml
from typer.testing import CliRunner

from carve.cli import app
from carve.core.engine import Engine
from carve.core.models import REDACTED, ChangeAction, RiskSeverity
from carve.core.plugin import PlanContext, ValidationContext, default_registry
from carve.platforms.cisco_asa.plugins.banner import BannerPlugin, parse_banner_config
from carve.platforms.cisco_asa.plugins.username import UsernamePlugin, parse_username_config
from carve.transport.mock import MockSession
from tests.unit.conftest import write

runner = CliRunner()

PHASE1_SECTIONS = (
    "hostname",
    "username",
    "banner",
    "clock",
    "icmp",
    "mtu",
    "dhcpd",
    "dhcprelay",
    "threat-detection",
    "aaa",
    "sysopt",
    "fragment",
)

# Realistic Cisco ASA 9.20 show running-config fixture for all 12 Phase 1 sections
ASA_920_PHASE1_FIXTURE = """!
ASA Version 9.20(4)54
!
hostname fw-edge-01
domain-name corp.example.com
enable password $2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy pbkdf2
username netops password $2a$10$7EqJtq98hPqEX7fNZaFWoOHi6M1v0xB3n9m4K1aBcDeFgHiJ pbkdf2 privilege 15
username readonly password 9$XyZ12345AbCdEfGh encrypted privilege 5
banner login Authorized access only.
banner login All sessions are logged and monitored.
banner motd Managed by CARVE.
clock timezone CET 1
clock summer-time CEST recurring last Sun Mar 2:00 last Sun Oct 3:00
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 198.51.100.2 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 192.0.2.1 255.255.255.0
mtu outside 1500
mtu inside 1500
icmp unreachable rate-limit 1 burst-size 1
icmp permit 192.0.2.0 255.255.255.0 echo inside
icmp deny any outside
dhcpd address 192.0.2.100-192.0.2.200 inside
dhcpd dns 192.0.2.53 192.0.2.54 interface inside
dhcpd domain corp.example.com interface inside
dhcpd lease 3600 interface inside
dhcpd ping_timeout 50
dhcpd enable inside
dhcprelay server 198.51.100.53 outside
dhcprelay enable inside
dhcprelay setroute inside
dhcprelay timeout 60
threat-detection basic-threat
threat-detection statistics access-list
threat-detection statistics tcp-intercept rate-interval 30 burst-rate 400 average-rate 200
aaa authentication ssh console LOCAL
aaa authentication enable console LOCAL
aaa authorization command LOCAL
sysopt connection permit-vpn
sysopt connection tcpmss 1380
sysopt noproxyarp outside
fragment size 200 outside
fragment chain 24 outside
fragment timeout 5 outside
!
"""


def _phase1_desired_sections() -> dict[str, Any]:
    return {
        "interface": [
            {
                "name": "GigabitEthernet0/0",
                "nameif": "outside",
                "security_level": 0,
                "ip_address": "198.51.100.2",
                "netmask": "255.255.255.0",
            },
            {
                "name": "GigabitEthernet0/1",
                "nameif": "inside",
                "security_level": 100,
                "ip_address": "192.0.2.1",
                "netmask": "255.255.255.0",
            },
        ],
        "hostname": {
            "name": "fw-edge-01",
            "domain_name": "corp.example.com",
        },
        "username": {
            "enable_password": "{{ secret:FW_ENABLE }}",
            "users": [
                {
                    "name": "netops",
                    "password": "{{ secret:FW_NETOPS }}",
                    "privilege": 15,
                },
                {
                    "name": "readonly",
                    "password": "{{ secret:FW_READONLY }}",
                    "privilege": 5,
                },
            ],
        },
        "banner": {
            "login": "Authorized access only.\nAll sessions are logged and monitored.",
            "motd": "Managed by CARVE.",
        },
        "clock": {
            "timezone": "CET 1",
            "summer_time": "CEST recurring last Sun Mar 2:00 last Sun Oct 3:00",
        },
        "icmp": {
            "unreachable_rate_limit": {"rate_limit": 1, "burst_size": 1},
            "rules": [
                {
                    "action": "permit",
                    "source": "192.0.2.0",
                    "netmask": "255.255.255.0",
                    "icmp_type": "echo",
                    "interface": "inside",
                },
                {
                    "action": "deny",
                    "source": "any",
                    "interface": "outside",
                },
            ],
        },
        "mtu": {
            "interfaces": [
                {"interface": "outside", "mtu": 1500},
                {"interface": "inside", "mtu": 1500},
            ],
        },
        "dhcpd": {
            "addresses": [{"range": "192.0.2.100-192.0.2.200", "interface": "inside"}],
            "dns": [
                {
                    "primary": "192.0.2.53",
                    "secondary": "192.0.2.54",
                    "interface": "inside",
                }
            ],
            "domains": [{"domain": "corp.example.com", "interface": "inside"}],
            "leases": [{"seconds": 3600, "interface": "inside"}],
            "ping_timeout": 50,
            "enable_interfaces": ["inside"],
        },
        "dhcprelay": {
            "servers": [{"address": "198.51.100.53", "interface": "outside"}],
            "enable_interfaces": ["inside"],
            "setroute_interfaces": ["inside"],
            "timeout": 60,
        },
        "threat-detection": {
            "basic_threat": True,
            "scanning_threat": False,
            "statistics": ["access-list"],
            "tcp_intercept": {
                "rate_interval": 30,
                "burst_rate": 400,
                "average_rate": 200,
            },
        },
        "aaa": {
            "authentication": [
                {"target": "ssh", "console": "LOCAL"},
                {"target": "enable", "console": "LOCAL"},
            ],
            "authorization": [
                {"target": "command", "method": "LOCAL"},
            ],
        },
        "sysopt": {
            "connection_permit_vpn": True,
            "connection_tcpmss": 1380,
            "noproxyarp_interfaces": ["outside"],
        },
        "fragment": {
            "size": [{"interface": "outside", "size": 200}],
            "chain": [{"interface": "outside", "chain": 24}],
            "timeout": [{"interface": "outside", "timeout": 5}],
        },
    }


def _make_phase1_repo(tmp_path: Path, sections: dict[str, Any] | None = None) -> Path:
    repo = tmp_path / "repo"
    write(
        repo / "carve.yaml",
        {
            "config_dir": "config",
            "inventory": "inventory.yaml",
            "secrets": {"backend": "env"},
        },
    )
    write(
        repo / "inventory.yaml",
        {
            "fw-edge-01": {
                "platform": "cisco_asa",
                "environment": "staging",
                "ip": "198.51.100.2",
                "port": 2221,
                "username": "carve",
                "password": "{{ secret:LAB_PASSWORD }}",
                "enable_password": "{{ secret:LAB_ENABLE }}",
            }
        },
    )
    doc: dict[str, Any] = {
        "metadata": {
            "hostname": "fw-edge-01",
            "platform": "cisco_asa",
            "environment": "staging",
            "asa_version": "9.20(4)54",
            "connection": {
                "host": "198.51.100.2",
                "port": 2221,
                "username": "carve",
                "password": "{{ secret:LAB_PASSWORD }}",
                "enable_password": "{{ secret:LAB_ENABLE }}",
            },
        },
    }
    doc.update(sections if sections is not None else _phase1_desired_sections())
    write(repo / "config" / "devices" / "fw-edge-01.yaml", doc)
    return repo


# ------------------------------------------------------------------ Schemas
@pytest.mark.parametrize("section", PHASE1_SECTIONS)
def test_phase1_json_schemas_valid_and_exported_via_cli(section: str):
    reg = default_registry()
    plugin = reg.get("cisco_asa", section)
    schema = plugin.schema()
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["additionalProperties"] is False
    jsonschema.Draft202012Validator.check_schema(schema)

    res = runner.invoke(app, ["schema", section, "--json"])
    assert res.exit_code == 0, res.stdout
    cli_schema = json.loads(res.stdout)
    assert cli_schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"


# ------------------------------------------------------- Validate & 0-drift
def test_phase1_validate_and_zero_drift_against_asa_920_fixture(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CARVE_SECRET_LAB_PASSWORD", "lab-ssh-pass")
    monkeypatch.setenv("CARVE_SECRET_LAB_ENABLE", "lab-enable-pass")
    monkeypatch.setenv("CARVE_SECRET_FW_ENABLE", "desired-enable-secret")
    monkeypatch.setenv("CARVE_SECRET_FW_NETOPS", "desired-netops-secret")
    monkeypatch.setenv("CARVE_SECRET_FW_READONLY", "desired-readonly-secret")

    repo = _make_phase1_repo(tmp_path)
    session = MockSession(host="fw-edge-01", running_config=ASA_920_PHASE1_FIXTURE)
    engine = Engine(repo, session_factory=lambda _dev: session)

    val = engine.validate(host="fw-edge-01")
    assert val.valid, f"Validation issues: {val.issues}"

    plans = engine.plan(host="fw-edge-01")
    assert len(plans) == 1
    plan = plans[0]
    assert not any(s.has_changes for s in plan.sections), (
        f"Expected 0 drift on ASA 9.20 fixture, got: "
        f"{[(s.section, c.action, c.commands) for s in plan.sections for c in s.changes]}"
    )


# --------------------------------------- Plan -> Apply -> Re-plan (0 drift)
def test_phase1_apply_from_blank_and_replan_zero_drift(tmp_path: Path, monkeypatch):
    """Apply all 12 Phase 1 sections to a blank ASA, hash passwords, and re-plan 0 drift."""
    monkeypatch.setenv("CARVE_SECRET_LAB_PASSWORD", "lab-ssh-pass")
    monkeypatch.setenv("CARVE_SECRET_LAB_ENABLE", "lab-enable-pass")
    monkeypatch.setenv("CARVE_SECRET_FW_ENABLE", "MySuperEnableSecret!")
    monkeypatch.setenv("CARVE_SECRET_FW_NETOPS", "MyNetopsSecret123!")
    monkeypatch.setenv("CARVE_SECRET_FW_READONLY", "MyReadonlySecret456!")

    # Start with only interfaces configured on the blank ASA
    state = {
        "running": (
            "interface GigabitEthernet0/0\n"
            " nameif outside\n"
            " security-level 0\n"
            " ip address 198.51.100.2 255.255.255.0\n"
            "interface GigabitEthernet0/1\n"
            " nameif inside\n"
            " security-level 100\n"
            " ip address 192.0.2.1 255.255.255.0\n"
        )
    }

    def on_config(sess: MockSession, cmds: list[str]) -> None:
        lines = [ln for ln in state["running"].splitlines() if ln]
        for cmd in cmds:
            if cmd.startswith("no "):
                target = cmd[3:]
                lines = [ln for ln in lines if not ln.startswith(target)]
                continue
            # Simulate ASA 9.20 hashing enable and username passwords with pbkdf2
            m_en = re.match(r"^enable password (\S+) pbkdf2$", cmd)
            if m_en:
                lines.append("enable password $2a$10$SimulatedPbkdf2EnableHash pbkdf2")
                continue
            m_us = re.match(
                r"^username (\S+) password (\S+) pbkdf2(?: privilege (\d+))?$", cmd
            )
            if m_us:
                priv = f" privilege {m_us.group(3)}" if m_us.group(3) else ""
                lines.append(
                    f"username {m_us.group(1)} password $2a$10$SimulatedPbkdf2UserHash pbkdf2{priv}"
                )
                continue
            lines.append(cmd)
        state["running"] = "\n".join(lines) + "\n"
        sess.running_config = state["running"]

    sent_raw: list[str] = []

    def factory(_dev):
        sess = MockSession(
            host="fw-edge-01",
            running_config=state["running"],
            config_handler=lambda s, c: (sent_raw.extend(c), on_config(s, c)),
        )
        return sess

    repo = _make_phase1_repo(tmp_path)
    engine = Engine(repo, session_factory=factory)

    # 1. Plan against blank device: all 12 Phase 1 sections should have changes
    plan = engine.plan(host="fw-edge-01")[0]
    changed_sections = {s.section for s in plan.sections if s.has_changes}
    assert set(PHASE1_SECTIONS).issubset(changed_sections)

    # Secrets must be masked in the plan!
    plan_json = plan.model_dump_json()
    assert "MySuperEnableSecret!" not in plan_json
    assert "MyNetopsSecret123!" not in plan_json
    assert "MyReadonlySecret456!" not in plan_json

    # 2. Apply (allow high-risk because aaa authentication is being configured)
    apply_res = engine.apply(host="fw-edge-01")[0]
    assert apply_res.success, f"Apply failed: {apply_res.error}"

    # Verify raw unmasked secrets WERE sent to the device, while result.commands_sent is masked
    assert any("MySuperEnableSecret!" in c for c in sent_raw)
    assert any("MyNetopsSecret123!" in c for c in sent_raw)
    result_json = apply_res.model_dump_json()
    assert "MySuperEnableSecret!" not in result_json
    assert "MyNetopsSecret123!" not in result_json

    # 3. Re-plan: must have 0 drift (even with simulated pbkdf2 hashes!)
    replan = engine.plan(host="fw-edge-01")[0]
    assert not any(s.has_changes for s in replan.sections), (
        f"Expected 0 drift after apply, got: "
        f"{[(s.section, c.action, c.commands) for s in replan.sections for c in s.changes]}"
    )


# -------------------------------------------------------- Import round-trip
def test_phase1_import_roundtrip_zero_drift(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CARVE_SECRET_LAB_PASSWORD", "lab-ssh-pass")
    monkeypatch.setenv("CARVE_SECRET_LAB_ENABLE", "lab-enable-pass")

    repo = _make_phase1_repo(tmp_path, sections={})
    out_dir = tmp_path / "imported"
    session = MockSession(host="fw-edge-01", running_config=ASA_920_PHASE1_FIXTURE)
    engine = Engine(repo, session_factory=lambda _dev: session)

    res = engine.import_hosts(out_dir=out_dir, host="fw-edge-01")[0]
    imported_yaml = yaml.safe_load(Path(res.device_file).read_text(encoding="utf-8"))
    imported_sections = imported_yaml

    for sec in PHASE1_SECTIONS:
        assert sec in imported_sections, f"Section {sec!r} missing from imported YAML"

    # Never export raw hashes or plaintext passwords
    raw_text = Path(res.device_file).read_text(encoding="utf-8")
    assert "$2a$10$" not in raw_text
    assert "9$XyZ12345AbCdEfGh" not in raw_text
    assert "{{ secret:" in imported_sections["username"]["enable_password"]
    for u in imported_sections["username"]["users"]:
        assert "{{ secret:" in u["password"]

    # Populate all generated secret env vars and verify validate + 0-drift plan
    for sec_info in res.secrets:
        monkeypatch.setenv(sec_info.env_var, f"dummy-{sec_info.env_var}")

    imported_engine = Engine(out_dir, session_factory=lambda _dev: session)
    val = imported_engine.validate(host="fw-edge-01")
    assert val.valid, f"Imported YAML validation failed: {val.issues}"

    replan = imported_engine.plan(host="fw-edge-01")[0]
    assert not any(s.has_changes for s in replan.sections), (
        f"Import round-trip had drift: "
        f"{[(s.section, c.action, c.commands) for s in replan.sections for c in s.changes]}"
    )


# ----------------------------------------- Username: hashes, masking, risks
def test_username_plugin_hashed_passwords_and_mgmt_access_risks():
    plugin = UsernamePlugin()
    live = parse_username_config(
        "enable password $2a$10$abcdef1234567890 pbkdf2\n"
        "username admin password $2a$10$1111111111111111 pbkdf2 privilege 15\n"
        "username ops password 9$encryptedHash encrypted privilege 15\n"
        "username viewer password ***** privilege 2\n"
    )
    assert live["enable"]["hashed"] is True
    assert live["users"]["admin"]["hashed"] is True
    assert live["users"]["ops"]["hashed"] is True
    assert live["users"]["viewer"]["hashed"] is True

    # 1. Matching desired state with resolved secrets -> 0 drift (even default priv 2 omitted/set)
    sp_noop = plugin.plan(
        {
            "enable_password": "secret-enable",
            "users": [
                {"name": "admin", "password": "secret-admin", "privilege": 15},
                {"name": "ops", "password": "secret-ops", "privilege": 15},
                {"name": "viewer", "password": "secret-viewer"},
            ],
        },
        live,
        PlanContext(),
    )
    assert not sp_noop.has_changes

    # 2. Removing one priv-15 user while another priv-15 user remains -> NO MGMT_ACCESS risk
    sp_del_one = plugin.plan(
        {
            "enable_password": "secret-enable",
            "users": [
                {"name": "admin", "password": "secret-admin", "privilege": 15},
                {"name": "viewer", "password": "secret-viewer"},
            ],
        },
        live,
        PlanContext(),
    )
    assert len(sp_del_one.changes) == 1
    assert sp_del_one.changes[0].action == ChangeAction.DELETE
    assert sp_del_one.changes[0].commands == ["no username ops"]
    assert not sp_del_one.changes[0].risks

    # 3. Removing ALL users -> HIGH MGMT_ACCESS risk
    sp_del_all = plugin.plan(
        {"enable_password": "secret-enable", "users": []},
        live,
        PlanContext(),
    )
    assert all(
        any(r.code == "MGMT_ACCESS" and r.severity == RiskSeverity.HIGH for r in c.risks)
        for c in sp_del_all.changes
    )

    # 4. Removing last priv-15 user while non-priv-15 user remains -> HIGH MGMT_ACCESS risk
    sp_del_priv15 = plugin.plan(
        {
            "enable_password": "secret-enable",
            "users": [{"name": "viewer", "password": "secret-viewer", "privilege": 2}],
        },
        live,
        PlanContext(),
    )
    admin_del = [c for c in sp_del_priv15.changes if c.target == "username admin"][0]
    assert any(r.code == "MGMT_ACCESS" and r.severity == RiskSeverity.HIGH for r in admin_del.risks)

    # 5. Removing enable_password -> HIGH MGMT_ACCESS risk
    sp_del_en = plugin.plan({"enable_password": None}, live, PlanContext())
    assert len(sp_del_en.changes) == 1
    assert sp_del_en.changes[0].commands == ["no enable password"]
    assert any(
        r.code == "MGMT_ACCESS" and r.severity == RiskSeverity.HIGH
        for r in sp_del_en.changes[0].risks
    )

    # 6. Privilege change triggers UPDATE with masked command
    sp_priv = plugin.plan(
        {
            "enable_password": "secret-enable",
            "users": [
                {"name": "admin", "password": "secret-admin", "privilege": 15},
                {"name": "ops", "password": "secret-ops", "privilege": 15},
                {"name": "viewer", "password": "secret-viewer", "privilege": 10},
            ],
        },
        live,
        PlanContext(),
    )
    assert len(sp_priv.changes) == 1
    assert sp_priv.changes[0].action == ChangeAction.UPDATE
    assert sp_priv.changes[0].commands == [
        f"username viewer password {REDACTED} pbkdf2 privilege 10"
    ]
    assert "secret-viewer" not in sp_priv.changes[0].commands[0]


def test_username_plugin_validation():
    plugin = UsernamePlugin()
    ctx = ValidationContext()
    # Invalid privilege, duplicate user, missing password, both password and nopassword
    issues = plugin.validate(
        {
            "users": [
                {"name": "bad priv", "password": "{{ secret:P1 }}", "privilege": 99},
                {"name": "dup", "password": "{{ secret:P2 }}"},
                {"name": "dup", "password": "{{ secret:P3 }}"},
                {"name": "nopw_bad"},
                {"name": "both_bad", "password": "{{ secret:P4 }}", "nopassword": True},
            ]
        },
        ctx,
    )
    assert len(issues) >= 5


# ------------------------------------------- Banner: multi-line add/upd/del
def test_banner_plugin_multiline_add_update_delete():
    plugin = BannerPlugin()
    live = parse_banner_config(
        "banner login Line 1\n"
        "banner login Line 2\n"
        "banner motd Welcome\n"
    )
    assert live == {"login": "Line 1\nLine 2", "motd": "Welcome"}

    # Update login (must negate first!), delete motd, add exec
    sp = plugin.plan(
        {
            "login": "Authorized only.\nDisconnect now.\n",
            "exec": "CARVE exec banner",
        },
        live,
        PlanContext(),
    )
    by_target = {c.target: c for c in sp.changes}
    assert by_target["banner login"].action == ChangeAction.UPDATE
    assert by_target["banner login"].commands == [
        "no banner login",
        "banner login Authorized only.",
        "banner login Disconnect now.",
    ]
    assert by_target["banner motd"].action == ChangeAction.DELETE
    assert by_target["banner motd"].commands == ["no banner motd"]
    assert by_target["banner exec"].action == ChangeAction.ADD
    assert by_target["banner exec"].commands == ["banner exec CARVE exec banner"]

    # Invalid banner type rejected in validate
    issues = plugin.validate({"invalid": "hello"}, ValidationContext())
    assert len(issues) == 1


# ------------------------------------- AAA: high-severity MGMT_ACCESS risk
def test_aaa_authentication_ssh_console_raises_high_mgmt_access_risk():
    reg = default_registry()
    aaa = reg.get("cisco_asa", "aaa")

    live = aaa.fetch(MockSession(running_config="aaa authentication ssh console LOCAL\n"))

    # Changing aaa authentication ssh console LOCAL -> CORP-RADIUS LOCAL raises HIGH MGMT_ACCESS
    sp = aaa.plan(
        {"authentication": [{"target": "ssh", "console": "CORP-RADIUS LOCAL"}]},
        live,
        PlanContext(),
    )
    assert sp.has_changes
    assert any(
        r.code == "MGMT_ACCESS" and r.severity == RiskSeverity.HIGH
        for c in sp.changes
        for r in c.risks
    )

    # Deleting aaa authentication ssh console also raises HIGH MGMT_ACCESS
    sp_del = aaa.plan({"authentication": []}, live, PlanContext())
    assert sp_del.has_changes
    assert any(
        r.code == "MGMT_ACCESS" and r.severity == RiskSeverity.HIGH
        for c in sp_del.changes
        for r in c.risks
    )
