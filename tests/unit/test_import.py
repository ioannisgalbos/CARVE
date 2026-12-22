"""Milestone 4 tests: brownfield onboarding (carve import) and zero-diff round-trip."""

from __future__ import annotations

import json
from pathlib import Path

import yaml
from typer.testing import CliRunner

from carve.cli import app
from carve.core.engine import Engine
from carve.transport.mock import MockSession

runner = CliRunner()

# Realistic sanitized Cisco ASA 9.20(4)54 running-config snippets (RFC 5737 / RFC 1918 only)
SAMPLE_SHOW_OUTPUTS: dict[str, str] = {
    "show running-config interface": """
interface GigabitEthernet0/0
 description Outside WAN
 nameif outside
 security-level 0
 ip address 198.51.100.1 255.255.255.0
 no shutdown
!
interface GigabitEthernet0/1
 description Inside LAN
 nameif inside
 security-level 100
 ip address 10.10.10.1 255.255.255.0
 no shutdown
!
interface Management0/0
 management-only
 nameif management
 security-level 100
 ip address 10.10.0.1 255.255.255.0
""",
    "show running-config object network": """
object network LAB-WEB-01
 host 10.10.10.10
 description Lab web server
object network LAB-APP-01
 subnet 10.10.20.0 255.255.255.0
""",
    "show running-config object-group network": """
object-group network LAB-SERVERS
 description Core lab servers
 network-object object LAB-WEB-01
 network-object host 10.10.10.20
""",
    "show running-config ip local pool": """
ip local pool VPN-POOL 10.10.200.10-10.10.200.50 mask 255.255.255.0
""",
    "show running-config route": """
route outside 0.0.0.0 0.0.0.0 198.51.100.254 1
""",
    "show running-config ntp": """
ntp server 192.0.2.10 source management
""",
    "show running-config ssh": """
ssh 10.10.0.0 255.255.255.0 management
ssh timeout 30
ssh version 2
""",
    "show running-config access-list": """
access-list LAB_OUTSIDE_IN extended permit tcp any host 198.51.100.10 eq 443
access-list LAB_OUTSIDE_IN extended deny ip any any
""",
    "show running-config access-group": """
access-group LAB_OUTSIDE_IN in interface outside
""",
    "show running-config nat": """
nat (inside,outside) source static LAB-WEB-01 198.51.100.10
object network LAB-WEB-01
 nat (inside,outside) static 198.51.100.10
""",
    "show running-config group-policy": """
group-policy GP_LAB_VPN internal
group-policy GP_LAB_VPN attributes
 dns-server value 10.10.0.53
 vpn-tunnel-protocol ssl-client
 default-domain value lab.example.com
 address-pools value VPN-POOL
""",
    "show running-config tunnel-group": """
tunnel-group TG_LAB_VPN type remote-access
tunnel-group TG_LAB_VPN general-attributes
 address-pool VPN-POOL
 default-group-policy GP_LAB_VPN
tunnel-group TG_LAB_VPN webvpn-attributes
 group-alias LabVPN enable
tunnel-group 203.0.113.50 type ipsec-l2l
tunnel-group 203.0.113.50 ipsec-attributes
 ikev1 pre-shared-key *****
""",
    "show running-config dynamic-access-policy-record": """
dynamic-access-policy-record DfltAccessPolicy
 action continue
""",
    "more disk0:/dap.xml": "",
    "show running-config webvpn": """
webvpn
 enable outside
 anyconnect image disk0:/anyconnect-win.pkg 1
 anyconnect enable
 tunnel-group-list enable
""",
    "show running-config crypto ca": """
crypto ca trustpoint TP_LAB
 enrollment terminal
 fqdn vpn.lab.example.com
""",
    "show running-config ssl": """
ssl trust-point TP_LAB outside
""",
    "show running-config failover": """
failover
failover lan unit primary
failover lan interface FO GigabitEthernet0/7
failover key *****
failover interface ip FO 10.10.254.1 255.255.255.252 standby 10.10.254.2
""",
    "show running-config boot": """
boot system disk0:/asa920-4-54-smp-k8.bin
""",
    "show running-config asdm": """
asdm image disk0:/asdm-720.bin
""",
    "show running-config snmp-server": """
snmp-server host management 10.10.0.50 poll community *****
snmp-server location Lab-Rack-1
""",
}


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "config" / "devices").mkdir(parents=True)
    (repo / "carve.yaml").write_text(
        yaml.safe_dump(
            {
                "config_dir": "config",
                "inventory": "inventory.yaml",
                "secrets": {"backend": "env"},
            }
        ),
        encoding="utf-8",
    )
    (repo / "inventory.yaml").write_text(
        yaml.safe_dump(
            {
                "asav-lab": {
                        "platform": "cisco_asa",
                        "environment": "staging",
                        "ip": "192.0.2.1",
                        "port": 2221,
                        "username": "admin",
                        "password": "{{ secret:LAB_PASSWORD }}",
                    "enable_password": "{{ secret:LAB_ENABLE }}",
                }
            }
        ),
        encoding="utf-8",
    )
    (repo / "config" / "devices" / "asav-lab.yaml").write_text(
        yaml.safe_dump(
            {
                "metadata": {
                    "hostname": "asav-lab",
                    "platform": "cisco_asa",
                    "environment": "staging",
                    "asa_version": "9.20(4)54",
                    "connection": {
                        "host": "192.0.2.1",
                        "port": 2221,
                        "username": "admin",
                        "password": "{{ secret:LAB_PASSWORD }}",
                        "enable_password": "{{ secret:LAB_ENABLE }}",
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    return repo


def test_import_full_asa_zero_diff_roundtrip(tmp_path: Path, monkeypatch):
    """Import Tier-1 + Tier-2 sections from live ASA, validate, and re-plan with zero diff."""
    monkeypatch.setenv("CARVE_SECRET_LAB_PASSWORD", "test-pass-123")
    monkeypatch.setenv("CARVE_SECRET_LAB_ENABLE", "test-enable-123")

    repo = _make_repo(tmp_path)
    out_dir = tmp_path / "imported"
    session = MockSession(host="asav-lab", responses=SAMPLE_SHOW_OUTPUTS)

    engine = Engine(repo, session_factory=lambda _dev: session)
    results = engine.import_hosts(out_dir=out_dir, host="asav-lab")
    assert len(results) == 1
    res = results[0]

    assert res.host == "asav-lab"
    assert res.platform == "cisco_asa"
    assert res.summary.sections_scanned == 34
    assert res.summary.sections_imported >= 17
    assert res.summary.secrets_detected >= 2  # tunnel-group PSK + failover key (and snmp)
    assert res.device_file is not None
    assert Path(res.device_file).exists()
    assert res.secrets_file is not None
    assert Path(res.secrets_file).exists()

    # Verify secrets.env.example has placeholders and NO plaintext credentials
    secrets_text = Path(res.secrets_file).read_text(encoding="utf-8")
    assert "export CARVE_SECRET_" in secrets_text
    assert "test-pass-123" not in secrets_text

    # Populate generated secret env vars so round-trip plan resolves placeholders
    for sec in res.secrets:
        monkeypatch.setenv(sec.env_var, "imported-dummy-secret")

    # Copy imported device YAML into a fresh CARVE config repo and verify:
    # 1) carve validate passes with 0 errors
    # 2) carve plan against the same MockSession produces ZERO diff!
    roundtrip_repo = _make_repo(tmp_path / "roundtrip")
    imported_yaml = Path(res.device_file).read_text(encoding="utf-8")
    assert "test-pass-123" not in imported_yaml
    (roundtrip_repo / "config" / "devices" / "asav-lab.yaml").write_text(
        imported_yaml, encoding="utf-8"
    )

    rt_engine = Engine(
        roundtrip_repo,
        session_factory=lambda _dev: MockSession(host="asav-lab", responses=SAMPLE_SHOW_OUTPUTS),
    )
    report = rt_engine.validate(host="asav-lab")
    assert report.valid, f"Imported YAML failed validation: {report.issues}"

    plans = rt_engine.plan(host="asav-lab")
    assert len(plans) == 1
    plan = plans[0]
    non_empty = [
        (sp.section, [c.model_dump() for c in sp.changes])
        for sp in plan.sections
        if sp.changes
    ]
    assert not non_empty, f"Expected zero-diff round-trip, got changes: {non_empty}"
    assert plan.summary.add == 0
    assert plan.summary.update == 0
    assert plan.summary.delete == 0


def test_import_split_mode_and_section_filter(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CARVE_SECRET_LAB_PASSWORD", "test-pass-123")
    monkeypatch.setenv("CARVE_SECRET_LAB_ENABLE", "test-enable-123")

    repo = _make_repo(tmp_path)
    out_dir = tmp_path / "split_out"
    session = MockSession(host="asav-lab", responses=SAMPLE_SHOW_OUTPUTS)
    engine = Engine(repo, session_factory=lambda _dev: session)

    res = engine.import_hosts(
        out_dir=out_dir,
        host="asav-lab",
        sections=["object-network", "access-list", "nat"],
        split=True,
    )[0]

    assert res.summary.sections_scanned == 3
    assert res.summary.sections_imported == 3
    assert (out_dir / "asav-lab" / "device.yaml").exists()
    assert (out_dir / "asav-lab" / "object-network.yaml").exists()
    assert (out_dir / "asav-lab" / "access-list.yaml").exists()
    assert (out_dir / "asav-lab" / "nat.yaml").exists()


def test_import_graceful_warning_on_failed_fetch(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CARVE_SECRET_LAB_PASSWORD", "test-pass-123")
    monkeypatch.setenv("CARVE_SECRET_LAB_ENABLE", "test-enable-123")

    repo = _make_repo(tmp_path)
    out_dir = tmp_path / "warn_out"

    class FlakySession(MockSession):
        def send_command(self, command: str, check: bool = True) -> str:
            if "ntp" in command:
                raise RuntimeError("simulated ASA command error")
            return super().send_command(command, check=check)

    session = FlakySession(host="asav-lab", responses=SAMPLE_SHOW_OUTPUTS)
    engine = Engine(repo, session_factory=lambda _dev: session)
    res = engine.import_hosts(
        out_dir=out_dir,
        host="asav-lab",
        sections=["ntp", "object-network"],
    )[0]

    assert res.summary.sections_imported == 1
    assert res.summary.warnings == 1
    assert any("ntp: fetch failed" in w for w in res.warnings)


def test_import_cli_json(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CARVE_SECRET_LAB_PASSWORD", "test-pass-123")
    monkeypatch.setenv("CARVE_SECRET_LAB_ENABLE", "test-enable-123")

    repo = _make_repo(tmp_path)
    out_dir = tmp_path / "cli_imported"

    # Patch default_session_factory so CLI uses MockSession
    import carve.core.engine as engine_mod

    monkeypatch.setattr(
        engine_mod,
        "default_session_factory",
        lambda _dev: MockSession(host="asav-lab", responses=SAMPLE_SHOW_OUTPUTS),
    )

    result = runner.invoke(
        app,
        [
            "import",
            "--config-dir",
            str(repo),
            "--host",
            "asav-lab",
            "--section",
            "object-network,interface",
            "--out",
            str(out_dir),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.stdout + result.stderr
    payload = json.loads(result.stdout)
    assert payload["schema_version"] == "1.0"
    assert payload["host"] == "asav-lab"
    assert payload["summary"]["sections_imported"] == 2
    assert "test-pass-123" not in result.stdout
