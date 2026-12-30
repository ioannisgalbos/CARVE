import json
from pathlib import Path

from typer.testing import CliRunner

from carve.cli import app
from tests.unit.conftest import write

runner = CliRunner()


def _tier1_repo(tmp_path: Path, monkeypatch) -> Path:
    monkeypatch.setenv("CARVE_SECRET_LAB_ASAV1_PASSWORD", "lab-password")
    root = tmp_path / "tier1-config"
    write(root / "carve.yaml", {"platform": "cisco_asa", "secrets": {"backend": "env"}})
    write(
        root / "inventory.yaml",
        {
            "devices": {
                "lab-asav1": {"file": "config/devices/lab-asav1.yaml"},
                "prod-fw1": {"file": "config/devices/prod-fw1.yaml"},
            }
        },
    )
    write(
        root / "config/defaults/ntp.yaml",
        {
            "ntp": {
                "authenticate": True,
                "servers": [{"address": "192.0.2.123", "source_if": "management", "prefer": True}],
            }
        },
    )
    write(
        root / "config/defaults/objects.yaml",
        {
            "object-network": [
                {"name": "WEB-01", "description": "Web server", "host": "192.0.2.80"},
                {
                    "name": "APP-NET",
                    "subnet": {"network": "198.51.100.0", "netmask": "255.255.255.0"},
                },
            ],
            "object-group-network": [
                {"name": "GRP-SERVERS", "objects": ["WEB-01"], "hosts": ["203.0.113.10"]}
            ],
        },
    )
    write(
        root / "config/devices/lab-asav1.yaml",
        {
            "device": {
                "hostname": "lab-asav1",
                "platform": "cisco_asa",
                "environment": "lab",
                "asa_version": "9.20(4)54",
                "connection": {
                    "host": "127.0.0.1",
                    "port": 2221,
                    "username": "carve",
                    "password": "{{ secret:lab_asav1_password }}",
                },
            }
        },
    )
    write(
        root / "config/devices/prod-fw1.yaml",
        {
            "device": {
                "hostname": "prod-fw1",
                "platform": "cisco_asa",
                "environment": "prod",
                "asa_version": "9.20(4)54",
                "ip": "192.0.2.50",
            }
        },
    )
    return root


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == "carve 1.0.0"


def test_help_lists_commands():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for cmd in ("validate", "plan", "apply", "verify", "import", "snapshot", "schema"):
        assert cmd in result.stdout


def test_validate_json_is_clean(tmp_path: Path, monkeypatch):
    repo = _tier1_repo(tmp_path, monkeypatch)
    result = runner.invoke(app, ["validate", "--config-dir", str(repo), "--json"])
    assert result.exit_code == 0, result.stdout
    assert "\x1b[" not in result.stdout
    data = json.loads(result.stdout)
    assert data["valid"] is True
    assert data["hosts"] == ["lab-asav1", "prod-fw1"]


def test_validate_env_filter_json(tmp_path: Path, monkeypatch):
    repo = _tier1_repo(tmp_path, monkeypatch)
    result = runner.invoke(app, ["validate", "-c", str(repo), "--env", "lab", "--json"])
    assert result.exit_code == 0, result.stdout
    assert json.loads(result.stdout)["hosts"] == ["lab-asav1"]


def test_validate_unknown_host_json_error(config_repo: Path):
    result = runner.invoke(app, ["validate", "-c", str(config_repo), "--host", "ghost", "--json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["valid"] is False


def test_schema_json():
    result = runner.invoke(app, ["schema", "--json"])
    assert result.exit_code == 0
    schemas = json.loads(result.stdout)
    for expected in (
        "ntp",
        "ssh",
        "http",
        "ssl",
        "logging",
        "snmp",
        "dns",
        "timeout",
        "same-security-traffic",
        "route",
        "ip-local-pool",
        "object-network",
        "object-service",
        "object-group-network",
        "object-group-service",
        "object-group-protocol",
        "object-group-icmp-type",
        "class-map",
        "policy-map",
        "service-policy",
        "aaa-server",
        "ldap",
        "cert-map",
    ):
        assert expected in schemas
        assert schemas[expected]["$schema"] == "https://json-schema.org/draft/2020-12/schema"

    one = runner.invoke(app, ["schema", "object-network", "--json"])
    assert one.exit_code == 0
    obj_schema = json.loads(one.stdout)
    assert obj_schema["type"] == "array"
    assert "host" in obj_schema["items"]["properties"]


def test_sections_cli_json():
    result = runner.invoke(app, ["sections", "--json"])
    assert result.exit_code == 0
    items = json.loads(result.stdout)
    assert len(items) == 47
    tier0 = [i for i in items if i["tier"] == 0]
    tier1 = [i for i in items if i["tier"] == 1]
    tier2 = [i for i in items if i["tier"] == 2]
    assert len(tier0) == 1
    assert len(tier1) == 33
    assert len(tier2) == 13
