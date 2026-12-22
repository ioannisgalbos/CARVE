import json
from pathlib import Path

from typer.testing import CliRunner

from carve.cli import app

runner = CliRunner()


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == "carve 1.0.0"


def test_help_lists_commands():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for cmd in ("validate", "plan", "apply", "verify", "import", "snapshot", "schema"):
        assert cmd in result.stdout


def test_validate_json_is_clean(config_repo: Path):
    result = runner.invoke(app, ["validate", "--config-dir", str(config_repo), "--json"])
    assert result.exit_code == 0, result.stdout
    assert "\x1b[" not in result.stdout
    data = json.loads(result.stdout)
    assert data["valid"] is True
    assert data["hosts"] == ["lab-asav1", "prod-fw1"]


def test_validate_env_filter_json(config_repo: Path):
    result = runner.invoke(app, ["validate", "-c", str(config_repo), "--env", "lab", "--json"])
    assert json.loads(result.stdout)["hosts"] == ["lab-asav1"]


def test_validate_unknown_host_json_error(config_repo: Path):
    result = runner.invoke(app, ["validate", "-c", str(config_repo), "--host", "ghost", "--json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["valid"] is False


def test_schema_json():
    result = runner.invoke(app, ["schema", "--json"])
    assert result.exit_code == 0
    assert json.loads(result.stdout) == {}


def test_import_not_implemented_json():
    result = runner.invoke(app, ["import", "--json"])
    assert result.exit_code == 3
    assert json.loads(result.stdout)["status"] == "not_implemented"
