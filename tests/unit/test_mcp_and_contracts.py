"""Milestone 4 tests: optional MCP toolkit, approval guardrails, and AI JSON contracts."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from carve.cli import app
from carve.core.errors import CarveError, PlanIntegrityError
from carve.mcp.server import CarveMcpToolkit, create_mcp_server
from carve.transport.mock import MockSession

runner = CliRunner()


def _make_config_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "cfg"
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
                "asav-mcp": {
                        "platform": "cisco_asa",
                        "environment": "staging",
                        "ip": "192.0.2.10",
                        "port": 2221,
                        "username": "admin",
                        "password": "{{ secret:MCP_PASS }}",
                    "enable_password": "{{ secret:MCP_ENABLE }}",
                }
            }
        ),
        encoding="utf-8",
    )
    (repo / "config" / "devices" / "asav-mcp.yaml").write_text(
        yaml.safe_dump(
            {
                "metadata": {
                    "hostname": "asav-mcp",
                    "platform": "cisco_asa",
                    "environment": "staging",
                    "asa_version": "9.20(4)54",
                    "connection": {
                        "host": "192.0.2.10",
                        "port": 2221,
                        "username": "admin",
                        "password": "{{ secret:MCP_PASS }}",
                        "enable_password": "{{ secret:MCP_ENABLE }}",
                    },
                },
                "object-network": [
                    {"name": "MCP-WEB-01", "host": "10.10.50.10", "description": "Managed via MCP"}
                ],
            }
        ),
        encoding="utf-8",
    )
    return repo


def test_mcp_toolkit_readonly_tools_and_apply_guardrails(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CARVE_SECRET_MCP_PASS", "super-secret-mcp-pass")
    monkeypatch.setenv("CARVE_SECRET_MCP_ENABLE", "super-secret-mcp-enable")

    repo = _make_config_repo(tmp_path)
    state = {"show running-config object network": ""}

    def factory(_dev):
        def on_config(sess: MockSession, cmds: list[str]) -> None:
            if any("object network MCP-WEB-01" in c for c in cmds):
                state["show running-config object network"] = (
                    "object network MCP-WEB-01\n host 10.10.50.10\n description Managed via MCP\n"
                )
                sess.responses["show running-config object network"] = state[
                    "show running-config object network"
                ]

        return MockSession(
            host="asav-mcp",
            responses=dict(state),
            config_handler=on_config,
        )

    tk = CarveMcpToolkit(config_dir=repo, session_factory=factory)

    # 1. sections & schema
    secs = tk.carve_sections(tier=1)
    assert len(secs) == 23
    obj_schema = tk.carve_schema("object-network")
    assert obj_schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"

    # 2. validate
    val = tk.carve_validate(host="asav-mcp")
    assert val["valid"] is True

    # 3. plan (deterministic + redacted)
    plan1 = tk.carve_plan(host="asav-mcp")
    plan2 = tk.carve_plan(host="asav-mcp")
    assert isinstance(plan1, dict)
    assert plan1["plan_hash"] == plan2["plan_hash"]
    assert plan1["summary"]["add"] == 1
    assert "super-secret-mcp-pass" not in json.dumps(plan1)

    plan_file = tmp_path / "approved-plan.json"
    plan_file.write_text(json.dumps(plan1, indent=2), encoding="utf-8")

    # 4. apply guardrails: empty plan_file rejected
    with pytest.raises(PlanIntegrityError, match="plan_file"):
        tk.carve_apply(plan_file="", host="asav-mcp", approved=True, dry_run=False)

    # 5. apply guardrails: non-dry-run without approved=True rejected
    with pytest.raises(PlanIntegrityError, match="approved=True"):
        tk.carve_apply(plan_file=str(plan_file), host="asav-mcp", approved=False, dry_run=False)

    # 6. dry-run allowed without approved=True
    dry_res = tk.carve_apply(
        plan_file=str(plan_file), host="asav-mcp", approved=False, dry_run=True
    )
    assert dry_res[0]["success"] is True
    assert dry_res[0]["dry_run"] is True

    # 7. approved non-dry-run apply succeeds and verifies in sync
    apply_res = tk.carve_apply(
        plan_file=str(plan_file), host="asav-mcp", approved=True, dry_run=False
    )
    assert apply_res[0]["success"] is True
    assert apply_res[0]["verified"] is True
    assert apply_res[0]["saved"] is True

    # 8. verify reports in_sync
    ver = tk.carve_verify(host="asav-mcp")
    assert ver[0]["in_sync"] is True

    # 9. import via MCP works read-only
    imp = tk.carve_import(
        out_dir=str(tmp_path / "mcp_imp"), host="asav-mcp", sections=["object-network"]
    )
    assert isinstance(imp, dict)
    assert imp["summary"]["sections_imported"] == 1


def test_create_mcp_server_missing_extra_raises_clean_error(monkeypatch):
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "mcp.server.fastmcp" or name.startswith("mcp."):
            raise ImportError("No module named 'mcp'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(CarveError, match=r"carve\[mcp\]"):
        create_mcp_server(".")


def test_json_contract_determinism_and_key_ordering(tmp_path: Path, monkeypatch):
    """Verify stable sorted keys and secret redaction across CLI --json outputs."""
    monkeypatch.setenv("CARVE_SECRET_MCP_PASS", "never-leak-this-secret")
    monkeypatch.setenv("CARVE_SECRET_MCP_ENABLE", "never-leak-enable")

    repo = _make_config_repo(tmp_path)
    import carve.core.engine as engine_mod

    monkeypatch.setattr(
        engine_mod,
        "default_session_factory",
        lambda _dev: MockSession(
            host="asav-mcp", responses={"show running-config object network": ""}
        ),
    )

    # validate --json
    v_res = runner.invoke(app, ["validate", "--config-dir", str(repo), "--json"])
    assert v_res.exit_code == 0, v_res.stdout
    v_obj = json.loads(v_res.stdout)
    assert v_res.stdout.strip() == json.dumps(v_obj, sort_keys=True, indent=2, ensure_ascii=False)
    assert "never-leak-this-secret" not in v_res.stdout

    # plan --json (run twice -> identical plan_hash and identical non-meta JSON)
    p1 = runner.invoke(app, ["plan", "--config-dir", str(repo), "--host", "asav-mcp", "--json"])
    p2 = runner.invoke(app, ["plan", "--config-dir", str(repo), "--host", "asav-mcp", "--json"])
    assert p1.exit_code == 0 and p2.exit_code == 0
    o1, o2 = json.loads(p1.stdout), json.loads(p2.stdout)
    assert o1["plan_hash"] == o2["plan_hash"]
    assert p1.stdout.strip() == json.dumps(o1, sort_keys=True, indent=2, ensure_ascii=False)
    assert "never-leak-this-secret" not in p1.stdout
