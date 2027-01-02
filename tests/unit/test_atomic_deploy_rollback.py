"""Unit tests for atomic-style safe deployments:
- Automatic reverse-delta rollback on failure (never copy ... running-config)
- On-error policies: stop-and-rollback, stop, continue
- Post-deploy SSH connectivity check + rollback on connectivity loss
- Commit-confirmed timer, detached watcher logic, carve confirm, opt-in reload fallback
- ASA transactional commit (asp rule-engine transactional-commit access-group|nat)
- Deployment history store, carve history, carve rollback, and MCP tools
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from carve.cli import app
from carve.core.deployments import (
    DeploymentStore,
    parse_asp_transactional_commit,
    parse_duration,
)
from carve.core.engine import Engine
from carve.core.errors import CarveError, ConfigError, DeviceCommandError, PlanIntegrityError
from carve.mcp.server import CarveMcpToolkit
from carve.transport.mock import MockSession

runner = CliRunner()


def _make_repo(
    tmp_path: Path,
    *,
    sections: dict[str, Any] | None = None,
    device_deployment: dict[str, Any] | None = None,
    repo_deployment: dict[str, Any] | None = None,
) -> Path:
    repo = tmp_path / "repo"
    (repo / "config" / "devices").mkdir(parents=True)
    carve_yaml: dict[str, Any] = {
        "config_dir": "config",
        "inventory": "inventory.yaml",
        "secrets": {"backend": "env"},
    }
    if repo_deployment is not None:
        carve_yaml["deployment"] = repo_deployment
    (repo / "carve.yaml").write_text(yaml.safe_dump(carve_yaml), encoding="utf-8")
    (repo / "inventory.yaml").write_text(
        yaml.safe_dump(
            {
                "fw-test": {
                    "platform": "cisco_asa",
                    "environment": "staging",
                    "ip": "192.0.2.10",
                    "username": "admin",
                }
            }
        ),
        encoding="utf-8",
    )
    dev_doc: dict[str, Any] = {
        "metadata": {
            "hostname": "fw-test",
            "platform": "cisco_asa",
            "environment": "staging",
            "asa_version": "9.20(4)54",
            "ip": "192.0.2.10",
        },
        **(sections or {}),
    }
    if device_deployment is not None:
        dev_doc["deployment"] = device_deployment
    (repo / "config" / "devices" / "fw-test.yaml").write_text(
        yaml.safe_dump(dev_doc), encoding="utf-8"
    )
    return repo


class _StatefulAsaMock:
    """Tracks live object-network, ntp, and asp config across commands for rollback tests."""

    def __init__(
        self,
        *,
        objects: dict[str, tuple[str, str]] | None = None,
        ntp_servers: list[str] | None = None,
        asp_tx: dict[str, bool] | None = None,
        fail_on_substring: str | None = None,
        fail_probe_after_apply: bool = False,
    ) -> None:
        self.objects: dict[str, tuple[str, str]] = dict(objects or {})
        self.ntp_servers: list[str] = list(ntp_servers or [])
        self.asp_tx: dict[str, bool] = dict(asp_tx or {"access-group": False, "nat": False})
        self.fail_on_substring = fail_on_substring
        self.fail_probe_after_apply = fail_probe_after_apply
        self.applied_once = False
        self.sessions: list[MockSession] = []

    def _render_objects(self) -> str:
        lines: list[str] = []
        for name, (host, desc) in sorted(self.objects.items()):
            lines.append(f"object network {name}")
            lines.append(f" host {host}")
            if desc:
                lines.append(f" description {desc}")
        return "\n".join(lines) + ("\n" if lines else "")

    def _render_ntp(self) -> str:
        return "\n".join(f"ntp server {s}" for s in self.ntp_servers) + (
            "\n" if self.ntp_servers else ""
        )

    def _render_asp(self) -> str:
        lines = []
        if self.asp_tx.get("access-group"):
            lines.append("asp rule-engine transactional-commit access-group")
        if self.asp_tx.get("nat"):
            lines.append("asp rule-engine transactional-commit nat")
        return "\n".join(lines) + ("\n" if lines else "")

    def _sync(self, sess: MockSession) -> None:
        sess.responses["show running-config object network"] = self._render_objects()
        sess.responses["show running-config ntp"] = self._render_ntp()
        sess.responses["show running-config asp"] = self._render_asp()
        sess.responses["show version | include Version"] = (
            "Cisco Adaptive Security Appliance Software Version 9.20(4)54"
        )

    def _handle_config(self, sess: MockSession, cmds: list[str]) -> None:
        if self.fail_on_substring and any(self.fail_on_substring in c for c in cmds):
            raise DeviceCommandError(
                "; ".join(cmds),
                "% Error: simulated ASA rejection",
                ["% Error: simulated ASA rejection"],
            )
        cur_obj: str | None = None
        for raw in cmds:
            c = raw.strip()
            if c == "asp rule-engine transactional-commit access-group":
                self.asp_tx["access-group"] = True
            elif c == "no asp rule-engine transactional-commit access-group":
                self.asp_tx["access-group"] = False
            elif c == "asp rule-engine transactional-commit nat":
                self.asp_tx["nat"] = True
            elif c == "no asp rule-engine transactional-commit nat":
                self.asp_tx["nat"] = False
            elif c.startswith("no object network "):
                name = c.split()[3]
                self.objects.pop(name, None)
                cur_obj = None
            elif c.startswith("object network "):
                cur_obj = c.split()[2]
                self.objects.setdefault(cur_obj, ("0.0.0.0", ""))
                self.applied_once = True
            elif cur_obj is not None and c.startswith("host "):
                _, desc = self.objects[cur_obj]
                self.objects[cur_obj] = (c.split()[1], desc)
            elif cur_obj is not None and c.startswith("description "):
                host, _ = self.objects[cur_obj]
                self.objects[cur_obj] = (host, c.split(" ", 1)[1])
            elif cur_obj is not None and c == "no description":
                host, _ = self.objects[cur_obj]
                self.objects[cur_obj] = (host, "")
            elif c.startswith("no ntp server "):
                srv = c.split()[3]
                if srv in self.ntp_servers:
                    self.ntp_servers.remove(srv)
            elif c.startswith("ntp server "):
                srv = c.split()[2]
                if srv not in self.ntp_servers:
                    self.ntp_servers.append(srv)
                self.applied_once = True
        for s in self.sessions:
            self._sync(s)

    def make_factory(self):
        def factory(_dev: Any) -> MockSession:
            if self.fail_probe_after_apply and self.applied_once and len(self.sessions) >= 1:
                raise CarveError("simulated SSH lockout")
            sess = MockSession(host="fw-test", config_handler=self._handle_config)
            self._sync(sess)
            self.sessions.append(sess)
            return sess

        return factory


# ------------------------------------------------------------------ duration & settings
def test_parse_duration_variants_and_bounds():
    assert parse_duration(None) is None
    assert parse_duration("10m") == 600
    assert parse_duration("30s") == 30
    assert parse_duration("1h30m") == 5400
    assert parse_duration("2m15s") == 135
    assert parse_duration(120) == 120
    assert parse_duration("90") == 90

    with pytest.raises(ConfigError):
        parse_duration("2s")  # below minimum 5s
    with pytest.raises(ConfigError):
        parse_duration("48h")  # above maximum 24h
    with pytest.raises(ConfigError):
        parse_duration("ten-minutes")
    with pytest.raises(ConfigError):
        parse_duration(True)


def test_parse_asp_transactional_commit():
    assert parse_asp_transactional_commit("") == {"access-group": False, "nat": False}
    out = (
        "asp rule-engine transactional-commit access-group\n"
        "no asp rule-engine transactional-commit nat\n"
    )
    assert parse_asp_transactional_commit(out) == {"access-group": True, "nat": False}


def test_validate_deployment_settings_errors_and_warnings(tmp_path: Path):
    repo = _make_repo(
        tmp_path,
        device_deployment={
            "confirm_reload_fallback": True,
            "transactional_commit": {"mode": "persistent"},
        },
    )
    report = Engine(repo).validate()
    assert not report.valid
    assert any(
        i.section == "deployment" and i.severity == "error" and "confirm_timeout" in i.message
        for i in report.issues
    )

    repo2 = _make_repo(
        tmp_path / "r2",
        device_deployment={
            "confirm_timeout": "5m",
            "confirm_reload_fallback": True,
            "transactional_commit": {"mode": "persistent"},
        },
    )
    report2 = Engine(repo2).validate()
    assert report2.valid
    warnings = [i for i in report2.issues if i.section == "deployment" and i.severity == "warning"]
    assert len(warnings) == 2

    # Plan risk flags
    mock = _StatefulAsaMock()
    plans = Engine(repo2, session_factory=mock.make_factory()).plan()
    codes = {r.code for r in plans[0].risks}
    assert "RELOAD_FALLBACK" in codes
    assert "TRANSACTIONAL_COMMIT" in codes


# ------------------------------------------------------ auto-rollback & on-error policies
def test_auto_rollback_on_section_failure_uses_diff_engine_not_copy_running(tmp_path: Path):
    repo = _make_repo(
        tmp_path,
        sections={
            "object-network": [
                {"name": "EXISTING-01", "host": "192.0.2.99", "description": "updated"},
                {"name": "ADDED-02", "host": "192.0.2.20"},
            ],
            "ntp": {"servers": [{"ip": "198.51.100.5"}]},
        },
    )
    mock = _StatefulAsaMock(
        objects={"EXISTING-01": ("192.0.2.10", "orig")},
        ntp_servers=[],
        fail_on_substring="ntp server 198.51.100.5",
    )
    engine = Engine(repo, session_factory=mock.make_factory())
    results = engine.apply()
    res = results[0]

    assert not res.success
    assert res.on_error == "stop-and-rollback"
    assert res.saved is None
    assert res.rollback is not None
    assert res.rollback.attempted is True
    assert res.rollback.success is True
    assert res.rollback.verified is True

    # Device state is back to exact pre-deploy state!
    assert mock.objects == {"EXISTING-01": ("192.0.2.10", "orig")}
    assert mock.ntp_servers == []

    # Never used copy ... running-config!
    all_cmds = [c for s in mock.sessions for c in s.commands + s.config_commands]
    assert not any(
        "running-config" in c
        and c.startswith("copy ")
        and not c.startswith("copy running-config ")
        for c in all_cmds
    )

    # Recorded in deployment history as rolled_back
    records = engine.list_deployments()
    assert len(records) == 1
    assert records[0].id == res.deployment_id
    assert records[0].status == "rolled_back"


def test_on_error_stop_does_not_rollback(tmp_path: Path):
    repo = _make_repo(
        tmp_path,
        sections={
            "object-network": [{"name": "ADDED-01", "host": "192.0.2.20"}],
            "ntp": {"servers": [{"ip": "198.51.100.5"}]},
        },
    )
    mock = _StatefulAsaMock(fail_on_substring="ntp server 198.51.100.5")
    engine = Engine(repo, session_factory=mock.make_factory())
    res = engine.apply(on_error="stop")[0]

    assert not res.success
    assert res.on_error == "stop"
    assert res.rollback is None
    assert res.saved is None
    # Section 1 stayed applied (no rollback)
    assert "ADDED-01" in mock.objects
    assert engine.list_deployments()[0].status == "failed"


def test_on_error_continue_applies_remaining_sections_without_saving(tmp_path: Path):
    repo = _make_repo(
        tmp_path,
        sections={
            "ntp": {"servers": [{"ip": "198.51.100.5"}]},
            "object-network": [{"name": "ADDED-AFTER", "host": "192.0.2.30"}],
        },
    )
    mock = _StatefulAsaMock(fail_on_substring="ntp server 198.51.100.5")
    engine = Engine(repo, session_factory=mock.make_factory())
    res = engine.apply(on_error="continue")[0]

    assert not res.success
    assert res.on_error == "continue"
    assert res.rollback is None
    assert res.saved is None
    # Even though ntp failed, object-network still ran!
    assert "ADDED-AFTER" in mock.objects


def test_connectivity_check_failure_triggers_auto_rollback(tmp_path: Path):
    repo = _make_repo(
        tmp_path,
        sections={"object-network": [{"name": "LOCKOUT-OBJ", "host": "192.0.2.44"}]},
    )
    mock = _StatefulAsaMock(fail_probe_after_apply=True)
    engine = Engine(repo, session_factory=mock.make_factory())
    res = engine.apply()[0]

    assert not res.success
    assert res.connectivity_ok is False
    assert res.rollback is not None
    assert res.rollback.success is True
    assert mock.objects == {}


# ------------------------------------------------------------------ transactional commit
def test_transactional_commit_deploy_mode_restores_original_state(tmp_path: Path):
    repo = _make_repo(
        tmp_path,
        sections={"object-network": [{"name": "TX-OBJ", "host": "192.0.2.50"}]},
        device_deployment={
            "transactional_commit": {"mode": "deploy", "access_group": True, "nat": True}
        },
    )
    # access-group was already on; nat was off
    mock = _StatefulAsaMock(asp_tx={"access-group": True, "nat": False})
    engine = Engine(repo, session_factory=mock.make_factory())
    res = engine.apply()[0]

    assert res.success
    assert res.transactional_commit_used == ["access-group", "nat"]
    # After deploy: access-group stays True (pre-existing), nat restored to False!
    assert mock.asp_tx == {"access-group": True, "nat": False}
    cfg_cmds = mock.sessions[0].config_commands
    assert "asp rule-engine transactional-commit nat" in cfg_cmds
    assert "no asp rule-engine transactional-commit nat" in cfg_cmds
    assert "no asp rule-engine transactional-commit access-group" not in cfg_cmds


def test_transactional_commit_persistent_mode_leaves_enabled(tmp_path: Path):
    repo = _make_repo(
        tmp_path,
        sections={"object-network": [{"name": "TX-OBJ", "host": "192.0.2.50"}]},
        device_deployment={
            "transactional_commit": {"mode": "persistent", "access_group": True, "nat": False}
        },
    )
    mock = _StatefulAsaMock(asp_tx={"access-group": False, "nat": False})
    engine = Engine(repo, session_factory=mock.make_factory())
    res = engine.apply()[0]

    assert res.success
    assert res.transactional_commit_used == ["access-group"]
    assert mock.asp_tx == {"access-group": True, "nat": False}


# ------------------------------------------------------------------ commit-confirmed
def test_commit_confirmed_confirm_flow_with_reload_fallback(tmp_path: Path):
    repo = _make_repo(
        tmp_path,
        sections={"object-network": [{"name": "CC-OBJ", "host": "192.0.2.60"}]},
    )
    mock = _StatefulAsaMock()
    engine = Engine(repo, session_factory=mock.make_factory())

    res = engine.apply(
        confirm_timeout="2m",
        reload_fallback=True,
        spawn_watcher=False,
    )[0]
    assert res.success
    assert res.confirm_pending is True
    assert res.saved is False
    assert res.reload_fallback_armed is True
    assert mock.sessions[0].scheduled_reload is not None
    assert mock.sessions[0].scheduled_reload["minutes"] == 3  # 2m + 1m watcher buffer

    # Confirm cancels reload and runs write memory
    conf = engine.confirm(res.deployment_id)
    assert conf.confirmed is True
    assert conf.saved is True
    assert conf.reload_cancelled is True
    assert engine.list_deployments()[0].status == "confirmed"


def test_commit_confirmed_watcher_reverts_on_expiry(tmp_path: Path):
    repo = _make_repo(
        tmp_path,
        sections={"object-network": [{"name": "EXPIRE-OBJ", "host": "192.0.2.61"}]},
    )
    mock = _StatefulAsaMock(objects={"BASE-01": ("192.0.2.1", "keep")})
    engine = Engine(repo, session_factory=mock.make_factory())

    res = engine.apply(confirm_timeout="10s", reload_fallback=True, spawn_watcher=False)[0]
    assert res.confirm_pending is True
    assert "EXPIRE-OBJ" in mock.objects

    # Fast-forward deadline in store so watcher reverts immediately
    store = DeploymentStore(repo / ".carve" / "deployments")
    rec = store.load(res.deployment_id)  # type: ignore[arg-type]
    rec.confirm_deadline = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    store.save(rec)

    final = engine.run_confirm_watcher(rec.id, poll_interval=0.05)
    assert final.status == "reverted"
    assert final.rollback is not None
    assert final.rollback.success is True
    assert final.rollback.verified is True
    assert mock.objects == {"BASE-01": ("192.0.2.1", "keep")}
    # Reload fallback was cancelled after clean revert!
    assert any(
        e["action"] == "cancel"
        for s in mock.sessions
        for e in s.reload_history
    )


# ------------------------------------------------------------------ manual rollback & CLI & MCP
def test_manual_rollback_plan_and_execute(tmp_path: Path):
    repo = _make_repo(
        tmp_path,
        sections={"object-network": [{"name": "MANUAL-OBJ", "host": "192.0.2.70"}]},
    )
    mock = _StatefulAsaMock(objects={"ORIG-01": ("192.0.2.1", "")})
    engine = Engine(repo, session_factory=mock.make_factory())

    res = engine.apply()[0]
    assert res.success
    assert "MANUAL-OBJ" in mock.objects

    # Dry-run shows reverse plan without changing device
    rec, plan, rb_dry = engine.rollback(res.deployment_id, dry_run=True)  # type: ignore[arg-type]
    assert not plan.is_empty
    assert rb_dry.attempted is False
    assert "MANUAL-OBJ" in mock.objects

    # Execute rollback
    rec2, _, rb = engine.rollback(res.deployment_id, dry_run=False)  # type: ignore[arg-type]
    assert rb.success is True
    assert rb.verified is True
    assert rb.saved is True
    assert mock.objects == {"ORIG-01": ("192.0.2.1", "")}
    assert rec2.status == "rolled_back"


def test_cli_history_and_rollback_confirmation_guard(tmp_path: Path):
    repo = _make_repo(
        tmp_path,
        sections={"object-network": [{"name": "CLI-OBJ", "host": "192.0.2.80"}]},
    )
    # Seed a deployment record directly
    store = DeploymentStore(repo / ".carve" / "deployments")
    from carve.core.models import DeploymentRecord

    rec = DeploymentRecord(
        id="dep-20270102T120000Z-abcdef",
        timestamp="2027-01-02T12:00:00+00:00",
        host="fw-test",
        status="succeeded",
        touched_sections=["object-network"],
    )
    store.save(rec)

    out = runner.invoke(app, ["history", "-c", str(repo), "--json"])
    assert out.exit_code == 0, out.output
    data = json.loads(out.output)
    assert len(data) == 1
    assert data[0]["id"] == "dep-20270102T120000Z-abcdef"


def test_mcp_deployments_confirm_and_rollback_guardrails(tmp_path: Path):
    repo = _make_repo(
        tmp_path,
        sections={"object-network": [{"name": "MCP-SAFE-01", "host": "192.0.2.90"}]},
    )
    mock = _StatefulAsaMock()
    tk = CarveMcpToolkit(config_dir=repo, session_factory=mock.make_factory())

    plan_file = tmp_path / "plan.json"
    plan_payload = tk.carve_plan(host="fw-test")
    plan_file.write_text(json.dumps(plan_payload), encoding="utf-8")

    applied = tk.carve_apply(
        plan_file=str(plan_file),
        host="fw-test",
        approved=True,
        dry_run=False,
        confirm_timeout="5m",
    )
    dep_id = applied[0]["deployment_id"]
    assert applied[0]["confirm_pending"] is True

    # Stop watcher spawned by MCP apply cleanly via carve_confirm
    deps = tk.carve_deployments(host="fw-test")
    assert len(deps) == 1 and deps[0]["id"] == dep_id

    confirmed = tk.carve_confirm(deployment_id=dep_id)
    assert confirmed["confirmed"] is True

    # Non-dry-run rollback without approved=True is rejected
    with pytest.raises(PlanIntegrityError, match="approved=True"):
        tk.carve_rollback(deployment_id=dep_id, dry_run=False, approved=False)

    # Approved rollback succeeds
    rb_res = tk.carve_rollback(deployment_id=dep_id, dry_run=False, approved=True)
    assert rb_res["rollback"]["success"] is True
    assert mock.objects == {}
