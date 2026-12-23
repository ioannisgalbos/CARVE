"""Tests for operator-friendly terminal reporting, plan --out, apply --log-dir, and error hints."""

from __future__ import annotations

import io
import json
from pathlib import Path

from typer.testing import CliRunner

from carve.cli import app
from carve.core.engine import Engine
from carve.core.errors import PlanIntegrityError, SecretError, TransportError
from carve.core.models import (
    ApplyResult,
    Change,
    ChangeAction,
    Plan,
    RiskFlag,
    RiskSeverity,
    SectionApplyResult,
    SectionPlan,
    SectionVerifyResult,
    ValidationIssue,
    ValidationReport,
    VerifyResult,
)
from carve.reporting import (
    format_duration,
    format_error_hint,
    make_console,
    render_apply,
    render_plan,
    render_validate,
    render_verify,
    write_apply_log,
)
from carve.transport.mock import MockSession
from tests.unit.conftest import write

runner = CliRunner()


def _buf_console() -> tuple[io.StringIO, object]:
    buf = io.StringIO()
    return buf, make_console(stream=buf)


def _sample_repo(tmp_path: Path, monkeypatch) -> Path:
    monkeypatch.setenv("CARVE_SECRET_LAB_PASS", "super-secret-lab-pw")
    root = tmp_path / "cfg"
    write(root / "carve.yaml", {"platform": "cisco_asa", "secrets": {"backend": "env"}})
    write(
        root / "inventory.yaml",
        {"devices": {"fw-stg-01": {"file": "config/devices/fw-stg-01.yaml"}}},
    )
    write(
        root / "config/devices/fw-stg-01.yaml",
        {
            "device": {
                "hostname": "fw-stg-01",
                "platform": "cisco_asa",
                "environment": "staging",
                "asa_version": "9.20(4)54",
                "connection": {
                    "host": "192.0.2.10",
                    "port": 22,
                    "username": "carve",
                    "password": "{{ secret:lab_pass }}",
                },
            },
            "object-network": [
                {"name": "WEB-01", "host": "198.51.100.10", "description": "Staging web"}
            ],
        },
    )
    return root


def test_format_duration():
    assert format_duration(None) == "-"
    assert format_duration(0.42) == "0.4s"
    assert format_duration(12.34) == "12.3s"
    assert format_duration(65.0) == "1m 05s"
    assert format_duration(130.9) == "2m 10s"


def test_render_validate_passed_and_failed_no_ansi():
    buf, console = _buf_console()
    ok_report = ValidationReport(valid=True, hosts=["fw-stg-01", "fw-prd-01"], issues=[])
    render_validate(ok_report, console, elapsed_s=0.3)
    out = buf.getvalue()
    assert "\x1b[" not in out
    assert "VALIDATION PASSED" in out
    assert "2 host(s)" in out
    assert "0 errors" in out

    buf2, console2 = _buf_console()
    bad_report = ValidationReport(
        valid=False,
        hosts=["fw-stg-01"],
        issues=[
            ValidationIssue(
                host="fw-stg-01",
                section="access-list",
                severity="error",
                message="Undefined object 'MISSING-01'",
            ),
            ValidationIssue(
                host="fw-stg-01",
                section="ntp",
                severity="warning",
                message="Only one NTP server configured",
            ),
        ],
    )
    render_validate(bad_report, console2, elapsed_s=0.5)
    out2 = buf2.getvalue()
    assert "\x1b[" not in out2
    assert "VALIDATION FAILED" in out2
    assert "1 error(s), 1 warning(s)" in out2
    assert "[ ERROR ]" in out2
    assert "[  WARN ]" in out2
    assert "MISSING-01" in out2


def test_render_plan_empty_and_non_empty_with_risks():
    buf, console = _buf_console()
    empty = Plan(host="fw-stg-01", platform="cisco_asa", environment="staging").seal()
    render_plan(empty, console, elapsed_s=1.2)
    out = buf.getvalue()
    assert "\x1b[" not in out
    assert "NO CHANGES" in out
    assert "fw-stg-01 matches desired state" in out

    buf2, console2 = _buf_console()
    risk = RiskFlag(
        code="ACL_REORDER",
        severity=RiskSeverity.HIGH,
        message="ACL will be re-indexed",
        section="access-list",
    )
    plan = Plan(
        host="fw-stg-01",
        platform="cisco_asa",
        environment="staging",
        sections=[
            SectionPlan(
                section="object-network",
                order=1,
                phase="forward",
                changes=[
                    Change(
                        action=ChangeAction.ADD,
                        section="object-network",
                        target="object network WEB-01",
                        commands=["object network WEB-01", " host 198.51.100.10"],
                    )
                ],
            ),
            SectionPlan(
                section="access-list",
                order=2,
                phase="forward",
                changes=[
                    Change(
                        action=ChangeAction.DELETE,
                        section="access-list",
                        target="access-list OLD_ACL",
                        commands=["no access-list OLD_ACL"],
                        risks=[risk],
                    )
                ],
            ),
        ],
    ).seal()
    render_plan(plan, console2, saved_to="/tmp/plan.json", elapsed_s=2.4)
    out2 = buf2.getvalue()
    assert "\x1b[" not in out2
    assert "PLAN" in out2
    assert "[  PLAN  ]" in out2
    assert "object-network" in out2
    assert "+ object network WEB-01" in out2
    assert "- no access-list OLD_ACL" in out2
    assert "RISKS" in out2
    assert "ACL_REORDER" in out2
    assert "Plan file: /tmp/plan.json" in out2
    assert "PLAN READY" in out2


def test_render_apply_variants():
    # 1. Success + verified
    buf, console = _buf_console()
    ok = ApplyResult(
        host="fw-stg-01",
        success=True,
        plan_hash="sha256:abc123",
        snapshot="disk0:/carve-backup-20261223_220000.cfg",
        sections=[
            SectionApplyResult(
                section="object-network",
                phase="forward",
                success=True,
                commands_sent=["object network WEB-01", " host 198.51.100.10"],
            ),
            SectionApplyResult(
                section="ntp",
                phase="forward",
                success=True,
                commands_sent=[],
            ),
        ],
        verified=True,
        saved=True,
    )
    render_apply(ok, console, elapsed_s=6.8, log_file="/var/log/carve/deploy_1.log")
    out = buf.getvalue()
    assert "\x1b[" not in out
    assert "DEPLOY" in out
    assert "VERIFY" in out
    assert "[   OK   ]" in out
    assert "[UNCHANGED]" in out
    assert "Succeeded: 1   Failed: 0   Unchanged: 1" in out
    assert "Log:       /var/log/carve/deploy_1.log" in out
    assert "Snapshot:  disk0:/carve-backup-20261223_220000.cfg" in out
    assert "Restore:   copy disk0:/carve-backup-20261223_220000.cfg startup-config" in out
    assert "DEPLOYMENT COMPLETE + VERIFIED" in out

    # 2. Dry-run
    buf2, console2 = _buf_console()
    dry = ApplyResult(
        host="fw-stg-01",
        success=True,
        dry_run=True,
        sections=[
            SectionApplyResult(
                section="object-network",
                phase="forward",
                success=True,
                commands_sent=["object network WEB-01", " host 198.51.100.10"],
            )
        ],
    )
    render_apply(dry, console2, elapsed_s=0.9)
    out2 = buf2.getvalue()
    assert "[DRY RUN]" in out2
    assert "DRY RUN COMPLETE" in out2
    assert "object network WEB-01" in out2

    # 3. Verify failed
    buf3, console3 = _buf_console()
    vfail = ApplyResult(
        host="fw-stg-01",
        success=False,
        snapshot="disk0:/carve-backup-20261223_220000.cfg",
        sections=[
            SectionApplyResult(
                section="object-network",
                phase="forward",
                success=True,
                commands_sent=["object network WEB-01"],
            )
        ],
        verified=False,
        errors=["Post-deploy verification found drift in: object-network"],
    )
    render_apply(vfail, console3, elapsed_s=4.0)
    out3 = buf3.getvalue()
    assert "[ DRIFT  ]" in out3
    assert "DEPLOYMENT COMPLETE — VERIFY FAILED" in out3

    # 4. Failed with restore hint
    buf4, console4 = _buf_console()
    failed = ApplyResult(
        host="fw-stg-01",
        success=False,
        snapshot="disk0:/carve-backup-20261223_220000.cfg",
        sections=[
            SectionApplyResult(
                section="access-list",
                phase="forward",
                success=False,
                commands_sent=["access-list BAD ..."],
                error="% Invalid input",
            )
        ],
        errors=["Section 'access-list' (forward) failed: % Invalid input"],
        restore_hint="copy disk0:/carve-backup-20261223_220000.cfg startup-config && reload",
    )
    render_apply(failed, console4, elapsed_s=3.1)
    out4 = buf4.getvalue()
    assert "[  FAIL  ]" in out4
    assert "DEPLOYMENT FAILED" in out4
    assert "stopped at access-list" in out4
    assert (
        "Restore:   copy disk0:/carve-backup-20261223_220000.cfg startup-config && reload" in out4
    )


def test_render_verify_in_sync_and_drift():
    buf, console = _buf_console()
    ok = VerifyResult(
        host="fw-stg-01",
        in_sync=True,
        sections=[SectionVerifyResult(section="object-network", in_sync=True, drift=[])],
    )
    render_verify(ok, console, elapsed_s=1.1)
    out = buf.getvalue()
    assert "\x1b[" not in out
    assert "VERIFY PASSED" in out
    assert "0 drift" in out

    buf2, console2 = _buf_console()
    drifted = VerifyResult(
        host="fw-stg-01",
        in_sync=False,
        sections=[
            SectionVerifyResult(
                section="object-network",
                in_sync=False,
                drift=[
                    Change(
                        action=ChangeAction.ADD,
                        section="object-network",
                        target="object network WEB-01",
                    )
                ],
            )
        ],
    )
    render_verify(drifted, console2, elapsed_s=1.5)
    out2 = buf2.getvalue()
    assert "DRIFT DETECTED" in out2
    assert "[ DRIFT  ]" in out2
    assert "object network WEB-01" in out2


def test_write_apply_log_redacts_secrets(tmp_path: Path):
    res = ApplyResult(
        host="fw-stg-01",
        success=True,
        snapshot="disk0:/carve-backup-20261223_220000.cfg",
        sections=[
            SectionApplyResult(
                section="aaa-server",
                phase="forward",
                success=True,
                commands_sent=["aaa-server CORP host 192.0.2.50", " key top-secret-val"],
            )
        ],
        verified=True,
        saved=True,
    )
    log_path = write_apply_log(
        [res],
        tmp_path / "logs",
        elapsed_s=2.5,
        secrets={"top-secret-val"},
    )
    assert log_path.exists()
    content = log_path.read_text(encoding="utf-8")
    assert "\x1b[" not in content
    assert "top-secret-val" not in content
    assert "********" in content
    assert "COMMANDS SENT" in content
    assert "DEPLOYMENT COMPLETE + VERIFIED" in content


def test_cli_plan_out_and_apply_log_dir(tmp_path: Path, monkeypatch):
    repo = _sample_repo(tmp_path, monkeypatch)
    state = {"show running-config object network": ""}

    def mock_factory(_dev):
        def on_config(sess: MockSession, cmds: list[str]) -> None:
            if any("object network WEB-01" in c for c in cmds):
                state["show running-config object network"] = (
                    "object network WEB-01\n host 198.51.100.10\n description Staging web\n"
                )
                sess.responses["show running-config object network"] = state[
                    "show running-config object network"
                ]

        return MockSession(host="fw-stg-01", responses=dict(state), config_handler=on_config)

    orig_init = Engine.__init__

    def patched_init(self, config_dir=".", session_factory=None, **kwargs):
        orig_init(self, config_dir=config_dir, session_factory=mock_factory, **kwargs)

    monkeypatch.setattr(Engine, "__init__", patched_init)

    # 1. carve plan --out writes valid JSON while stdout shows human operator table
    plan_file = tmp_path / "plans" / "stg-plan.json"
    res = runner.invoke(
        app,
        ["plan", "--config-dir", str(repo), "--host", "fw-stg-01", "--out", str(plan_file)],
    )
    assert res.exit_code == 0, res.stdout
    assert "\x1b[" not in res.stdout
    assert "PLAN READY" in res.stdout
    assert f"Plan file: {plan_file}" in res.stdout
    assert "super-secret-lab-pw" not in res.stdout

    assert plan_file.exists()
    plan_data = json.loads(plan_file.read_text(encoding="utf-8"))
    assert plan_data["host"] == "fw-stg-01"
    assert plan_data["plan_hash"].startswith("sha256:")
    assert plan_data["summary"]["add"] == 1
    assert "super-secret-lab-pw" not in json.dumps(plan_data)

    # 2. carve plan --json alone stays pure JSON
    res_json = runner.invoke(
        app,
        ["plan", "--config-dir", str(repo), "--host", "fw-stg-01", "--json"],
    )
    assert res_json.exit_code == 0, res_json.stdout
    parsed = json.loads(res_json.stdout)
    assert parsed["plan_hash"] == plan_data["plan_hash"]

    # 3. carve apply --plan-file ... --log-dir writes plain redacted log and renders report
    log_dir = tmp_path / "deploy-logs"
    res_apply = runner.invoke(
        app,
        [
            "apply",
            "--config-dir",
            str(repo),
            "--host",
            "fw-stg-01",
            "--plan-file",
            str(plan_file),
            "--log-dir",
            str(log_dir),
        ],
    )
    assert res_apply.exit_code == 0, res_apply.stdout
    assert "\x1b[" not in res_apply.stdout
    assert "DEPLOYMENT COMPLETE + VERIFIED" in res_apply.stdout
    assert "Log:" in res_apply.stdout

    logs = list(log_dir.glob("deploy_*.log"))
    assert len(logs) == 1
    log_text = logs[0].read_text(encoding="utf-8")
    assert "\x1b[" not in log_text
    assert "super-secret-lab-pw" not in log_text
    assert "DEPLOYMENT COMPLETE + VERIFIED" in log_text


def test_format_error_hint():
    h_secret = format_error_hint(
        SecretError(
            "Secret 'lab_pass' not found: environment variable CARVE_SECRET_LAB_PASS is not set"
        )
    )
    assert h_secret is not None
    assert "CARVE_SECRET_LAB_PASS" in h_secret

    h_auth = format_error_hint(
        TransportError("SSH connection to 192.0.2.10:22 failed: Authentication to device failed.")
    )
    assert h_auth is not None
    assert "CARVE_SECRET_*" in h_auth

    h_conn = format_error_hint(TransportError("SSH connection to 192.0.2.10:22 timed out"))
    assert h_conn is not None
    assert "reachability" in h_conn

    h_hash = format_error_hint(
        PlanIntegrityError("fw-stg-01: approved plan is stale; plan_hash mismatch")
    )
    assert h_hash is not None
    assert "carve plan --out" in h_hash
