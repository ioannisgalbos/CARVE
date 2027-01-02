"""Unit tests for the optional CARVE MCP GitOps workflow layer."""

from __future__ import annotations

import io
import json
import stat
import subprocess
import sys
import types
import urllib.error
from pathlib import Path
from typing import Any

import pytest
import yaml

from carve.core.errors import CarveError, ConfigError, PlanIntegrityError, TransportError
from carve.mcp import (
    CarveGitOpsToolkit,
    ForcedCommandSshDeployTrigger,
    GitHubApiProvider,
    GitOpsConfig,
    create_mcp_server,
)
from carve.mcp.gitops import (
    _ensure_no_symlink_escape,
    _validate_branch_name,
    _validate_commit_sha,
    _validate_hostname,
    _validate_proposal_id,
    _validate_repo_rel_path,
)
from carve.transport.mock import MockSession

VALID_SHA = "a" * 40
MERGE_SHA = "b" * 40


# ---------------------------------------------------------------------------
# Helpers & Fakes
# ---------------------------------------------------------------------------


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_config_git_repo(tmp_path: Path) -> tuple[Path, Path]:
    """Create a bare origin remote and a local clone with a valid CARVE config."""
    bare = tmp_path / "origin.git"
    bare.mkdir()
    _git(bare, "init", "--bare", "-b", "main")

    repo = tmp_path / "work"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "remote", "add", "origin", str(bare))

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
                "fw-staging": {
                    "platform": "cisco_asa",
                    "environment": "staging",
                    "ip": "192.0.2.10",
                    "port": 2221,
                    "username": "readonly",
                    "password": "{{ secret:FW_RO_PASS }}",
                    "enable_password": "{{ secret:FW_RO_ENABLE }}",
                }
            }
        ),
        encoding="utf-8",
    )
    (repo / "config" / "devices" / "fw-staging.yaml").write_text(
        yaml.safe_dump(
            {
                "metadata": {
                    "hostname": "fw-staging",
                    "platform": "cisco_asa",
                    "environment": "staging",
                    "asa_version": "9.20(4)54",
                    "connection": {
                        "host": "192.0.2.10",
                        "port": 2221,
                        "username": "readonly",
                        "password": "{{ secret:FW_RO_PASS }}",
                        "enable_password": "{{ secret:FW_RO_ENABLE }}",
                    },
                },
                "object-network": [
                    {
                        "name": "APP-WEB-01",
                        "host": "192.0.2.20",
                        "description": "Initial web object",
                    }
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    (repo / "config" / "extra.yaml").write_text(
        yaml.safe_dump({"object-network": []}), encoding="utf-8"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Initial firewall config")
    _git(repo, "push", "-u", "origin", "main")
    return repo, bare


class FakeGitHostProvider:
    def __init__(self, status_override: dict[str, Any] | None = None) -> None:
        self.opened: list[dict[str, Any]] = []
        self.merged: list[dict[str, Any]] = []
        self.status_override = status_override or {}

    def open_pr(self, branch: str, base: str, title: str, body: str) -> dict[str, Any]:
        entry = {"branch": branch, "base": base, "title": title, "body": body}
        self.opened.append(entry)
        return {
            "pr_number": 42,
            "pr_url": "https://github.com/example-org/firewall-config/pull/42",
            "head_sha": VALID_SHA,
        }

    def get_pr_status(self, pr_number: int) -> dict[str, Any]:
        base = {
            "pr_number": pr_number,
            "state": "open",
            "merged": False,
            "mergeable": True,
            "mergeable_state": "clean",
            "head_sha": VALID_SHA,
            "pr_url": f"https://github.com/example-org/firewall-config/pull/{pr_number}",
            "checks_status": "success",
            "checks": [
                {
                    "name": "carve validate",
                    "source": "check_run",
                    "status": "completed",
                    "conclusion": "success",
                    "normalized": "success",
                }
            ],
        }
        base.update(self.status_override)
        return base

    def merge_pr(
        self, pr_number: int, expected_head_sha: str, merge_method: str = "squash"
    ) -> dict[str, Any]:
        self.merged.append(
            {
                "pr_number": pr_number,
                "expected_head_sha": expected_head_sha,
                "merge_method": merge_method,
            }
        )
        return {
            "merged": True,
            "merge_commit_sha": MERGE_SHA,
            "message": "Pull Request successfully merged",
        }


class FakeDeployTrigger:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def trigger(self, host: str, commit_sha: str, dry_run: bool = True) -> dict[str, Any]:
        self.calls.append({"host": host, "commit_sha": commit_sha, "dry_run": dry_run})
        return {
            "ok": True,
            "host": host,
            "commit_sha": commit_sha,
            "mode": "dry-run" if dry_run else "deploy",
            "verified": True,
        }


def _mock_session_factory(_dev: Any) -> MockSession:
    return MockSession(
        host="fw-staging",
        responses={
            "show running-config object network": (
                "object network APP-WEB-01\n"
                " host 192.0.2.20\n"
                " description Initial web object\n"
            )
        },
    )


# ---------------------------------------------------------------------------
# 1. Validators & GitOpsConfig.from_env()
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "good_path",
    [
        "config/a.yaml",
        "config/a.yml",
        "config/devices/fw-staging.yaml",
        "config/env/prod/nested/fw-01.yml",
    ],
)
def test_validate_repo_rel_path_accepts_allowlisted_yaml(good_path: str) -> None:
    globs = ("config/**/*.yaml", "config/**/*.yml")
    assert _validate_repo_rel_path(good_path, globs) == good_path


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        "/etc/passwd",
        "/config/a.yaml",
        "config/../../../etc/passwd.yaml",
        "config/../inventory.yaml",
        "config\\devices\\fw-staging.yaml",
        "config/a.yaml\x00.txt",
        ".github/workflows/ci.yml",
        "config/.hidden/fw.yaml",
        "config/.env.yaml",
        "bin/deploy",
        ".env",
        "README.md",
        "config/script.py",
        "inventory.yaml",
        "config//a.yaml",
        "config/a.yaml/",
    ],
)
def test_validate_repo_rel_path_rejects_unsafe_paths(bad_path: str) -> None:
    globs = ("config/**/*.yaml", "config/**/*.yml")
    with pytest.raises(ConfigError):
        _validate_repo_rel_path(bad_path, globs)


def test_ensure_no_symlink_escape_blocks_symlink(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    outside = tmp_path / "outside.yaml"
    outside.write_text("secret: true\n", encoding="utf-8")
    (root / "config" / "link.yaml").symlink_to(outside)

    with pytest.raises(ConfigError, match="Symlink"):
        _ensure_no_symlink_escape(root, "config/link.yaml")


@pytest.mark.parametrize("bad_id", ["", "../evil", "a/b", "short", "UPPERCASE123", "id.with.dots"])
def test_validate_proposal_id_rejects_traversal(bad_id: str) -> None:
    with pytest.raises(ConfigError):
        _validate_proposal_id(bad_id)


@pytest.mark.parametrize("bad_sha", ["", "abc123", "A" * 40, "g" * 40, "a" * 39, "a" * 41])
def test_validate_commit_sha_rejects_invalid(bad_sha: str) -> None:
    with pytest.raises(ConfigError):
        _validate_commit_sha(bad_sha)


def test_validate_hostname_and_branch() -> None:
    assert _validate_hostname("fw-staging", ("fw-staging",), require_allowlist=True) == "fw-staging"
    with pytest.raises(ConfigError):
        _validate_hostname("fw-prod", ("fw-staging",), require_allowlist=True)
    with pytest.raises(ConfigError):
        _validate_hostname("-bad-host")
    with pytest.raises(ConfigError):
        _validate_hostname("fw;rm -rf /")

    assert _validate_branch_name("mcp/fw-staging-add-obj-123456") == "mcp/fw-staging-add-obj-123456"
    for bad in ("-lead", "a..b", "mcp//dup", "mcp/bad.lock", "mcp/.hidden", "UPPER"):
        with pytest.raises(ConfigError):
            _validate_branch_name(bad)


def test_gitops_config_from_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("CARVE_GITOPS_REPO", raising=False)
    assert GitOpsConfig.from_env(tmp_path) is None

    monkeypatch.setenv("CARVE_GITOPS_REPO", "example-org/firewall-config")
    monkeypatch.setenv("CARVE_GITOPS_ALLOWED_HOSTS", "fw-staging, fw-prod")
    monkeypatch.setenv("CARVE_DEPLOY_SSH", "carve@deploy.example.net")
    monkeypatch.setenv("CARVE_DEPLOY_SSH_PORT", "2222")
    monkeypatch.setenv("CARVE_GITOPS_AUTO_FETCH", "false")
    monkeypatch.setenv("CARVE_GITOPS_STATE_DIR", str(tmp_path / "state"))

    cfg = GitOpsConfig.from_env(tmp_path)
    assert cfg is not None
    assert cfg.github_repo == "example-org/firewall-config"
    assert cfg.repo_dir == tmp_path
    assert cfg.allowed_hosts == ("fw-staging", "fw-prod")
    assert cfg.deploy_ssh_target == "carve@deploy.example.net"
    assert cfg.deploy_ssh_port == 2222
    assert cfg.auto_fetch is False
    assert cfg.state_dir == tmp_path / "state"


# ---------------------------------------------------------------------------
# 2. carve_propose_change (merge, replace, delete, validation, live plan)
# ---------------------------------------------------------------------------


def test_propose_change_merge_live_plan_and_secret_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CARVE_SECRET_FW_RO_PASS", "ultra-secret-ro-pass")
    monkeypatch.setenv("CARVE_SECRET_FW_RO_ENABLE", "ultra-secret-ro-enable")

    repo, _bare = _init_config_git_repo(tmp_path)
    state_dir = tmp_path / "state"
    cfg = GitOpsConfig(
        repo_dir=repo,
        github_repo="example-org/firewall-config",
        allowed_hosts=("fw-staging",),
        state_dir=state_dir,
    )
    tk = CarveGitOpsToolkit(config=cfg, session_factory=_mock_session_factory)

    changes = [
        {
            "file": "config/devices/fw-staging.yaml",
            "mode": "merge",
            "data": {
                "object-network": [
                    {
                        "name": "APP-WEB-01",
                        "host": "192.0.2.20",
                        "description": "Initial web object",
                    },
                    {
                        "name": "APP-API-01",
                        "host": "192.0.2.30",
                        "description": "Added via MCP GitOps",
                    },
                ]
            },
        }
    ]
    res1 = tk.carve_propose_change(
        host="fw-staging",
        changes=changes,
        summary="Add APP-API-01 network object",
        branch="mcp/fw-staging-add-api",
    )
    res2 = tk.carve_propose_change(
        host="fw-staging",
        changes=changes,
        summary="Add APP-API-01 network object",
        branch="mcp/fw-staging-add-api",
    )

    assert res1["ready"] is True
    assert res1["validation"]["valid"] is True
    assert res1["live_plan_available"] is True
    assert res1["plan_error"] is None
    assert res1["plan_hash"] is not None
    assert res1["plan_summary"]["add"] == 1
    assert any("APP-API-01" in cmd for cmd in res1["cli_commands"])
    assert "+  name: APP-API-01" in res1["yaml_diff"] or "+- name: APP-API-01" in res1["yaml_diff"]
    # Deterministic proposal_hash across identical inputs
    assert res1["proposal_hash"] == res2["proposal_hash"]

    # Plan file written with 0600 permissions and secrets redacted
    plan_file = Path(res1["plan_file"])
    assert plan_file.exists()
    assert stat.S_IMODE(plan_file.stat().st_mode) == 0o600
    assert "ultra-secret-ro-pass" not in plan_file.read_text(encoding="utf-8")
    assert "ultra-secret-ro-pass" not in json.dumps(res1)


def test_propose_change_replace_delete_and_invalid_yaml(tmp_path: Path) -> None:
    repo, _bare = _init_config_git_repo(tmp_path)
    cfg = GitOpsConfig(
        repo_dir=repo,
        github_repo="example-org/firewall-config",
        state_dir=tmp_path / "state",
    )
    tk = CarveGitOpsToolkit(config=cfg, session_factory=_mock_session_factory)

    # Replace with schema-invalid YAML -> ready=False
    bad = tk.carve_propose_change(
        host="fw-staging",
        changes=[
            {
                "file": "config/devices/fw-staging.yaml",
                "mode": "replace",
                "content": yaml.safe_dump(
                    {
                        "metadata": {
                            "hostname": "fw-staging",
                            "platform": "cisco_asa",
                            "environment": "staging",
                        },
                        "object-network": [{"name": "BAD-OBJ", "host": "not-an-ip"}],
                    }
                ),
            }
        ],
        summary="Invalid object IP",
        run_plan=False,
    )
    assert bad["validation"]["valid"] is False
    assert bad["ready"] is False

    # Delete mode works on allowlisted YAML file
    deleted = tk.carve_propose_change(
        host="fw-staging",
        changes=[{"file": "config/extra.yaml", "mode": "delete"}],
        summary="Remove unused extra YAML",
        run_plan=False,
    )
    assert deleted["ready"] is True
    assert deleted["files"] == [{"path": "config/extra.yaml", "action": "delete"}]
    assert "--- a/config/extra.yaml" in deleted["yaml_diff"]


def test_propose_change_handles_device_connection_error_gracefully(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CARVE_SECRET_FW_RO_PASS", "ro-secret-val")
    monkeypatch.setenv("CARVE_SECRET_FW_RO_ENABLE", "ro-enable-val")

    repo, _bare = _init_config_git_repo(tmp_path)
    cfg = GitOpsConfig(
        repo_dir=repo,
        github_repo="example-org/firewall-config",
        state_dir=tmp_path / "state",
    )

    def failing_factory(_dev: Any) -> MockSession:
        raise TransportError("Connection refused using password=ro-secret-val")

    tk = CarveGitOpsToolkit(config=cfg, session_factory=failing_factory)
    res = tk.carve_propose_change(
        host="fw-staging",
        changes=[
            {
                "file": "config/devices/fw-staging.yaml",
                "mode": "merge",
                "data": {
                    "object-network": [
                        {"name": "APP-WEB-01", "host": "192.0.2.20"},
                        {"name": "APP-DB-01", "host": "192.0.2.40"},
                    ]
                },
            }
        ],
        summary="Add APP-DB-01",
    )
    assert res["ready"] is True
    assert res["live_plan_available"] is False
    assert res["plan_error"] is not None
    assert "ro-secret-val" not in res["plan_error"]


# ---------------------------------------------------------------------------
# 3. carve_open_pr
# ---------------------------------------------------------------------------


def test_open_pr_guardrails_and_end_to_end_local_git_push(tmp_path: Path) -> None:
    repo, bare = _init_config_git_repo(tmp_path)
    head_before = _git(repo, "rev-parse", "HEAD")

    cfg = GitOpsConfig(
        repo_dir=repo,
        github_repo="example-org/firewall-config",
        allowed_hosts=("fw-staging",),
        state_dir=tmp_path / "state",
    )
    fake_gh = FakeGitHostProvider()
    tk = CarveGitOpsToolkit(config=cfg, git_provider=fake_gh)

    proposal = tk.carve_propose_change(
        host="fw-staging",
        changes=[
            {
                "file": "config/devices/fw-staging.yaml",
                "mode": "merge",
                "data": {
                    "object-network": [
                        {"name": "APP-WEB-01", "host": "192.0.2.20"},
                        {"name": "APP-CACHE-01", "host": "192.0.2.50"},
                    ]
                },
            }
        ],
        summary="Add APP-CACHE-01 object",
        branch="mcp/fw-staging-cache",
        run_plan=False,
    )

    # Guardrail 1: approved=False rejected
    with pytest.raises(PlanIntegrityError, match="approved=True"):
        tk.carve_open_pr(
            proposal_id=proposal["proposal_id"],
            proposal_hash=proposal["proposal_hash"],
            approved=False,
        )

    # Guardrail 2: wrong proposal_hash rejected
    with pytest.raises(PlanIntegrityError, match="proposal_hash"):
        tk.carve_open_pr(
            proposal_id=proposal["proposal_id"],
            proposal_hash="sha256:" + "0" * 64,
            approved=True,
        )

    # Guardrail 3: invalid proposal rejected
    bad_prop = tk.carve_propose_change(
        host="fw-staging",
        changes=[
            {
                "file": "config/devices/fw-staging.yaml",
                "mode": "replace",
                "content": yaml.safe_dump(
                    {
                        "metadata": {"hostname": "fw-staging", "platform": "cisco_asa"},
                        "object-network": [{"name": "BAD", "host": "999.999.999.999"}],
                    }
                ),
            }
        ],
        summary="Bad IP",
        run_plan=False,
    )
    with pytest.raises(PlanIntegrityError, match="failed validation"):
        tk.carve_open_pr(
            proposal_id=bad_prop["proposal_id"],
            proposal_hash=bad_prop["proposal_hash"],
            approved=True,
        )

    # Approved call pushes branch to bare remote and opens PR
    pr_res = tk.carve_open_pr(
        proposal_id=proposal["proposal_id"],
        proposal_hash=proposal["proposal_hash"],
        approved=True,
    )
    assert pr_res["pr_number"] == 42
    assert pr_res["head_sha"] == VALID_SHA
    assert len(fake_gh.opened) == 1
    assert fake_gh.opened[0]["branch"] == "mcp/fw-staging-cache"

    # Verify bare remote has the branch and ONLY the allowlisted YAML file changed
    changed_files = _git(
        bare, "diff", "--name-only", "main..mcp/fw-staging-cache"
    ).splitlines()
    assert changed_files == ["config/devices/fw-staging.yaml"]

    # Local repo HEAD was never mutated
    assert _git(repo, "rev-parse", "HEAD") == head_before

    # PR metadata persisted on proposal record
    persisted = json.loads(
        (tmp_path / "state" / "proposals" / f"{proposal['proposal_id']}.json").read_text(
            encoding="utf-8"
        )
    )
    assert persisted["pr"]["pr_number"] == 42


# ---------------------------------------------------------------------------
# 4. carve_pr_status & GitHubApiProvider
# ---------------------------------------------------------------------------


class _FakeHttpResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, *args: Any) -> None:
        return None


@pytest.mark.parametrize(
    ("check_runs", "statuses", "expected"),
    [
        (
            [{"name": "carve validate", "status": "completed", "conclusion": "success"}],
            [],
            "success",
        ),
        (
            [{"name": "carve validate", "status": "in_progress", "conclusion": None}],
            [{"context": "lint", "state": "success"}],
            "pending",
        ),
        (
            [{"name": "carve validate", "status": "completed", "conclusion": "success"}],
            [{"context": "policy", "state": "failure"}],
            "failure",
        ),
        ([], [], "none"),
    ],
)
def test_github_api_provider_pr_status_and_operations(
    monkeypatch: pytest.MonkeyPatch,
    check_runs: list[dict[str, Any]],
    statuses: list[dict[str, Any]],
    expected: str,
) -> None:
    monkeypatch.setenv("CARVE_GITHUB_TOKEN", "ghp_super_secret_token_value")
    provider = GitHubApiProvider("example-org/firewall-config")

    def fake_urlopen(req: Any, timeout: int = 30) -> _FakeHttpResponse:
        assert req.get_header("Authorization") == "Bearer ghp_super_secret_token_value"
        url = req.full_url
        if req.method == "POST" and url.endswith("/pulls"):
            return _FakeHttpResponse(
                {
                    "number": 7,
                    "html_url": "https://github.com/example-org/firewall-config/pull/7",
                    "head": {"sha": VALID_SHA},
                }
            )
        if req.method == "GET" and url.endswith("/pulls/7"):
            return _FakeHttpResponse(
                {
                    "number": 7,
                    "state": "open",
                    "merged": False,
                    "mergeable": True,
                    "mergeable_state": "clean",
                    "html_url": "https://github.com/example-org/firewall-config/pull/7",
                    "head": {"sha": VALID_SHA},
                }
            )
        if req.method == "GET" and url.endswith(f"/commits/{VALID_SHA}/check-runs"):
            return _FakeHttpResponse({"check_runs": check_runs})
        if req.method == "GET" and url.endswith(f"/commits/{VALID_SHA}/status"):
            return _FakeHttpResponse({"statuses": statuses})
        if req.method == "PUT" and url.endswith("/pulls/7/merge"):
            return _FakeHttpResponse(
                {"merged": True, "sha": MERGE_SHA, "message": "Merged"}
            )
        raise AssertionError(f"Unexpected request: {req.method} {url}")

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    opened = provider.open_pr("mcp/test", "main", "Test PR", "Body")
    assert opened["pr_number"] == 7

    status = provider.get_pr_status(7)
    assert status["checks_status"] == expected

    merged = provider.merge_pr(7, VALID_SHA, "squash")
    assert merged["merged"] is True
    assert merged["merge_commit_sha"] == MERGE_SHA


def test_github_api_provider_sanitizes_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    secret_tok = "ghp_never_leak_this_token_12345"
    monkeypatch.setenv("CARVE_GITHUB_TOKEN", secret_tok)
    provider = GitHubApiProvider("example-org/firewall-config")

    def fake_urlopen(req: Any, timeout: int = 30) -> Any:
        raise urllib.error.HTTPError(
            req.full_url,
            403,
            "Forbidden",
            {},  # type: ignore[arg-type]
            io.BytesIO(f"Bad credentials for {secret_tok}".encode()),
        )

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    with pytest.raises(CarveError) as exc_info:
        provider.get_pr_status(1)
    assert secret_tok not in str(exc_info.value)
    assert "HTTP 403" in str(exc_info.value)


def _http_error(req: Any, code: int, body: str = "error") -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        req.full_url,
        code,
        "HTTP error",
        {},  # type: ignore[arg-type]
        io.BytesIO(body.encode("utf-8")),
    )


def _fallback_urlopen(
    *,
    check_runs_code: int | None,
    workflow_runs: list[dict[str, Any]] | None = None,
    actions_code: int | None = None,
    statuses: list[dict[str, Any]] | None = None,
    seen: list[str] | None = None,
) -> Any:
    pr_payload = {
        "number": 7,
        "state": "open",
        "merged": False,
        "mergeable": True,
        "mergeable_state": "clean",
        "html_url": "https://github.com/example-org/firewall-config/pull/7",
        "head": {"sha": VALID_SHA},
    }

    def fake_urlopen(req: Any, timeout: int = 30) -> _FakeHttpResponse:
        url = req.full_url
        if seen is not None:
            seen.append(url)
        if req.method == "GET" and url.endswith("/pulls/7"):
            return _FakeHttpResponse(pr_payload)
        if req.method == "GET" and url.endswith(f"/commits/{VALID_SHA}/check-runs"):
            if check_runs_code is not None:
                raise _http_error(req, check_runs_code, "Resource not accessible")
            return _FakeHttpResponse({"check_runs": []})
        if req.method == "GET" and "/actions/runs?" in url:
            assert f"head_sha={VALID_SHA}" in url
            assert "per_page=100" in url
            if actions_code is not None:
                raise _http_error(req, actions_code, "actions denied")
            return _FakeHttpResponse({"workflow_runs": workflow_runs or []})
        if req.method == "GET" and url.endswith(f"/commits/{VALID_SHA}/status"):
            return _FakeHttpResponse({"statuses": statuses or []})
        raise AssertionError(f"Unexpected request: {req.method} {url}")

    return fake_urlopen


@pytest.mark.parametrize(
    ("workflow_runs", "expected"),
    [
        (
            [
                {
                    "id": 1,
                    "workflow_id": 10,
                    "name": "validate",
                    "status": "completed",
                    "conclusion": "success",
                }
            ],
            "success",
        ),
        (
            [
                {
                    "id": 1,
                    "workflow_id": 10,
                    "name": "validate",
                    "status": "completed",
                    "conclusion": "skipped",
                }
            ],
            "success",
        ),
        (
            [
                {
                    "id": 1,
                    "workflow_id": 10,
                    "name": "validate",
                    "status": "in_progress",
                    "conclusion": None,
                }
            ],
            "pending",
        ),
        (
            [
                {
                    "id": 1,
                    "workflow_id": 10,
                    "name": "validate",
                    "status": "queued",
                    "conclusion": None,
                }
            ],
            "pending",
        ),
        (
            [
                {
                    "id": 1,
                    "workflow_id": 10,
                    "name": "validate",
                    "status": "completed",
                    "conclusion": "failure",
                }
            ],
            "failure",
        ),
        (
            [
                {
                    "id": 1,
                    "workflow_id": 10,
                    "name": "validate",
                    "status": "completed",
                    "conclusion": "cancelled",
                }
            ],
            "failure",
        ),
        ([], "none"),
    ],
)
def test_github_pr_status_falls_back_to_actions_runs_on_check_runs_403(
    monkeypatch: pytest.MonkeyPatch,
    workflow_runs: list[dict[str, Any]],
    expected: str,
) -> None:
    monkeypatch.setenv("CARVE_GITHUB_TOKEN", "ghp_fallback_token_value")
    provider = GitHubApiProvider("example-org/firewall-config")
    seen: list[str] = []
    monkeypatch.setattr(
        "urllib.request.urlopen",
        _fallback_urlopen(check_runs_code=403, workflow_runs=workflow_runs, seen=seen),
    )

    status = provider.get_pr_status(7)
    assert status["checks_status"] == expected
    assert any("/actions/runs?" in url for url in seen)
    assert all(c["source"] == "actions_run" for c in status["checks"])
    if workflow_runs:
        assert set(status["checks"][0]) == {
            "name",
            "source",
            "status",
            "conclusion",
            "normalized",
        }


def test_github_pr_status_actions_runs_dedupes_reruns_by_workflow(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CARVE_GITHUB_TOKEN", "ghp_fallback_token_value")
    provider = GitHubApiProvider("example-org/firewall-config")
    runs = [
        {
            "id": 100,
            "run_attempt": 1,
            "workflow_id": 10,
            "name": "validate",
            "status": "completed",
            "conclusion": "failure",
        },
        {
            "id": 205,
            "run_attempt": 1,
            "workflow_id": 10,
            "name": "validate",
            "status": "completed",
            "conclusion": "success",
        },
        # Same run id re-run: the higher attempt wins even if listed first.
        {
            "id": 300,
            "run_attempt": 2,
            "workflow_id": 20,
            "name": "lint",
            "status": "completed",
            "conclusion": "success",
        },
        {
            "id": 300,
            "run_attempt": 1,
            "workflow_id": 20,
            "name": "lint",
            "status": "completed",
            "conclusion": "failure",
        },
    ]
    monkeypatch.setattr(
        "urllib.request.urlopen",
        _fallback_urlopen(check_runs_code=403, workflow_runs=runs),
    )

    status = provider.get_pr_status(7)
    assert status["checks_status"] == "success"
    assert sorted(c["name"] for c in status["checks"]) == ["lint", "validate"]


def test_github_pr_status_actions_runs_dedupe_keeps_newer_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CARVE_GITHUB_TOKEN", "ghp_fallback_token_value")
    provider = GitHubApiProvider("example-org/firewall-config")
    runs = [
        {
            "id": 100,
            "workflow_id": 10,
            "name": "validate",
            "status": "completed",
            "conclusion": "success",
        },
        {
            "id": 205,
            "workflow_id": 10,
            "name": "validate",
            "status": "completed",
            "conclusion": "failure",
        },
    ]
    monkeypatch.setattr(
        "urllib.request.urlopen",
        _fallback_urlopen(check_runs_code=403, workflow_runs=runs),
    )
    assert provider.get_pr_status(7)["checks_status"] == "failure"


def test_github_pr_status_actions_fallback_combines_legacy_status_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CARVE_GITHUB_TOKEN", "ghp_fallback_token_value")
    provider = GitHubApiProvider("example-org/firewall-config")
    runs = [
        {
            "id": 1,
            "workflow_id": 10,
            "name": "validate",
            "status": "completed",
            "conclusion": "success",
        }
    ]
    monkeypatch.setattr(
        "urllib.request.urlopen",
        _fallback_urlopen(
            check_runs_code=403,
            workflow_runs=runs,
            statuses=[{"context": "external-ci", "state": "failure"}],
        ),
    )

    status = provider.get_pr_status(7)
    assert status["checks_status"] == "failure"
    assert {c["source"] for c in status["checks"]} == {"actions_run", "commit_status"}


@pytest.mark.parametrize("code", [401, 404, 500])
def test_github_pr_status_does_not_fall_back_on_non_403(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    monkeypatch.setenv("CARVE_GITHUB_TOKEN", "ghp_fallback_token_value")
    provider = GitHubApiProvider("example-org/firewall-config")
    seen: list[str] = []
    monkeypatch.setattr(
        "urllib.request.urlopen",
        _fallback_urlopen(check_runs_code=code, seen=seen),
    )

    with pytest.raises(CarveError) as exc_info:
        provider.get_pr_status(7)
    assert f"HTTP {code}" in str(exc_info.value)
    assert not any("/actions/runs" in url for url in seen)


def test_github_pr_status_actions_runs_error_after_fallback_is_raised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CARVE_GITHUB_TOKEN", "ghp_fallback_token_value")
    provider = GitHubApiProvider("example-org/firewall-config")
    monkeypatch.setattr(
        "urllib.request.urlopen",
        _fallback_urlopen(check_runs_code=403, actions_code=403),
    )
    with pytest.raises(CarveError) as exc_info:
        provider.get_pr_status(7)
    assert "/actions/runs" in str(exc_info.value)


def test_github_pr_status_does_not_call_actions_when_check_runs_succeed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CARVE_GITHUB_TOKEN", "ghp_fallback_token_value")
    provider = GitHubApiProvider("example-org/firewall-config")
    seen: list[str] = []
    monkeypatch.setattr(
        "urllib.request.urlopen",
        _fallback_urlopen(check_runs_code=None, seen=seen),
    )
    assert provider.get_pr_status(7)["checks_status"] == "none"
    assert not any("/actions/runs" in url for url in seen)


# ---------------------------------------------------------------------------
# 5. ForcedCommandSshDeployTrigger & carve_deploy
# ---------------------------------------------------------------------------


def test_forced_command_ssh_deploy_trigger(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    captured: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(
            argv,
            0,
            stdout=json.dumps({"ok": True, "host": "fw-staging", "verified": True}),
            stderr="",
        )

    monkeypatch.setattr("subprocess.run", fake_run)
    key_path = tmp_path / "deploy_key"
    kh_path = tmp_path / "known_hosts"

    trigger = ForcedCommandSshDeployTrigger(
        target="carve@deploy.example.net",
        allowed_hosts=("fw-staging",),
        port=2222,
        ssh_key=key_path,
        known_hosts=kh_path,
    )

    # Rejects unallowlisted host and invalid SHA
    with pytest.raises(ConfigError, match="allowed_hosts"):
        trigger.trigger("fw-prod", VALID_SHA, dry_run=True)
    with pytest.raises(ConfigError, match="commit_sha"):
        trigger.trigger("fw-staging", "not-a-sha", dry_run=True)

    res = trigger.trigger("fw-staging", VALID_SHA, dry_run=False)
    assert res["ok"] is True
    assert res["verified"] is True

    argv = captured["argv"]
    assert argv[0] == "ssh"
    assert "BatchMode=yes" in argv
    assert "IdentitiesOnly=yes" in argv
    assert "StrictHostKeyChecking=yes" in argv
    assert "-p" in argv and "2222" in argv
    assert "-i" in argv and str(key_path) in argv
    assert f"UserKnownHostsFile={kh_path}" in argv
    # Last arg is the SSH target — NO remote command string args!
    assert argv[-1] == "carve@deploy.example.net"
    assert "shell" not in captured["kwargs"]
    payload = json.loads(captured["kwargs"]["input"])
    assert payload == {"host": "fw-staging", "commit_sha": VALID_SHA, "mode": "deploy"}


def test_forced_command_ssh_deploy_trigger_non_json_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 255, stdout="", stderr="Permission denied")

    monkeypatch.setattr("subprocess.run", fake_run)
    trigger = ForcedCommandSshDeployTrigger(
        target="carve@deploy.example.net", allowed_hosts=("fw-staging",)
    )
    res = trigger.trigger("fw-staging", VALID_SHA, dry_run=True)
    assert res["ok"] is False
    assert res["exit_code"] == 255
    assert "Permission denied" in res["stderr"]


def test_carve_deploy_guardrails(tmp_path: Path) -> None:
    cfg = GitOpsConfig(
        repo_dir=tmp_path,
        github_repo="example-org/firewall-config",
        allowed_hosts=("fw-staging",),
    )
    deploy = FakeDeployTrigger()
    tk = CarveGitOpsToolkit(config=cfg, deploy_trigger=deploy)

    with pytest.raises(ConfigError, match="allowed_hosts"):
        tk.carve_deploy(host="fw-prod", commit_sha=VALID_SHA, dry_run=True)
    with pytest.raises(ConfigError, match="commit_sha"):
        tk.carve_deploy(host="fw-staging", commit_sha="1234", dry_run=True)
    with pytest.raises(PlanIntegrityError, match="approved=True"):
        tk.carve_deploy(host="fw-staging", commit_sha=VALID_SHA, dry_run=False, approved=False)

    dry = tk.carve_deploy(host="fw-staging", commit_sha=VALID_SHA, dry_run=True, approved=False)
    assert dry["mode"] == "dry-run"
    live = tk.carve_deploy(host="fw-staging", commit_sha=VALID_SHA, dry_run=False, approved=True)
    assert live["mode"] == "deploy"
    assert len(deploy.calls) == 2


# ---------------------------------------------------------------------------
# 6. carve_merge_and_deploy
# ---------------------------------------------------------------------------


def test_merge_and_deploy_guardrails_and_flow(tmp_path: Path) -> None:
    cfg = GitOpsConfig(
        repo_dir=tmp_path,
        github_repo="example-org/firewall-config",
        allowed_hosts=("fw-staging",),
    )

    # 1. dry_run=False without approved=True -> refused
    gh = FakeGitHostProvider()
    deploy = FakeDeployTrigger()
    tk = CarveGitOpsToolkit(config=cfg, git_provider=gh, deploy_trigger=deploy)
    with pytest.raises(PlanIntegrityError, match="approved=True"):
        tk.carve_merge_and_deploy(
            pr_number=42,
            host="fw-staging",
            expected_head_sha=VALID_SHA,
            dry_run=False,
            approved=False,
        )

    # 2. Unallowlisted host -> refused
    with pytest.raises(ConfigError, match="allowed_hosts"):
        tk.carve_merge_and_deploy(
            pr_number=42, host="fw-prod", expected_head_sha=VALID_SHA, dry_run=True
        )

    # 3. Mismatched expected_head_sha -> refused
    with pytest.raises(PlanIntegrityError, match="head SHA mismatch"):
        tk.carve_merge_and_deploy(
            pr_number=42, host="fw-staging", expected_head_sha="c" * 40, dry_run=True
        )

    # 4. Non-green CI checks (pending, failure, none) -> refused
    for bad_state in ("pending", "failure", "none"):
        tk_bad = CarveGitOpsToolkit(
            config=cfg,
            git_provider=FakeGitHostProvider({"checks_status": bad_state}),
            deploy_trigger=deploy,
        )
        with pytest.raises(PlanIntegrityError, match="not green"):
            tk_bad.carve_merge_and_deploy(
                pr_number=42, host="fw-staging", expected_head_sha=VALID_SHA, dry_run=True
            )

    # 5. Closed PR -> refused
    tk_closed = CarveGitOpsToolkit(
        config=cfg,
        git_provider=FakeGitHostProvider({"state": "closed"}),
        deploy_trigger=deploy,
    )
    with pytest.raises(PlanIntegrityError, match="not open"):
        tk_closed.carve_merge_and_deploy(
            pr_number=42, host="fw-staging", expected_head_sha=VALID_SHA, dry_run=True
        )

    # 6. dry_run=True previews without merging or deploying
    preview = tk.carve_merge_and_deploy(
        pr_number=42, host="fw-staging", expected_head_sha=VALID_SHA, dry_run=True
    )
    assert preview["merged"] is False
    assert preview["would_merge"] is True
    assert preview["mode"] == "dry-run"
    assert gh.merged == []
    assert deploy.calls == []

    # 7. dry_run=False, approved=True merges and triggers deploy with merge_commit_sha
    done = tk.carve_merge_and_deploy(
        pr_number=42,
        host="fw-staging",
        expected_head_sha=VALID_SHA,
        dry_run=False,
        approved=True,
    )
    assert done["merged"] is True
    assert done["merge_commit_sha"] == MERGE_SHA
    assert len(gh.merged) == 1
    assert deploy.calls == [{"host": "fw-staging", "commit_sha": MERGE_SHA, "dry_run": False}]


# ---------------------------------------------------------------------------
# 7. create_mcp_server tool registration (7 without gitops, 12 with gitops)
# ---------------------------------------------------------------------------


def test_create_mcp_server_registers_7_or_12_tools(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class _StubFastMCP:
        def __init__(self, name: str) -> None:
            self.name = name
            self.tools: list[str] = []

        def tool(self) -> Any:
            def decorator(fn: Any) -> Any:
                self.tools.append(fn.__name__)
                return fn

            return decorator

    mcp_pkg = types.ModuleType("mcp")
    mcp_server = types.ModuleType("mcp.server")
    mcp_fastmcp = types.ModuleType("mcp.server.fastmcp")
    mcp_fastmcp.FastMCP = _StubFastMCP  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "mcp", mcp_pkg)
    monkeypatch.setitem(sys.modules, "mcp.server", mcp_server)
    monkeypatch.setitem(sys.modules, "mcp.server.fastmcp", mcp_fastmcp)

    srv_default = create_mcp_server(config_dir=tmp_path)
    assert len(srv_default.tools) == 10

    cfg = GitOpsConfig(
        repo_dir=tmp_path,
        github_repo="example-org/firewall-config",
        allowed_hosts=("fw-staging",),
    )
    srv_gitops = create_mcp_server(
        config_dir=tmp_path,
        gitops=cfg,
        git_provider=FakeGitHostProvider(),
        deploy_trigger=FakeDeployTrigger(),
    )
    assert len(srv_gitops.tools) == 15
    assert {
        "carve_propose_change",
        "carve_open_pr",
        "carve_pr_status",
        "carve_deploy",
        "carve_merge_and_deploy",
    }.issubset(set(srv_gitops.tools))
