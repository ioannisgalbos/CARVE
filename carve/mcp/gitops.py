"""Optional GitOps workflow layer for the CARVE MCP server.

This module adds five opt-in MCP tools alongside the seven core tools in
``carve.mcp.server`` without changing existing tool signatures or requiring
extra runtime dependencies:

  - ``carve_propose_change``: stage allowlisted YAML edits against a clean
    Git tree, run offline validation and optional read-only ``carve plan``,
    and pin the proposal with a deterministic ``proposal_hash``.
  - ``carve_open_pr``: require ``approved=True`` and a matching
    ``proposal_hash``, commit only allowlisted YAML paths to a new branch,
    push, and open a pull request.
  - ``carve_pr_status``: read-only PR mergeability and CI check status.
  - ``carve_deploy``: trigger an allowlisted host deploy via a pluggable
    deploy backend (default: forced-command SSH with no shell access).
  - ``carve_merge_and_deploy``: verify PR head SHA and passing CI checks,
    preview on ``dry_run=True``, or merge and deploy when ``approved=True``.

Security boundaries:
  - Firewall write credentials stay on the deploy server, never on the MCP
    host.
  - Edits are strictly restricted to allowlisted YAML paths (default:
    ``config/**/*.yaml`` and ``config/**/*.yml``) with symlink-escape checks.
  - GitHub tokens are read dynamically from the environment at request time
    and are never persisted to disk, logged, or returned.
"""

from __future__ import annotations

import copy
import difflib
import hashlib
import hmac
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import yaml

from carve.core.engine import Engine
from carve.core.errors import CarveError, ConfigError, PlanIntegrityError
from carve.core.models import DeviceConfig, canonical_json
from carve.core.secrets import redact, redact_structure
from carve.transport.session import SessionProtocol

SessionFactory = Callable[[DeviceConfig], SessionProtocol]

_GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_BRANCH_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*$")
_PROPOSAL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{7,63}$")
_SSH_TARGET_RE = re.compile(r"^(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9._-]+$")
_VALID_MERGE_METHODS = frozenset({"merge", "squash", "rebase"})
_VALID_CHANGE_MODES = frozenset({"merge", "replace", "delete"})
_ALLOWED_CHANGE_KEYS: dict[str, frozenset[str]] = {
    "merge": frozenset({"file", "mode", "data"}),
    "replace": frozenset({"file", "mode", "content"}),
    "delete": frozenset({"file", "mode"}),
}


# ---------------------------------------------------------------------------
# Strict validators & helpers
# ---------------------------------------------------------------------------


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Convert a POSIX glob with ``**`` into a full-match regex.

    Handles both single-level (``config/a.yaml``) and nested
    (``config/devices/fw-staging.yaml``) matches for ``config/**/*.yaml``
    consistently across Python 3.11+.
    """
    parts: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i : i + 3] == "**/":
            parts.append("(?:.+/)?")
            i += 3
        elif pattern[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def _matches_any_glob(rel_path: str, globs: tuple[str, ...]) -> bool:
    return any(_glob_to_regex(pat).match(rel_path) is not None for pat in globs)


def _validate_repo_rel_path(path: str, allowed_globs: tuple[str, ...]) -> str:
    """Validate a repository-relative YAML path against strict allowlist rules."""
    if not isinstance(path, str) or not path or path != path.strip():
        raise ConfigError("File path must be a non-empty string without surrounding whitespace.")
    if "\x00" in path or "\\" in path or ":" in path:
        raise ConfigError(f"Unsafe characters in file path: {path!r}")
    if path.startswith("/") or path.endswith("/") or "//" in path:
        raise ConfigError(f"File path must be a clean relative POSIX path: {path!r}")

    segments = path.split("/")
    for seg in segments:
        if seg in ("", ".", "..") or seg.startswith("."):
            raise ConfigError(f"Disallowed path segment {seg!r} in {path!r}")

    if not path.endswith((".yaml", ".yml")):
        raise ConfigError(f"Only .yaml/.yml files may be modified: {path!r}")

    if not allowed_globs or not _matches_any_glob(path, allowed_globs):
        raise ConfigError(
            f"Path {path!r} is outside allowed_globs ({', '.join(allowed_globs)})."
        )
    return path


def _ensure_no_symlink_escape(root: Path, rel_path: str) -> Path:
    """Ensure ``root / rel_path`` stays within ``root`` and traverses no symlinks."""
    root_resolved = root.resolve()
    current = root
    for seg in rel_path.split("/"):
        current = current / seg
        if current.is_symlink():
            raise ConfigError(f"Symlink detected in target path: {rel_path!r}")

    target = root / rel_path
    try:
        target.resolve().relative_to(root_resolved)
    except ValueError as exc:
        raise ConfigError(f"Path escapes repository root: {rel_path!r}") from exc
    return target


def _validate_hostname(
    host: str,
    allowed_hosts: tuple[str, ...] = (),
    *,
    require_allowlist: bool = False,
) -> str:
    if not isinstance(host, str) or not _HOSTNAME_RE.match(host):
        raise ConfigError(f"Invalid hostname: {host!r}")
    if require_allowlist:
        if not allowed_hosts or host not in allowed_hosts:
            raise ConfigError(
                f"Host {host!r} is not in allowed_hosts ({', '.join(allowed_hosts) or 'none'})."
            )
    return host


def _validate_commit_sha(sha: str, *, label: str = "commit_sha") -> str:
    if not isinstance(sha, str) or not _COMMIT_SHA_RE.match(sha):
        raise ConfigError(f"{label} must be a 40-character lowercase hex SHA-1: {sha!r}")
    return sha


def _validate_branch_name(name: str) -> str:
    if not isinstance(name, str) or not _BRANCH_RE.match(name):
        raise ConfigError(f"Invalid Git branch name: {name!r}")
    if (
        name.startswith("-")
        or name.startswith("/")
        or name.endswith("/")
        or name.endswith(".lock")
        or ".." in name
        or "//" in name
    ):
        raise ConfigError(f"Unsafe Git branch name: {name!r}")
    for seg in name.split("/"):
        if not seg or seg.startswith(".") or seg.endswith("."):
            raise ConfigError(f"Unsafe Git branch segment in: {name!r}")
    return name


def _validate_proposal_id(proposal_id: str) -> str:
    if not isinstance(proposal_id, str) or not _PROPOSAL_ID_RE.match(proposal_id):
        raise ConfigError(f"Invalid proposal_id: {proposal_id!r}")
    return proposal_id


def _validate_ssh_target(target: str) -> str:
    if not isinstance(target, str) or not _SSH_TARGET_RE.match(target) or target.startswith("-"):
        raise ConfigError(f"Invalid SSH target: {target!r}")
    return target


def _validate_pr_number(pr_number: int) -> int:
    if not isinstance(pr_number, int) or isinstance(pr_number, bool) or pr_number <= 0:
        raise ConfigError(f"pr_number must be a positive integer: {pr_number!r}")
    return pr_number


def _parse_bool_env(value: str | None, *, default: bool) -> bool:
    if value is None or not value.strip():
        return default
    lowered = value.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"Invalid boolean environment value: {value!r}")


def _slugify(text: str, max_len: int = 24) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return (slug[:max_len].strip("-")) or "change"


def _deep_merge(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge ``patch`` into ``base``; lists and scalars are replaced."""
    result = copy.deepcopy(base)
    for key, val in patch.items():
        if isinstance(val, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], val)
        else:
            result[key] = copy.deepcopy(val)
    return result


def _write_secure_json(path: Path, data: Any) -> None:
    """Write JSON to ``path`` with ``0600`` permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    payload = json.dumps(data, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(payload)


def _extract_tar_safely(tar_bytes: bytes, dest: Path) -> None:
    """Extract a ``git archive`` tar stream safely into ``dest``."""
    dest_resolved = dest.resolve()
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
        for member in tf.getmembers():
            member_path = (dest / member.name).resolve()
            try:
                member_path.relative_to(dest_resolved)
            except ValueError as exc:
                raise ConfigError(f"Archive member escapes staging dir: {member.name!r}") from exc
            if member.issym() or member.islnk():
                raise ConfigError(f"Refusing to extract symlink from archive: {member.name!r}")
        try:
            tf.extractall(dest, filter="data")
        except TypeError:
            tf.extractall(dest)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass
class GitOpsConfig:
    """Opt-in configuration for the CARVE MCP GitOps workflow."""

    repo_dir: Path = Path(".")
    github_repo: str = ""
    github_token_env: str = "CARVE_GITHUB_TOKEN"
    github_api_url: str = "https://api.github.com"
    base_branch: str = "main"
    allowed_globs: tuple[str, ...] = ("config/**/*.yaml", "config/**/*.yml")
    allowed_hosts: tuple[str, ...] = ()
    state_dir: Path | None = None
    deploy_ssh_target: str | None = None
    deploy_ssh_port: int = 22
    deploy_ssh_key: Path | None = None
    deploy_known_hosts: Path | None = None
    auto_fetch: bool = True
    branch_prefix: str = "mcp/"
    merge_method: str = "squash"
    git_author_name: str = "CARVE MCP"
    git_author_email: str = "carve-mcp@localhost"

    def __post_init__(self) -> None:
        self.repo_dir = Path(self.repo_dir)
        if self.state_dir is not None:
            self.state_dir = Path(self.state_dir)
        if self.deploy_ssh_key is not None:
            self.deploy_ssh_key = Path(self.deploy_ssh_key)
        if self.deploy_known_hosts is not None:
            self.deploy_known_hosts = Path(self.deploy_known_hosts)

        if self.github_repo and not _GITHUB_REPO_RE.match(self.github_repo):
            raise ConfigError(
                f"github_repo must be 'owner/repo', got: {self.github_repo!r}"
            )
        _validate_branch_name(self.base_branch)
        if self.merge_method not in _VALID_MERGE_METHODS:
            raise ConfigError(
                f"merge_method must be one of {sorted(_VALID_MERGE_METHODS)}, "
                f"got: {self.merge_method!r}"
            )
        if not (1 <= int(self.deploy_ssh_port) <= 65535):
            raise ConfigError(f"Invalid deploy_ssh_port: {self.deploy_ssh_port!r}")
        if self.deploy_ssh_target is not None:
            _validate_ssh_target(self.deploy_ssh_target)

    def resolved_state_dir(self) -> Path:
        if self.state_dir is not None:
            return self.state_dir
        return Path(tempfile.gettempdir()) / "carve-mcp-state"

    @classmethod
    def from_env(cls, config_dir: Path | str | None = None) -> GitOpsConfig | None:
        """Build a ``GitOpsConfig`` from environment variables.

        Returns ``None`` when ``CARVE_GITOPS_REPO`` is unset so the GitOps
        layer stays disabled unless explicitly opted in.
        """
        github_repo = os.environ.get("CARVE_GITOPS_REPO", "").strip()
        if not github_repo:
            return None

        repo_dir_env = os.environ.get("CARVE_GITOPS_REPO_DIR", "").strip()
        repo_dir = Path(repo_dir_env) if repo_dir_env else Path(config_dir or ".")

        hosts_raw = os.environ.get("CARVE_GITOPS_ALLOWED_HOSTS", "")
        allowed_hosts = tuple(h.strip() for h in hosts_raw.split(",") if h.strip())

        globs_raw = os.environ.get("CARVE_GITOPS_ALLOWED_GLOBS", "").strip()
        allowed_globs = (
            tuple(g.strip() for g in globs_raw.split(",") if g.strip())
            if globs_raw
            else ("config/**/*.yaml", "config/**/*.yml")
        )

        port_raw = os.environ.get("CARVE_DEPLOY_SSH_PORT", "22").strip()
        try:
            deploy_ssh_port = int(port_raw)
        except ValueError as exc:
            raise ConfigError(f"Invalid CARVE_DEPLOY_SSH_PORT: {port_raw!r}") from exc

        state_raw = os.environ.get("CARVE_GITOPS_STATE_DIR", "").strip()
        key_raw = os.environ.get("CARVE_DEPLOY_SSH_KEY", "").strip()
        kh_raw = os.environ.get("CARVE_DEPLOY_KNOWN_HOSTS", "").strip()
        ssh_target = os.environ.get("CARVE_DEPLOY_SSH", "").strip() or None

        return cls(
            repo_dir=repo_dir,
            github_repo=github_repo,
            github_token_env=os.environ.get(
                "CARVE_GITHUB_TOKEN_ENV", "CARVE_GITHUB_TOKEN"
            ).strip()
            or "CARVE_GITHUB_TOKEN",
            github_api_url=os.environ.get(
                "CARVE_GITHUB_API_URL", "https://api.github.com"
            ).strip()
            or "https://api.github.com",
            base_branch=os.environ.get("CARVE_GITOPS_BASE_BRANCH", "main").strip() or "main",
            allowed_globs=allowed_globs,
            allowed_hosts=allowed_hosts,
            state_dir=Path(state_raw) if state_raw else None,
            deploy_ssh_target=ssh_target,
            deploy_ssh_port=deploy_ssh_port,
            deploy_ssh_key=Path(key_raw) if key_raw else None,
            deploy_known_hosts=Path(kh_raw) if kh_raw else None,
            auto_fetch=_parse_bool_env(
                os.environ.get("CARVE_GITOPS_AUTO_FETCH"), default=True
            ),
            branch_prefix=os.environ.get("CARVE_GITOPS_BRANCH_PREFIX", "mcp/").strip()
            or "mcp/",
            merge_method=os.environ.get("CARVE_GITOPS_MERGE_METHOD", "squash").strip()
            or "squash",
            git_author_name=os.environ.get("CARVE_GITOPS_AUTHOR_NAME", "CARVE MCP").strip()
            or "CARVE MCP",
            git_author_email=os.environ.get(
                "CARVE_GITOPS_AUTHOR_EMAIL", "carve-mcp@localhost"
            ).strip()
            or "carve-mcp@localhost",
        )


# ---------------------------------------------------------------------------
# Pluggable Provider Protocols & Default Implementations
# ---------------------------------------------------------------------------


@runtime_checkable
class GitHostProvider(Protocol):
    """Protocol for Git hosting providers (GitHub, GitLab, Gitea, etc.)."""

    def open_pr(self, branch: str, base: str, title: str, body: str) -> dict[str, Any]: ...

    def get_pr_status(self, pr_number: int) -> dict[str, Any]: ...

    def merge_pr(
        self, pr_number: int, expected_head_sha: str, merge_method: str = "squash"
    ) -> dict[str, Any]: ...


@runtime_checkable
class DeployTrigger(Protocol):
    """Protocol for triggering deployment on a dedicated deploy server."""

    def trigger(self, host: str, commit_sha: str, dry_run: bool = True) -> dict[str, Any]: ...


class _GitHubHttpError(CarveError):
    """GitHub API HTTP error that also carries the response status code."""

    def __init__(self, message: str, status_code: int) -> None:
        super().__init__(message)
        self.status_code = status_code


_PENDING_RUN_STATUSES = frozenset({"queued", "in_progress", "waiting", "pending", "requested"})
_OK_RUN_CONCLUSIONS = frozenset({"success", "neutral", "skipped"})
_FAILED_RUN_CONCLUSIONS = frozenset(
    {"failure", "timed_out", "cancelled", "action_required", "stale"}
)


def _normalize_run(run_status: str, conclusion: Any) -> str:
    """Map a check run / workflow run status+conclusion to success/pending/failure."""
    if run_status in _PENDING_RUN_STATUSES:
        return "pending"
    if conclusion in _OK_RUN_CONCLUSIONS:
        return "success"
    if conclusion in _FAILED_RUN_CONCLUSIONS:
        return "failure"
    return "pending" if run_status != "completed" else "failure"


def _run_entry(run: dict[str, Any], source: str) -> dict[str, Any]:
    run_status = str(run.get("status", ""))
    conclusion = run.get("conclusion")
    return {
        "name": str(run.get("name", "")),
        "source": source,
        "status": run_status,
        "conclusion": conclusion,
        "normalized": _normalize_run(run_status, conclusion),
    }


def _int_or_zero(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


class GitHubApiProvider:
    """GitHub REST API provider using only the Python standard library."""

    def __init__(
        self,
        github_repo: str,
        token_env: str = "CARVE_GITHUB_TOKEN",
        api_url: str = "https://api.github.com",
        timeout: int = 30,
    ) -> None:
        if not _GITHUB_REPO_RE.match(github_repo):
            raise ConfigError(f"github_repo must be 'owner/repo', got: {github_repo!r}")
        self.github_repo = github_repo
        self.token_env = token_env
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout

    def _read_token(self) -> str:
        token = os.environ.get(self.token_env, "").strip()
        if not token:
            raise ConfigError(
                f"GitHub token environment variable {self.token_env!r} is not set."
            )
        return token

    def _request(
        self, method: str, path: str, payload: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        token = self._read_token()
        url = f"{self.api_url}{path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Authorization": f"Bearer {token}",
            "User-Agent": "carve-mcp-gitops",
        }
        body_bytes: bytes | None = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body_bytes = json.dumps(payload).encode("utf-8")

        req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:500]
            except Exception:
                err_body = str(exc.reason)
            safe_body = redact(err_body, [token], mask_keywords=True)
            raise _GitHubHttpError(
                f"GitHub API {method} {path} failed (HTTP {exc.code}): {safe_body}",
                status_code=int(exc.code),
            ) from exc
        except urllib.error.URLError as exc:
            safe_reason = redact(str(exc.reason), [token], mask_keywords=True)
            raise CarveError(
                f"GitHub API {method} {path} connection error: {safe_reason}"
            ) from exc

        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError as exc:
            raise CarveError(f"GitHub API {method} {path} returned invalid JSON.") from exc
        if not isinstance(parsed, dict):
            raise CarveError(f"GitHub API {method} {path} returned unexpected payload type.")
        return parsed

    def open_pr(self, branch: str, base: str, title: str, body: str) -> dict[str, Any]:
        _validate_branch_name(branch)
        _validate_branch_name(base)
        data = self._request(
            "POST",
            f"/repos/{self.github_repo}/pulls",
            {"title": title, "head": branch, "base": base, "body": body},
        )
        head = data.get("head") or {}
        return {
            "pr_number": int(data["number"]),
            "pr_url": str(data.get("html_url", "")),
            "head_sha": str(head.get("sha", "")),
        }

    def _actions_runs_as_checks(self, head_sha: str) -> list[dict[str, Any]]:
        """Fallback for tokens that cannot read check runs: GitHub Actions workflow runs."""
        runs_resp = self._request(
            "GET",
            f"/repos/{self.github_repo}/actions/runs?head_sha={head_sha}&per_page=100",
        )
        # Keep only the latest run per workflow so an older failed run that was
        # replaced by a newer successful re-run does not block the PR forever.
        latest: dict[Any, dict[str, Any]] = {}
        for run in runs_resp.get("workflow_runs", []) or []:
            if not isinstance(run, dict):
                continue
            key = run.get("workflow_id")
            if key is None:
                key = ("name", str(run.get("name", "")))
            rank = (_int_or_zero(run.get("id")), _int_or_zero(run.get("run_attempt")))
            current = latest.get(key)
            if current is None or rank > (
                _int_or_zero(current.get("id")),
                _int_or_zero(current.get("run_attempt")),
            ):
                latest[key] = run
        return [_run_entry(run, "actions_run") for run in latest.values()]

    def get_pr_status(self, pr_number: int) -> dict[str, Any]:
        _validate_pr_number(pr_number)
        pr = self._request("GET", f"/repos/{self.github_repo}/pulls/{pr_number}")
        head = pr.get("head") or {}
        head_sha = str(head.get("sha", ""))

        checks: list[dict[str, Any]] = []
        if head_sha and _COMMIT_SHA_RE.match(head_sha):
            try:
                runs_resp = self._request(
                    "GET", f"/repos/{self.github_repo}/commits/{head_sha}/check-runs"
                )
            except _GitHubHttpError as exc:
                if exc.status_code != 403:
                    raise
                # Fine-grained PATs have no "Checks" permission, so private repos
                # answer 403 here; fall back to GitHub Actions workflow runs.
                checks.extend(self._actions_runs_as_checks(head_sha))
            else:
                for run in runs_resp.get("check_runs", []):
                    checks.append(_run_entry(run, "check_run"))

            status_resp = self._request(
                "GET", f"/repos/{self.github_repo}/commits/{head_sha}/status"
            )
            for st in status_resp.get("statuses", []):
                st_state = str(st.get("state", ""))
                if st_state == "success":
                    normalized = "success"
                elif st_state == "pending":
                    normalized = "pending"
                else:
                    normalized = "failure"
                checks.append(
                    {
                        "name": str(st.get("context", "")),
                        "source": "commit_status",
                        "status": st_state,
                        "conclusion": st_state,
                        "normalized": normalized,
                    }
                )

        if any(c["normalized"] == "failure" for c in checks):
            checks_status = "failure"
        elif any(c["normalized"] == "pending" for c in checks):
            checks_status = "pending"
        elif any(c["normalized"] == "success" for c in checks):
            checks_status = "success"
        else:
            checks_status = "none"

        return {
            "pr_number": int(pr.get("number", pr_number)),
            "state": str(pr.get("state", "")),
            "merged": bool(pr.get("merged", False)),
            "mergeable": pr.get("mergeable"),
            "mergeable_state": str(pr.get("mergeable_state", "")),
            "head_sha": head_sha,
            "pr_url": str(pr.get("html_url", "")),
            "checks_status": checks_status,
            "checks": checks,
        }

    def merge_pr(
        self, pr_number: int, expected_head_sha: str, merge_method: str = "squash"
    ) -> dict[str, Any]:
        _validate_pr_number(pr_number)
        _validate_commit_sha(expected_head_sha, label="expected_head_sha")
        if merge_method not in _VALID_MERGE_METHODS:
            raise ConfigError(f"Unsupported merge_method: {merge_method!r}")

        data = self._request(
            "PUT",
            f"/repos/{self.github_repo}/pulls/{pr_number}/merge",
            {"sha": expected_head_sha, "merge_method": merge_method},
        )
        return {
            "merged": bool(data.get("merged", False)),
            "merge_commit_sha": str(data.get("sha", "")),
            "message": str(data.get("message", "")),
        }


class ForcedCommandSshDeployTrigger:
    """Trigger a deploy server over SSH using a server-side forced command.

    Passes NO remote command arguments and never uses ``shell=True``. The
    remote ``authorized_keys`` entry must restrict the key with
    ``command="/usr/local/bin/carve-deploy-rpc",no-pty,no-port-forwarding``
    and read the JSON request from stdin.
    """

    def __init__(
        self,
        target: str,
        allowed_hosts: tuple[str, ...],
        port: int = 22,
        ssh_key: Path | None = None,
        known_hosts: Path | None = None,
        timeout: int = 180,
    ) -> None:
        self.target = _validate_ssh_target(target)
        self.allowed_hosts = tuple(allowed_hosts)
        if not (1 <= int(port) <= 65535):
            raise ConfigError(f"Invalid SSH port: {port!r}")
        self.port = int(port)
        self.ssh_key = Path(ssh_key) if ssh_key is not None else None
        self.known_hosts = Path(known_hosts) if known_hosts is not None else None
        self.timeout = timeout

    def trigger(self, host: str, commit_sha: str, dry_run: bool = True) -> dict[str, Any]:
        _validate_hostname(host, self.allowed_hosts, require_allowlist=True)
        _validate_commit_sha(commit_sha)
        mode = "dry-run" if dry_run else "deploy"

        argv = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ConnectTimeout=15",
        ]
        if self.port != 22:
            argv.extend(["-p", str(self.port)])
        if self.ssh_key is not None:
            argv.extend(["-i", str(self.ssh_key)])
        if self.known_hosts is not None:
            argv.extend(["-o", f"UserKnownHostsFile={self.known_hosts}"])
        argv.append(self.target)

        stdin_payload = json.dumps({"host": host, "commit_sha": commit_sha, "mode": mode}) + "\n"
        try:
            proc = subprocess.run(
                argv,
                input=stdin_payload,
                text=True,
                capture_output=True,
                timeout=self.timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return {
                "ok": False,
                "exit_code": -1,
                "host": host,
                "commit_sha": commit_sha,
                "mode": mode,
                "error": redact(str(exc), mask_keywords=True),
            }

        stdout = (proc.stdout or "").strip()
        stderr_snippet = redact((proc.stderr or "").strip()[:500], mask_keywords=True)
        if stdout:
            try:
                parsed = json.loads(stdout)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict):
                result = dict(parsed)
                if proc.returncode != 0:
                    result.setdefault("ok", False)
                    result.setdefault("exit_code", proc.returncode)
                    if stderr_snippet:
                        result.setdefault("stderr", stderr_snippet)
                else:
                    result.setdefault("ok", True)
                return result

        return {
            "ok": False,
            "exit_code": proc.returncode,
            "host": host,
            "commit_sha": commit_sha,
            "mode": mode,
            "error": (
                f"Deploy RPC exited with code {proc.returncode} and did not return JSON."
            ),
            "stderr": stderr_snippet,
        }


# ---------------------------------------------------------------------------
# GitOps MCP Toolkit
# ---------------------------------------------------------------------------


class CarveGitOpsToolkit:
    """GitOps MCP tool suite: propose -> approve -> PR/CI -> merge & deploy."""

    def __init__(
        self,
        config: GitOpsConfig,
        session_factory: SessionFactory | None = None,
        git_provider: GitHostProvider | None = None,
        deploy_trigger: DeployTrigger | None = None,
    ) -> None:
        self.config = config
        self.session_factory = session_factory
        self._git_provider = git_provider
        self._deploy_trigger = deploy_trigger

    @property
    def git_provider(self) -> GitHostProvider:
        if self._git_provider is None:
            if not self.config.github_repo:
                raise ConfigError("GitOpsConfig.github_repo must be configured for PR tools.")
            self._git_provider = GitHubApiProvider(
                github_repo=self.config.github_repo,
                token_env=self.config.github_token_env,
                api_url=self.config.github_api_url,
            )
        return self._git_provider

    @property
    def deploy_trigger(self) -> DeployTrigger:
        if self._deploy_trigger is None:
            if not self.config.deploy_ssh_target:
                raise ConfigError(
                    "GitOpsConfig.deploy_ssh_target must be configured for deploy tools."
                )
            self._deploy_trigger = ForcedCommandSshDeployTrigger(
                target=self.config.deploy_ssh_target,
                allowed_hosts=self.config.allowed_hosts,
                port=self.config.deploy_ssh_port,
                ssh_key=self.config.deploy_ssh_key,
                known_hosts=self.config.deploy_known_hosts,
            )
        return self._deploy_trigger

    def _state_dir(self) -> Path:
        root = self.config.resolved_state_dir()
        root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(root, 0o700)
        except OSError:
            pass
        return root

    def _proposal_path(self, proposal_id: str) -> Path:
        _validate_proposal_id(proposal_id)
        return self._state_dir() / "proposals" / f"{proposal_id}.json"

    def _plan_path(self, proposal_id: str) -> Path:
        _validate_proposal_id(proposal_id)
        return self._state_dir() / "plans" / f"{proposal_id}.json"

    def _run_git(
        self,
        args: list[str],
        *,
        cwd: Path | None = None,
        binary: bool = False,
    ) -> subprocess.CompletedProcess[Any]:
        repo = cwd or self.config.repo_dir
        proc = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=not binary,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            err = (
                proc.stderr.decode("utf-8", errors="replace")
                if binary
                else str(proc.stderr or "")
            )
            raise CarveError(
                f"git {' '.join(args[:3])} failed (exit {proc.returncode}): "
                f"{redact(err.strip()[:400], mask_keywords=True)}"
            )
        return proc

    def _has_origin_remote(self) -> bool:
        proc = subprocess.run(
            ["git", "-C", str(self.config.repo_dir), "remote"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        return proc.returncode == 0 and "origin" in proc.stdout.split()

    def _resolve_base_sha(self) -> str:
        has_origin = self._has_origin_remote()
        if self.config.auto_fetch and has_origin:
            self._run_git(["fetch", "origin", self.config.base_branch])

        candidates = []
        if has_origin:
            candidates.append(f"refs/remotes/origin/{self.config.base_branch}")
        candidates.extend([f"refs/heads/{self.config.base_branch}", "HEAD"])

        for ref in candidates:
            proc = subprocess.run(
                ["git", "-C", str(self.config.repo_dir), "rev-parse", "--verify", ref],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if proc.returncode == 0:
                sha = proc.stdout.strip()
                return _validate_commit_sha(sha, label="base_sha")
        raise ConfigError(
            f"Could not resolve base branch {self.config.base_branch!r} in {self.config.repo_dir}"
        )

    @staticmethod
    def _compute_proposal_hash(
        *,
        base_sha: str,
        host: str,
        summary: str,
        branch: str,
        files_diff: dict[str, str],
        plan_hash: str | None,
    ) -> str:
        payload = {
            "base_sha": base_sha,
            "host": host,
            "summary": summary,
            "branch": branch,
            "files_diff": files_diff,
            "plan_hash": plan_hash,
        }
        digest = hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()
        return f"sha256:{digest}"

    def _apply_changes(
        self, staging_dir: Path, changes: list[dict[str, Any]]
    ) -> tuple[list[dict[str, Any]], str]:
        if not isinstance(changes, list) or not changes:
            raise ConfigError("changes must be a non-empty list of file change objects.")

        original_texts: dict[str, str | None] = {}
        final_states: dict[str, str | None] = {}

        for idx, item in enumerate(changes):
            if not isinstance(item, dict):
                raise ConfigError(f"changes[{idx}] must be an object.")
            mode = item.get("mode")
            if mode not in _VALID_CHANGE_MODES:
                raise ConfigError(
                    f"changes[{idx}].mode must be one of {sorted(_VALID_CHANGE_MODES)}, "
                    f"got: {mode!r}"
                )
            extra_keys = set(item.keys()) - _ALLOWED_CHANGE_KEYS[mode]
            if extra_keys:
                raise ConfigError(
                    f"changes[{idx}] has unsupported keys for mode={mode!r}: {sorted(extra_keys)}"
                )

            rel_path = _validate_repo_rel_path(
                str(item.get("file", "")), self.config.allowed_globs
            )
            target = _ensure_no_symlink_escape(staging_dir, rel_path)

            if rel_path not in original_texts:
                original_texts[rel_path] = (
                    target.read_text(encoding="utf-8") if target.exists() else None
                )

            if mode == "merge":
                patch_data = item.get("data")
                if not isinstance(patch_data, dict):
                    raise ConfigError(f"changes[{idx}].data must be a mapping for mode='merge'.")
                existing_data: dict[str, Any] = {}
                if target.exists():
                    loaded = yaml.safe_load(target.read_text(encoding="utf-8"))
                    if loaded is None:
                        existing_data = {}
                    elif isinstance(loaded, dict):
                        existing_data = loaded
                    else:
                        raise ConfigError(
                            f"Existing YAML in {rel_path!r} is not a mapping; cannot merge."
                        )
                merged = _deep_merge(existing_data, patch_data)
                new_text = yaml.safe_dump(merged, sort_keys=False, allow_unicode=True)
                target.parent.mkdir(parents=True, exist_ok=True)
                _ensure_no_symlink_escape(staging_dir, rel_path)
                target.write_text(new_text, encoding="utf-8")
                final_states[rel_path] = new_text

            elif mode == "replace":
                content = item.get("content")
                if not isinstance(content, str):
                    raise ConfigError(
                        f"changes[{idx}].content must be a string for mode='replace'."
                    )
                try:
                    parsed = yaml.safe_load(content)
                except yaml.YAMLError as exc:
                    raise ConfigError(
                        f"changes[{idx}].content is not valid YAML: {exc}"
                    ) from exc
                if not isinstance(parsed, dict):
                    raise ConfigError(
                        f"changes[{idx}].content must parse to a YAML mapping."
                    )
                target.parent.mkdir(parents=True, exist_ok=True)
                _ensure_no_symlink_escape(staging_dir, rel_path)
                target.write_text(content, encoding="utf-8")
                final_states[rel_path] = content

            elif mode == "delete":
                if target.exists():
                    target.unlink()
                final_states[rel_path] = None

        file_records: list[dict[str, Any]] = []
        diffs: list[str] = []
        for rel_path in sorted(final_states):
            before = original_texts[rel_path]
            after = final_states[rel_path]
            if before is None and after is not None:
                action = "create"
            elif before is not None and after is None:
                action = "delete"
            else:
                action = "modify"

            diff_text = "".join(
                difflib.unified_diff(
                    (before or "").splitlines(keepends=True),
                    (after or "").splitlines(keepends=True),
                    fromfile=f"a/{rel_path}",
                    tofile=f"b/{rel_path}",
                )
            )
            if diff_text:
                diffs.append(diff_text)
            file_records.append(
                {
                    "path": rel_path,
                    "action": action,
                    "content": after,
                    "diff": diff_text,
                }
            )
        return file_records, "".join(diffs)

    # ------------------------------------------------------------------ tools

    def carve_propose_change(
        self,
        host: str,
        changes: list[dict[str, Any]],
        summary: str,
        branch: str | None = None,
        env: str | None = None,
        run_plan: bool = True,
    ) -> dict[str, Any]:
        """Stage allowlisted YAML edits, validate, optionally run live plan, and pin hash."""
        _validate_hostname(host)
        if not isinstance(summary, str) or not summary.strip():
            raise ConfigError("summary must be a non-empty string.")
        clean_summary = summary.strip()

        proposal_id = uuid.uuid4().hex[:16]
        if branch is None:
            host_slug = _slugify(host, 20)
            sum_slug = _slugify(clean_summary, 24)
            branch_name = f"{self.config.branch_prefix}{host_slug}-{sum_slug}-{proposal_id[:6]}"
        else:
            branch_name = branch
        _validate_branch_name(branch_name)
        if branch_name == self.config.base_branch:
            raise ConfigError(
                f"Proposal branch cannot match base_branch ({self.config.base_branch!r})."
            )

        base_sha = self._resolve_base_sha()
        archive = self._run_git(["archive", "--format=tar", base_sha], binary=True)

        plan_hash: str | None = None
        plan_file_str: str | None = None
        plan_summary: dict[str, Any] | None = None
        cli_commands: list[str] = []
        risk_flags: list[dict[str, Any]] = []
        live_plan_available = False
        plan_error: str | None = None

        with tempfile.TemporaryDirectory(prefix="carve-stage-") as tmp:
            staging_dir = Path(tmp)
            _extract_tar_safely(archive.stdout, staging_dir)
            file_records, yaml_diff = self._apply_changes(staging_dir, changes)

            engine = Engine(staging_dir, session_factory=self.session_factory)
            val_report = engine.validate(env=env, host=host)
            secret_vals = engine.secret_values()
            validation = redact_structure(val_report.model_dump(mode="json"), secret_vals)

            if val_report.valid and run_plan:
                try:
                    plans = engine.plan(env=env, host=host)
                except (CarveError, OSError) as exc:
                    secret_vals = engine.secret_values()
                    plan_error = redact(str(exc), secret_vals, mask_keywords=True)
                else:
                    secret_vals = engine.secret_values()
                    target_plan = next(
                        (p for p in plans if p.host == host), plans[0] if plans else None
                    )
                    if target_plan is not None:
                        plan_dict = redact_structure(
                            target_plan.model_dump(mode="json"), secret_vals
                        )
                        plan_path = self._plan_path(proposal_id)
                        _write_secure_json(plan_path, plan_dict)
                        plan_file_str = str(plan_path)
                        plan_hash = plan_dict.get("plan_hash")
                        plan_summary = plan_dict.get("summary")
                        risk_flags = list(plan_dict.get("risks", []))
                        cli_commands = [
                            cmd
                            for sec in plan_dict.get("sections", [])
                            for ch in sec.get("changes", [])
                            for cmd in ch.get("commands", [])
                        ]
                        live_plan_available = True

        secret_vals_final = secret_vals
        redacted_files = redact_structure(file_records, secret_vals_final)
        redacted_diff = redact(yaml_diff, secret_vals_final)
        files_diff = {f["path"]: f["diff"] for f in redacted_files}

        proposal_hash = self._compute_proposal_hash(
            base_sha=base_sha,
            host=host,
            summary=clean_summary,
            branch=branch_name,
            files_diff=files_diff,
            plan_hash=plan_hash,
        )

        ready = bool(validation.get("valid", False) and any(f["diff"] for f in redacted_files))
        record = {
            "proposal_id": proposal_id,
            "proposal_hash": proposal_hash,
            "base_sha": base_sha,
            "branch": branch_name,
            "summary": clean_summary,
            "host": host,
            "files": redacted_files,
            "yaml_diff": redacted_diff,
            "validation": validation,
            "live_plan_available": live_plan_available,
            "plan_hash": plan_hash,
            "plan_file": plan_file_str,
            "plan_summary": plan_summary,
            "cli_commands": cli_commands,
            "risk_flags": risk_flags,
            "plan_error": plan_error,
            "ready": ready,
        }
        _write_secure_json(self._proposal_path(proposal_id), record)

        return {
            "proposal_id": proposal_id,
            "proposal_hash": proposal_hash,
            "base_sha": base_sha,
            "branch": branch_name,
            "summary": clean_summary,
            "host": host,
            "files": [{"path": f["path"], "action": f["action"]} for f in redacted_files],
            "yaml_diff": redacted_diff,
            "validation": validation,
            "live_plan_available": live_plan_available,
            "plan_hash": plan_hash,
            "plan_file": plan_file_str,
            "plan_summary": plan_summary,
            "cli_commands": cli_commands,
            "risk_flags": risk_flags,
            "plan_error": plan_error,
            "ready": ready,
        }

    def carve_open_pr(
        self,
        proposal_id: str,
        proposal_hash: str,
        approved: bool = False,
    ) -> dict[str, Any]:
        """Commit an approved proposal's allowlisted YAML files and open a PR."""
        if not approved:
            raise PlanIntegrityError(
                "Refusing to open a PR via MCP without approved=True. "
                "Review the proposed diff with a human operator first."
            )

        prop_path = self._proposal_path(proposal_id)
        if not prop_path.exists():
            raise PlanIntegrityError(f"Proposal {proposal_id!r} was not found.")

        try:
            record = json.loads(prop_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PlanIntegrityError(f"Proposal {proposal_id!r} is malformed.") from exc

        files = record.get("files", [])
        files_diff = {f["path"]: f.get("diff", "") for f in files}
        recomputed = self._compute_proposal_hash(
            base_sha=str(record.get("base_sha", "")),
            host=str(record.get("host", "")),
            summary=str(record.get("summary", "")),
            branch=str(record.get("branch", "")),
            files_diff=files_diff,
            plan_hash=record.get("plan_hash"),
        )
        persisted_hash = str(record.get("proposal_hash", ""))
        if not (
            isinstance(proposal_hash, str)
            and hmac.compare_digest(recomputed, persisted_hash)
            and hmac.compare_digest(recomputed, proposal_hash)
        ):
            raise PlanIntegrityError(
                "proposal_hash mismatch: proposal content does not match the approved hash."
            )

        if not record.get("validation", {}).get("valid") or not record.get("ready"):
            raise PlanIntegrityError(
                "Refusing to open a PR for a proposal that failed validation or has no changes."
            )

        branch = _validate_branch_name(str(record["branch"]))
        base_sha = _validate_commit_sha(str(record["base_sha"]), label="base_sha")
        summary = str(record["summary"])
        host = _validate_hostname(str(record["host"]))

        validated_files: list[dict[str, Any]] = []
        for entry in files:
            rel_path = _validate_repo_rel_path(str(entry["path"]), self.config.allowed_globs)
            validated_files.append({**entry, "path": rel_path})

        if not self._has_origin_remote():
            raise ConfigError(
                f"Repository {self.config.repo_dir} has no 'origin' remote configured."
            )
        origin_url = self._run_git(["remote", "get-url", "origin"]).stdout.strip()

        with tempfile.TemporaryDirectory(prefix="carve-pr-") as tmp:
            clone_dir = Path(tmp) / "repo"
            self._run_git(
                ["clone", "--no-checkout", str(self.config.repo_dir), str(clone_dir)]
            )
            self._run_git(["remote", "set-url", "origin", origin_url], cwd=clone_dir)
            self._run_git(["checkout", "-b", branch, base_sha], cwd=clone_dir)

            touched_paths: list[str] = []
            for entry in validated_files:
                rel_path = entry["path"]
                target = _ensure_no_symlink_escape(clone_dir, rel_path)
                if entry["action"] == "delete" or entry["content"] is None:
                    if target.exists():
                        target.unlink()
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    _ensure_no_symlink_escape(clone_dir, rel_path)
                    target.write_text(str(entry["content"]), encoding="utf-8")
                touched_paths.append(rel_path)

            self._run_git(["add", "-A", "--", *touched_paths], cwd=clone_dir)
            staged = [
                p.strip()
                for p in self._run_git(
                    ["diff", "--cached", "--name-only"], cwd=clone_dir
                ).stdout.splitlines()
                if p.strip()
            ]
            if not staged:
                raise PlanIntegrityError("No effective Git changes were staged for this proposal.")
            for staged_path in staged:
                _validate_repo_rel_path(staged_path, self.config.allowed_globs)

            self._run_git(
                [
                    "-c",
                    f"user.name={self.config.git_author_name}",
                    "-c",
                    f"user.email={self.config.git_author_email}",
                    "commit",
                    "-m",
                    summary,
                ],
                cwd=clone_dir,
            )
            self._run_git(["push", "origin", f"HEAD:refs/heads/{branch}"], cwd=clone_dir)

        staged_md = ", ".join(f"`{p}`" for p in staged)
        body_lines = [
            "## Summary",
            summary,
            "",
            f"- **Host:** `{host}`",
            f"- **Proposal ID:** `{proposal_id}`",
            f"- **Proposal Hash:** `{proposal_hash}`",
            f"- **Base SHA:** `{base_sha}`",
            f"- **Files:** {staged_md}",
        ]
        if record.get("plan_hash"):
            body_lines.append(f"- **Plan Hash:** `{record['plan_hash']}`")
        if record.get("plan_summary"):
            body_lines.append(
                f"- **Plan Summary:** `{json.dumps(record['plan_summary'])}`"
            )

        pr_info = self.git_provider.open_pr(
            branch=branch,
            base=self.config.base_branch,
            title=summary,
            body="\n".join(body_lines),
        )
        record["pr"] = pr_info
        _write_secure_json(prop_path, record)

        return redact_structure(
            {
                "proposal_id": proposal_id,
                "proposal_hash": proposal_hash,
                "branch": branch,
                "pr_number": pr_info["pr_number"],
                "pr_url": pr_info["pr_url"],
                "head_sha": pr_info["head_sha"],
            }
        )

    def carve_pr_status(self, pr_number: int) -> dict[str, Any]:
        """Read-only: inspect PR mergeability and CI check status."""
        _validate_pr_number(pr_number)
        return redact_structure(self.git_provider.get_pr_status(pr_number))

    def carve_deploy(
        self,
        host: str,
        commit_sha: str,
        dry_run: bool = True,
        approved: bool = False,
    ) -> dict[str, Any]:
        """Trigger a deployment on the dedicated deploy server for an allowlisted host."""
        _validate_hostname(host, self.config.allowed_hosts, require_allowlist=True)
        _validate_commit_sha(commit_sha)
        if not dry_run and not approved:
            raise PlanIntegrityError(
                "Refusing to run non-dry-run deploy via MCP without approved=True."
            )
        result = self.deploy_trigger.trigger(host=host, commit_sha=commit_sha, dry_run=dry_run)
        return redact_structure(result)

    def carve_merge_and_deploy(
        self,
        pr_number: int,
        host: str,
        expected_head_sha: str,
        dry_run: bool = True,
        approved: bool = False,
        merge_method: str | None = None,
    ) -> dict[str, Any]:
        """Verify PR head SHA and passing CI, then optionally merge and deploy."""
        _validate_pr_number(pr_number)
        _validate_hostname(host, self.config.allowed_hosts, require_allowlist=True)
        _validate_commit_sha(expected_head_sha, label="expected_head_sha")
        method = merge_method or self.config.merge_method
        if method not in _VALID_MERGE_METHODS:
            raise ConfigError(
                f"merge_method must be one of {sorted(_VALID_MERGE_METHODS)}, got: {method!r}"
            )
        if not dry_run and not approved:
            raise PlanIntegrityError(
                "Refusing to merge and deploy via MCP without approved=True."
            )

        status = self.git_provider.get_pr_status(pr_number)
        if status.get("state") != "open" or status.get("merged"):
            raise PlanIntegrityError(
                f"PR #{pr_number} is not open and unmerged (state={status.get('state')!r}, "
                f"merged={status.get('merged')!r})."
            )

        actual_sha = str(status.get("head_sha", ""))
        if not actual_sha or not hmac.compare_digest(actual_sha, expected_head_sha):
            raise PlanIntegrityError(
                f"PR #{pr_number} head SHA mismatch: expected {expected_head_sha}, "
                f"got {actual_sha}."
            )

        if status.get("mergeable") is False:
            raise PlanIntegrityError(
                f"PR #{pr_number} is not mergeable (mergeable_state="
                f"{status.get('mergeable_state')!r})."
            )

        checks_status = str(status.get("checks_status", "none"))
        if checks_status != "success":
            raise PlanIntegrityError(
                f"PR #{pr_number} CI checks are not green (checks_status={checks_status!r}). "
                "At least one passing CI check is required before merging."
            )

        if dry_run:
            return redact_structure(
                {
                    "merged": False,
                    "would_merge": True,
                    "pr_number": pr_number,
                    "pr_url": status.get("pr_url", ""),
                    "head_sha": expected_head_sha,
                    "checks_status": checks_status,
                    "host": host,
                    "mode": "dry-run",
                }
            )

        merge_res = self.git_provider.merge_pr(
            pr_number=pr_number,
            expected_head_sha=expected_head_sha,
            merge_method=method,
        )
        if not merge_res.get("merged"):
            raise PlanIntegrityError(
                f"PR #{pr_number} merge failed: {merge_res.get('message', 'unknown error')}"
            )

        merge_commit_sha = _validate_commit_sha(
            str(merge_res.get("merge_commit_sha", "")), label="merge_commit_sha"
        )
        deploy_result = self.deploy_trigger.trigger(
            host=host, commit_sha=merge_commit_sha, dry_run=False
        )
        return redact_structure(
            {
                "merged": True,
                "merge_commit_sha": merge_commit_sha,
                "pr_number": pr_number,
                "pr_url": status.get("pr_url", ""),
                "host": host,
                "deploy_result": deploy_result,
            }
        )
