"""Safe deployment settings, duration parsing, local deployment history and confirm watcher.

Implements:
- DeploymentSettings and TransactionalCommitSettings (validated from carve.yaml
  or device YAML deployment: blocks and CLI overrides).
- Duration parsing (e.g. 10m, 90s, 1h30m).
- DeploymentStore for atomic local deployment history under .carve/deployments/.
- ASA show running-config asp parsing for transactional commit.
- Detached commit-confirmed watcher process spawning (survives loss of the caller session).
"""

from __future__ import annotations

import json
import os
import re
import secrets
import signal
import subprocess
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from carve.core.errors import CarveError, ConfigError
from carve.core.models import DeploymentRecord

OnErrorPolicy = Literal["stop-and-rollback", "stop", "continue"]
TransactionalCommitMode = Literal["off", "deploy", "persistent"]

_DURATION_TOKEN_RE = re.compile(r"(\d+)\s*([smhd])", re.IGNORECASE)
_DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}

MIN_CONFIRM_TIMEOUT_S = 5
MAX_CONFIRM_TIMEOUT_S = 86400  # 24 hours


def parse_duration(value: str | int | float | None) -> int | None:
    """Parse a duration like 10m, 90s, 1h30m or integer seconds."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ConfigError("confirm_timeout must be a duration string (e.g. '10m') or seconds")
    if isinstance(value, (int, float)):
        secs = int(value)
    elif isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        if raw.isdigit():
            secs = int(raw)
        else:
            pos = 0
            secs = 0
            for m in _DURATION_TOKEN_RE.finditer(raw):
                if m.start() != pos and raw[pos : m.start()].strip():
                    raise ConfigError(
                        f"Invalid duration {value!r}; use forms like '10m', '300s', '1h30m'"
                    )
                secs += int(m.group(1)) * _DURATION_UNITS[m.group(2).lower()]
                pos = m.end()
            if pos == 0 or raw[pos:].strip():
                raise ConfigError(
                    f"Invalid duration {value!r}; use forms like '10m', '300s', '1h30m'"
                )
    else:
        raise ConfigError(f"Invalid duration {value!r}")

    if secs < MIN_CONFIRM_TIMEOUT_S or secs > MAX_CONFIRM_TIMEOUT_S:
        raise ConfigError(
            f"confirm_timeout must be between {MIN_CONFIRM_TIMEOUT_S}s and "
            f"{MAX_CONFIRM_TIMEOUT_S}s (got {secs}s)"
        )
    return secs


def format_duration(seconds: int) -> str:
    """Render seconds into a compact human-readable duration."""
    if seconds % 3600 == 0 and seconds >= 3600:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0 and seconds >= 60:
        return f"{seconds // 60}m"
    if seconds >= 60:
        return f"{seconds // 60}m{seconds % 60}s"
    return f"{seconds}s"


class TransactionalCommitSettings(BaseModel):
    """Controls ASA 'asp rule-engine transactional-commit access-group|nat'.

    Supported since Cisco ASA 9.1(5). Opt-in because DISA STIG guidance flags
    transactional-commit if enabled without explicit review.
    """

    model_config = ConfigDict(extra="forbid")

    mode: TransactionalCommitMode = "off"
    access_group: bool = True
    nat: bool = True

    def active_targets(self) -> list[str]:
        if self.mode == "off":
            return []
        targets: list[str] = []
        if self.access_group:
            targets.append("access-group")
        if self.nat:
            targets.append("nat")
        return targets


class DeploymentSettings(BaseModel):
    """Per-repository or per-device safe deployment settings."""

    model_config = ConfigDict(extra="forbid")

    on_error: OnErrorPolicy = "stop-and-rollback"
    transactional_commit: TransactionalCommitSettings = Field(
        default_factory=TransactionalCommitSettings
    )
    confirm_timeout: str | int | None = None
    confirm_reload_fallback: bool = False
    connectivity_check: bool = True
    history_dir: str = ".carve/deployments"
    history_keep: int = Field(default=50, ge=1, le=5000)

    @field_validator("transactional_commit", mode="before")
    @classmethod
    def _coerce_tx(cls, value: Any) -> Any:
        if value is None:
            return TransactionalCommitSettings()
        if isinstance(value, bool):
            return {"mode": "deploy" if value else "off"}
        if isinstance(value, str):
            return {"mode": value}
        return value

    @field_validator("confirm_timeout", mode="after")
    @classmethod
    def _validate_timeout(cls, value: str | int | None) -> str | int | None:
        if value is not None:
            parse_duration(value)
        return value

    def confirm_timeout_seconds(self) -> int | None:
        return parse_duration(self.confirm_timeout)


def resolve_deployment_settings(
    repo_settings: Mapping[str, Any] | None = None,
    device_settings: Mapping[str, Any] | None = None,
    *,
    on_error: OnErrorPolicy | None = None,
    confirm_timeout: str | int | None = None,
    reload_fallback: bool | None = None,
    transactional_commit: str | bool | Mapping[str, Any] | None = None,
    connectivity_check: bool | None = None,
    history_dir: str | Path | None = None,
) -> DeploymentSettings:
    """Merge repo defaults, device overrides and CLI overrides into DeploymentSettings."""
    merged: dict[str, Any] = {}
    for source in (repo_settings, device_settings):
        if not isinstance(source, Mapping):
            continue
        dep = source.get("deployment")
        if isinstance(dep, Mapping):
            for k, v in dep.items():
                if (
                    k == "transactional_commit"
                    and isinstance(merged.get(k), dict)
                    and isinstance(v, Mapping)
                ):
                    merged[k] = {**merged[k], **dict(v)}
                else:
                    merged[k] = v

    if on_error is not None:
        merged["on_error"] = on_error
    if confirm_timeout is not None:
        merged["confirm_timeout"] = confirm_timeout
    if reload_fallback is not None:
        merged["confirm_reload_fallback"] = reload_fallback
    if transactional_commit is not None:
        if isinstance(transactional_commit, Mapping):
            base_tx = merged.get("transactional_commit")
            if isinstance(base_tx, Mapping):
                merged["transactional_commit"] = {**dict(base_tx), **dict(transactional_commit)}
            else:
                merged["transactional_commit"] = dict(transactional_commit)
        else:
            merged["transactional_commit"] = transactional_commit
    if connectivity_check is not None:
        merged["connectivity_check"] = connectivity_check
    if history_dir is not None:
        merged["history_dir"] = str(history_dir)

    try:
        return DeploymentSettings.model_validate(merged)
    except Exception as exc:  # noqa: BLE001
        raise ConfigError(f"Invalid deployment settings: {exc}") from exc


def parse_asp_transactional_commit(output: str) -> dict[str, bool]:
    """Parse 'show running-config asp' / 'show running-config all asp' output."""
    state = {"access-group": False, "nat": False}
    for raw_line in (output or "").splitlines():
        line = raw_line.strip()
        if line == "asp rule-engine transactional-commit access-group":
            state["access-group"] = True
        elif line == "no asp rule-engine transactional-commit access-group":
            state["access-group"] = False
        elif line == "asp rule-engine transactional-commit nat":
            state["nat"] = True
        elif line == "no asp rule-engine transactional-commit nat":
            state["nat"] = False
    return state


def generate_deployment_id(when: datetime | None = None) -> str:
    """Return a sortable, unique deployment identifier (e.g. dep-20270102T123000Z-a1b2c3)."""
    ts = (when or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")
    return f"dep-{ts}-{secrets.token_hex(3)}"


class DeploymentStore:
    """Atomic local JSON store for deployment history and commit-confirmed state."""

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)

    def _path(self, deployment_id: str) -> Path:
        safe = deployment_id.strip()
        if not safe or "/" in safe or "\\" in safe or ".." in safe:
            raise CarveError(f"Invalid deployment id: {deployment_id!r}")
        return self.directory / f"{safe}.json"

    def save(self, record: DeploymentRecord) -> Path:
        self.directory.mkdir(parents=True, exist_ok=True)
        target = self._path(record.id)
        tmp = target.with_suffix(f".json.tmp.{os.getpid()}")
        payload = json.dumps(
            record.model_dump(mode="json"), sort_keys=True, indent=2, ensure_ascii=False
        )
        tmp.write_text(payload + "\n", encoding="utf-8")
        os.replace(tmp, target)
        return target

    def load(self, deployment_id: str) -> DeploymentRecord:
        path = self._path(deployment_id)
        if not path.is_file():
            raise CarveError(f"Deployment {deployment_id!r} not found in {self.directory}")
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            return DeploymentRecord.model_validate(raw)
        except Exception as exc:  # noqa: BLE001
            raise CarveError(f"Cannot read deployment record {path}: {exc}") from exc

    def list(self, host: str | None = None, limit: int = 20) -> list[DeploymentRecord]:
        if not self.directory.is_dir():
            return []
        records: list[DeploymentRecord] = []
        for path in sorted(self.directory.glob("dep-*.json"), reverse=True):
            try:
                rec = DeploymentRecord.model_validate(json.loads(path.read_text(encoding="utf-8")))
            except Exception:  # noqa: BLE001
                continue
            if host is not None and rec.host != host:
                continue
            records.append(rec)
            if len(records) >= limit:
                break
        return records

    def latest_pending(self, host: str) -> DeploymentRecord | None:
        for rec in self.list(host=host, limit=200):
            if rec.status == "pending_confirm":
                return rec
        return None

    def prune(self, host: str, keep: int = 50) -> int:
        if not self.directory.is_dir() or keep <= 0:
            return 0
        all_for_host = self.list(host=host, limit=10000)
        removed = 0
        for rec in all_for_host[keep:]:
            if rec.status in ("pending_confirm", "reverting", "confirming"):
                continue
            path = self._path(rec.id)
            try:
                path.unlink(missing_ok=True)
                removed += 1
            except OSError:
                pass
        return removed


def stop_watcher_process(pid: int | None) -> bool:
    """Best-effort termination of a detached commit-confirmed watcher process."""
    if not pid or pid <= 0 or pid == os.getpid():
        return False
    try:
        os.kill(pid, signal.SIGTERM)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return False


def spawn_confirm_watcher(
    config_dir: Path,
    deployment_id: str,
    history_dir: Path,
) -> int:
    """Spawn a detached process that reverts deployment_id if unconfirmed at deadline.

    Uses start_new_session=True so the watcher survives loss of the caller's
    terminal or SSH session to the deploy host.
    """
    log_dir = history_dir / "watcher-logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / f"{deployment_id}.log"
    cmd = [
        sys.executable,
        "-m",
        "carve",
        "_confirm-watch",
        "--config-dir",
        str(config_dir),
        "--history-dir",
        str(history_dir),
        "--deployment-id",
        deployment_id,
    ]
    with log_path.open("ab") as log_fh:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=log_fh,
            start_new_session=True,
            close_fds=True,
        )
    return int(proc.pid)


def empty_desired_for_rollback(schema: Mapping[str, Any], post_desired: Any) -> Any:
    """Build an empty desired-state payload for a section that had no pre-deploy config.

    When a section was completely empty before deploy (export_state returned None),
    passing None to plugin.plan would treat the section as unmanaged (no-op).
    Returning an empty list or mapping matching the section's schema lets CARVE's own
    diff engine generate the exact reverse deletes.
    """
    if isinstance(post_desired, list):
        return []
    schema_type = schema.get("type")
    if schema_type == "array":
        return []
    if isinstance(post_desired, Mapping):
        empty: dict[str, Any] = {}
        props = schema.get("properties") if isinstance(schema.get("properties"), Mapping) else {}
        for key, val in post_desired.items():
            if key in ("authoritative", "prune_unmanaged", "ignore_patterns"):
                continue
            prop = props.get(key, {}) if isinstance(props, Mapping) else {}
            ptype = prop.get("type")
            if isinstance(val, list) or ptype == "array":
                empty[key] = []
            elif isinstance(val, bool) or ptype == "boolean":
                empty[key] = False
        if "prune_unmanaged" in props:
            empty["prune_unmanaged"] = True
        return empty
    return {}
