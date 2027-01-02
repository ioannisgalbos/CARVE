"""Core data models: plans, changes, risk flags, results and device metadata.

The models follow the ``v1.0.0`` README contract (sections 3.2/3.3) and add the
fields Milestone 1 needs for approved-plan verification (``plan_hash``),
two-phase apply results and post-deploy verification.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from carve import __version__

Phase = Literal["forward", "reverse"]
REDACTED = "********"


class ChangeAction(StrEnum):
    ADD = "add"
    UPDATE = "update"
    DELETE = "delete"
    REORDER = "reorder"
    NOOP = "noop"


class RiskSeverity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_SEVERITY_RANK = {
    RiskSeverity.LOW: 0,
    RiskSeverity.MEDIUM: 1,
    RiskSeverity.HIGH: 2,
    RiskSeverity.CRITICAL: 3,
}


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RiskFlag(_Strict):
    code: str  # e.g. "MGMT_ACCESS", "REMOVAL", "ACL_REORDER", "REQUIRES_RELOAD"
    severity: RiskSeverity
    message: str
    section: str
    commands: list[str] = Field(default_factory=list)


class Change(_Strict):
    action: ChangeAction
    section: str
    target: str  # identity of the affected item, e.g. "object network WEB-01"
    commands: list[str] = Field(default_factory=list)  # exact CLI to send, secrets masked
    before: list[str] = Field(default_factory=list)  # current CLI on the device
    after: list[str] = Field(default_factory=list)  # desired CLI
    phase: Phase = "forward"
    risks: list[RiskFlag] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _default_phase(self) -> Change:
        if self.action == ChangeAction.DELETE and "phase" not in self.model_fields_set:
            self.phase = "reverse"
        return self


class SectionPlan(_Strict):
    section: str
    tier: Literal[0, 1, 2] = 1
    order: int = 0  # position in the execution sequence
    phase: Phase = "forward"
    changes: list[Change] = Field(default_factory=list)

    def commands(self) -> list[str]:
        return [cmd for change in self.changes for cmd in change.commands]

    @property
    def has_changes(self) -> bool:
        return any(c.action != ChangeAction.NOOP for c in self.changes)


class PlanSummary(_Strict):
    add: int = 0
    update: int = 0
    delete: int = 0
    reorder: int = 0
    risks: int = 0


def canonical_json(data: Any) -> str:
    """Deterministic JSON: sorted keys, compact separators, UTF-8 preserved."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class Plan(_Strict):
    carve_version: str = __version__
    platform: str = "cisco_asa"
    host: str
    environment: str | None = None
    asa_version: str | None = None
    sections: list[SectionPlan] = Field(default_factory=list)  # in execution order
    summary: PlanSummary = Field(default_factory=PlanSummary)
    risks: list[RiskFlag] = Field(default_factory=list)
    requires_approval: bool = False
    plan_hash: str | None = None
    meta: dict[str, Any] = Field(default_factory=dict)  # run metadata, excluded from hash

    def all_risks(self) -> list[RiskFlag]:
        risks = list(self.risks)
        seen = {canonical_json(r.model_dump(mode="json")) for r in risks}
        for section in self.sections:
            for change in section.changes:
                for risk in change.risks:
                    key = canonical_json(risk.model_dump(mode="json"))
                    if key not in seen:
                        seen.add(key)
                        risks.append(risk)
        return risks

    def compute_summary(self) -> PlanSummary:
        summary = PlanSummary()
        for section in self.sections:
            for change in section.changes:
                if change.action == ChangeAction.ADD:
                    summary.add += 1
                elif change.action == ChangeAction.UPDATE:
                    summary.update += 1
                elif change.action == ChangeAction.DELETE:
                    summary.delete += 1
                elif change.action == ChangeAction.REORDER:
                    summary.reorder += 1
        summary.risks = len(self.all_risks())
        return summary

    def hash_payload(self) -> dict[str, Any]:
        """Comparable plan content: everything except ``plan_hash`` and ``meta``."""
        return self.model_dump(mode="json", exclude={"plan_hash", "meta"})

    def compute_hash(self) -> str:
        digest = hashlib.sha256(canonical_json(self.hash_payload()).encode("utf-8"))
        return "sha256:" + digest.hexdigest()

    def seal(self) -> Plan:
        """Recompute aggregated risks, summary and ``plan_hash`` in place."""
        self.risks = self.all_risks()
        self.summary = self.compute_summary()
        self.requires_approval = self.requires_approval or any(
            _SEVERITY_RANK[r.severity] >= _SEVERITY_RANK[RiskSeverity.HIGH] for r in self.risks
        )
        self.plan_hash = self.compute_hash()
        return self

    def verify_hash(self) -> bool:
        return self.plan_hash is not None and self.plan_hash == self.compute_hash()

    @property
    def is_empty(self) -> bool:
        return not any(s.has_changes for s in self.sections)

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(
            self.model_dump(mode="json"), sort_keys=True, indent=indent, ensure_ascii=False
        )

    @classmethod
    def from_json(cls, text: str) -> Plan:
        return cls.model_validate(json.loads(text))


class SectionApplyResult(_Strict):
    section: str
    phase: Phase
    success: bool = True
    commands_sent: list[str] = Field(default_factory=list)
    output: str = ""
    error: str | None = None


class RollbackResult(_Strict):
    attempted: bool = False
    success: bool = False
    verified: bool | None = None
    plan_hash: str | None = None
    sections: list[SectionApplyResult] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    remaining_drift: list[str] = Field(default_factory=list)
    saved: bool | None = None


class ConfirmResult(_Strict):
    deployment_id: str
    host: str
    confirmed: bool = True
    saved: bool = False
    reload_cancelled: bool = False
    watcher_stopped: bool = False
    confirmed_at: str | None = None
    errors: list[str] = Field(default_factory=list)


class DeploymentRecord(_Strict):
    id: str
    timestamp: str
    host: str
    environment: str | None = None
    platform: str = "cisco_asa"
    status: Literal[
        "succeeded",
        "pending_confirm",
        "confirming",
        "confirmed",
        "reverting",
        "reverted",
        "rolled_back",
        "failed",
        "rollback_failed",
    ] = "succeeded"
    on_error: Literal["stop-and-rollback", "stop", "continue"] = "stop-and-rollback"
    plan_hash: str | None = None
    snapshot: str | None = None
    touched_sections: list[str] = Field(default_factory=list)
    delta_summary: PlanSummary = Field(default_factory=PlanSummary)
    commands_sent: list[str] = Field(default_factory=list)
    pre_state: dict[str, Any] = Field(default_factory=dict)
    post_desired: dict[str, Any] = Field(default_factory=dict)
    transactional_commit: dict[str, Any] = Field(default_factory=dict)
    confirm_timeout_s: int | None = None
    confirm_deadline: str | None = None
    confirmed_at: str | None = None
    rolled_back_at: str | None = None
    reload_fallback_armed: bool = False
    watcher_pid: int | None = None
    rollback: RollbackResult | None = None
    errors: list[str] = Field(default_factory=list)


class ApplyResult(_Strict):
    host: str
    success: bool = True
    dry_run: bool = False
    plan_hash: str | None = None
    deployment_id: str | None = None
    on_error: Literal["stop-and-rollback", "stop", "continue"] = "stop-and-rollback"
    snapshot: str | None = None
    sections: list[SectionApplyResult] = Field(default_factory=list)
    connectivity_ok: bool | None = None
    transactional_commit_used: list[str] = Field(default_factory=list)
    verified: bool | None = None
    saved: bool | None = None
    rollback: RollbackResult | None = None
    confirm_pending: bool = False
    confirm_deadline: str | None = None
    reload_fallback_armed: bool = False
    errors: list[str] = Field(default_factory=list)
    restore_hint: str | None = None
    meta: dict[str, Any] = Field(default_factory=dict)


class SectionVerifyResult(_Strict):
    section: str
    in_sync: bool = True
    drift: list[Change] = Field(default_factory=list)
    message: str | None = None


class VerifyResult(_Strict):
    host: str
    in_sync: bool = True
    sections: list[SectionVerifyResult] = Field(default_factory=list)
    meta: dict[str, Any] = Field(default_factory=dict)

    def finalize(self) -> VerifyResult:
        self.in_sync = all(s.in_sync for s in self.sections)
        return self


class ValidationIssue(_Strict):
    section: str
    message: str
    severity: Literal["error", "warning"] = "error"
    path: str | None = None
    host: str | None = None


class ValidationReport(_Strict):
    valid: bool = True
    hosts: list[str] = Field(default_factory=list)
    issues: list[ValidationIssue] = Field(default_factory=list)

    def finalize(self) -> ValidationReport:
        self.valid = not any(i.severity == "error" for i in self.issues)
        return self


class DeviceMetadata(_Strict):
    hostname: str
    ip: str | None = None
    environment: str | None = None
    platform: str = "cisco_asa"
    asa_version: str | None = None
    groups: list[str] = Field(default_factory=list)
    port: int = Field(default=22, ge=1, le=65535)
    username: str | None = None
    password: str | None = None
    enable_password: str | None = None
    context: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _flatten_connection(cls, data: Any) -> Any:
        """Accept the README device-file shape with a nested ``connection:`` block."""
        if not isinstance(data, dict):
            return data
        data = dict(data)
        conn = data.pop("connection", None)
        if isinstance(conn, dict):
            if "host" in conn and "ip" not in data:
                data["ip"] = conn["host"]
            for key in ("port", "username", "password", "enable_password", "context"):
                if key in conn and key not in data:
                    data[key] = conn[key]
        if "env" in data and "environment" not in data:
            data["environment"] = data.pop("env")
        if "management_ip" in data and "ip" not in data:
            data["ip"] = data.pop("management_ip")
        if isinstance(data.get("groups"), str):
            data["groups"] = [data["groups"]]
        return data


class DeviceConfig(_Strict):
    metadata: DeviceMetadata
    sections: dict[str, Any] = Field(default_factory=dict)  # section -> desired state
    settings: dict[str, Any] = Field(default_factory=dict)  # device-level non-section keys
    sources: list[str] = Field(default_factory=list)  # contributing files, in merge order

    @property
    def hostname(self) -> str:
        return self.metadata.hostname


def utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()

# ------------------------------------------------------------- brownfield import
def secret_placeholder(
    host: str, section: str, field: str, index: int | None = None
) -> str:
    """Build a deterministic ``{{ secret:... }}`` placeholder for an imported secret."""
    parts = [host or "device", section, field]
    if index is not None:
        parts.append(str(index))
    token = "_".join(
        "".join(ch if ch.isalnum() else "_" for ch in p).strip("_").upper()
        for p in parts
        if p
    )
    return "{{ secret:" + token + " }}"


def secret_env_var(placeholder: str) -> str:
    """Convert ``{{ secret:FOO_BAR }}`` to ``CARVE_SECRET_FOO_BAR``."""
    inner = placeholder.strip().removeprefix("{{").removesuffix("}}").strip()
    if inner.startswith("secret:"):
        inner = inner.split(":", 1)[1].strip()
    clean = "".join(ch if ch.isalnum() else "_" for ch in inner).strip("_").upper()
    return f"CARVE_SECRET_{clean}"


class ImportedSecret(_Strict):
    section: str
    path: str
    placeholder: str
    env_var: str
    reason: str = "Secret masked on live device; populate in secret backend before apply"


class SectionImportResult(_Strict):
    section: str
    tier: Literal[0, 1, 2]
    imported: bool = False
    item_count: int = 0
    file: str | None = None
    secrets: list[ImportedSecret] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class ImportSummary(_Strict):
    sections_scanned: int = 0
    sections_imported: int = 0
    sections_empty: int = 0
    secrets_detected: int = 0
    warnings: int = 0


class ImportResult(_Strict):
    schema_version: str = "1.0"
    host: str
    platform: str
    out_dir: str
    device_file: str | None = None
    secrets_file: str | None = None
    sections: list[SectionImportResult] = Field(default_factory=list)
    secrets: list[ImportedSecret] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    summary: ImportSummary = Field(default_factory=ImportSummary)


class SectionInfo(_Strict):
    name: str
    platform: str
    tier: Literal[0, 1, 2]
    depends_on: list[str] = Field(default_factory=list)
    description: str = ""
