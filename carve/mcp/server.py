"""MCP server exposing CARVE read-only workflows, plan-gated apply, and optional GitOps.

Read-only tools (never modify a device):
  - carve_sections: list supported sections, tiers, and DAG dependencies
  - carve_schema: export Draft 2020-12 JSON Schema for section(s)
  - carve_validate: offline YAML schema + cross-reference validation
  - carve_plan: compute exact CLI diff, risk flags, and plan_hash
  - carve_verify: read-only drift check against live state
  - carve_import: brownfield export of live device config to YAML

Gated mutating tool:
  - carve_apply: requires an explicit reviewed plan_file (verified
    against plan_hash) and approved=True for any non-dry-run execution.
    CARVE never accepts free-form CLI from an AI agent.

Optional GitOps tools (registered only when ``gitops`` is configured):
  - carve_propose_change: stage allowlisted YAML edits, validate, and plan
  - carve_open_pr: commit approved proposal to a branch and open a PR
  - carve_pr_status: read-only PR mergeability and CI check status
  - carve_deploy: trigger an allowlisted host deploy via the deploy server
  - carve_merge_and_deploy: verify CI + SHA, preview or merge and deploy
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from carve.core.engine import Engine
from carve.core.errors import CarveError, PlanIntegrityError
from carve.core.models import DeviceConfig
from carve.core.secrets import redact_structure
from carve.mcp.gitops import (
    CarveGitOpsToolkit,
    DeployTrigger,
    GitHostProvider,
    GitOpsConfig,
)
from carve.transport.session import SessionProtocol

SessionFactory = Callable[[DeviceConfig], SessionProtocol]


class CarveMcpToolkit:
    """Framework-independent CARVE tool suite backed by Engine."""

    def __init__(
        self,
        config_dir: Path | str = ".",
        session_factory: SessionFactory | None = None,
    ) -> None:
        self.config_dir = Path(config_dir)
        self.session_factory = session_factory

    def _engine(self) -> Engine:
        return Engine(self.config_dir, session_factory=self.session_factory)

    def carve_sections(
        self, platform: str = "cisco_asa", tier: int | None = None
    ) -> list[dict[str, Any]]:
        """List registered CARVE sections, tiers, and DAG dependencies."""
        engine = self._engine()
        return [
            s.model_dump(mode="json")
            for s in engine.list_sections(platform=platform, tier=tier)
        ]

    def carve_schema(
        self, section: str | None = None, platform: str = "cisco_asa"
    ) -> dict[str, Any]:
        """Return Draft 2020-12 JSON Schema for one section or all sections."""
        engine = self._engine()
        schemas = engine.schemas(platform=platform, section=section)
        return schemas[section] if section else schemas

    def carve_validate(
        self,
        env: str | None = None,
        host: str | None = None,
        sections: list[str] | None = None,
        confirm_removals: dict[str, list[str]] | list[str] | None = None,
    ) -> dict[str, Any]:
        """Run offline schema, cross-reference, and guarded-removal validation."""
        engine = self._engine()
        report = engine.validate(
            env=env, host=host, sections=sections, confirm=confirm_removals
        )
        return redact_structure(report.model_dump(mode="json"), engine.secret_values())

    def carve_plan(
        self,
        env: str | None = None,
        host: str | None = None,
        sections: list[str] | None = None,
        confirm_removals: dict[str, list[str]] | list[str] | None = None,
    ) -> dict[str, Any] | list[dict[str, Any]]:
        """Read-only: compute exact CLI diff, risk flags, and deterministic plan_hash."""
        engine = self._engine()
        plans = engine.plan(
            env=env, host=host, sections=sections, confirm=confirm_removals
        )
        payload = [
            redact_structure(p.model_dump(mode="json"), engine.secret_values()) for p in plans
        ]
        return payload[0] if len(payload) == 1 else payload

    def carve_verify(
        self,
        env: str | None = None,
        host: str | None = None,
        sections: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Read-only: re-read live state and report any drift."""
        engine = self._engine()
        results = engine.verify(env=env, host=host, sections=sections)
        return [
            redact_structure(r.model_dump(mode="json"), engine.secret_values()) for r in results
        ]

    def carve_import(
        self,
        out_dir: str = "imported",
        env: str | None = None,
        host: str | None = None,
        sections: list[str] | None = None,
        split: bool = False,
    ) -> dict[str, Any] | list[dict[str, Any]]:
        """Read-only on device: export live configuration into schema-valid YAML."""
        engine = self._engine()
        results = engine.import_hosts(
            out_dir=out_dir, env=env, host=host, sections=sections, split=split
        )
        payload = [
            redact_structure(r.model_dump(mode="json"), engine.secret_values()) for r in results
        ]
        return payload[0] if len(payload) == 1 else payload

    def carve_apply(
        self,
        plan_file: str,
        host: str | None = None,
        approved: bool = False,
        dry_run: bool = True,
        snapshot: bool = True,
        write_memory: bool = True,
        on_error: str | None = None,
        confirm_timeout: str | None = None,
        reload_fallback: bool | None = None,
        transactional_commit: str | None = None,
    ) -> list[dict[str, Any]]:
        """Apply a previously reviewed plan file (gated by explicit approval)."""
        if not plan_file:
            raise PlanIntegrityError(
                "MCP carve_apply always requires an explicit reviewed plan_file."
            )
        if not dry_run and not approved:
            raise PlanIntegrityError(
                "Refusing to run non-dry-run apply via MCP without approved=True. "
                "Review the plan JSON with a human operator first."
            )
        engine = self._engine()
        results = engine.apply(
            host=host,
            dry_run=dry_run,
            plan_file=plan_file,
            snapshot=snapshot,
            write_memory=write_memory,
            on_error=on_error,  # type: ignore[arg-type]
            confirm_timeout=confirm_timeout,
            reload_fallback=reload_fallback,
            transactional_commit=transactional_commit,
        )
        return [
            redact_structure(r.model_dump(mode="json"), engine.secret_values()) for r in results
        ]

    def carve_deployments(
        self,
        host: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Read-only: list recent local deployment history records."""
        engine = self._engine()
        records = engine.list_deployments(host=host, limit=limit)
        return [
            redact_structure(r.model_dump(mode="json"), engine.secret_values()) for r in records
        ]

    def carve_confirm(
        self,
        deployment_id: str | None = None,
        host: str | None = None,
        write_memory: bool = True,
    ) -> dict[str, Any]:
        """Confirm a pending commit-confirmed deployment and save startup-config."""
        engine = self._engine()
        res = engine.confirm(
            deployment_id=deployment_id,
            host=host,
            write_memory=write_memory,
        )
        return redact_structure(res.model_dump(mode="json"), engine.secret_values())

    def carve_rollback(
        self,
        deployment_id: str,
        approved: bool = False,
        dry_run: bool = True,
        write_memory: bool = True,
    ) -> dict[str, Any]:
        """Plan or execute a reverse-delta rollback for a past deployment."""
        if not dry_run and not approved:
            raise PlanIntegrityError(
                "Refusing to execute non-dry-run rollback via MCP without approved=True. "
                "Review the rollback plan first with dry_run=True."
            )
        engine = self._engine()
        record, reverse_plan, rb = engine.rollback(
            deployment_id,
            dry_run=dry_run,
            write_memory=write_memory,
        )
        return redact_structure(
            {
                "deployment_id": record.id,
                "host": record.host,
                "dry_run": dry_run,
                "plan": reverse_plan.model_dump(mode="json"),
                "rollback": rb.model_dump(mode="json"),
            },
            engine.secret_values(),
        )


def create_mcp_server(
    config_dir: Path | str = ".",
    session_factory: SessionFactory | None = None,
    gitops: GitOpsConfig | None = None,
    git_provider: GitHostProvider | None = None,
    deploy_trigger: DeployTrigger | None = None,
) -> Any:
    """Create a FastMCP server exposing the CARVE tool suite."""
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise CarveError(
            "MCP server support requires the optional 'mcp' dependency. "
            "Install it with: pip install 'carve[mcp]'"
        ) from exc

    toolkit = CarveMcpToolkit(config_dir=config_dir, session_factory=session_factory)
    mcp = FastMCP("CARVE")

    mcp.tool()(toolkit.carve_sections)
    mcp.tool()(toolkit.carve_schema)
    mcp.tool()(toolkit.carve_validate)
    mcp.tool()(toolkit.carve_plan)
    mcp.tool()(toolkit.carve_verify)
    mcp.tool()(toolkit.carve_import)
    mcp.tool()(toolkit.carve_apply)
    mcp.tool()(toolkit.carve_deployments)
    mcp.tool()(toolkit.carve_confirm)
    mcp.tool()(toolkit.carve_rollback)

    if gitops is not None:
        gitops_toolkit = CarveGitOpsToolkit(
            config=gitops,
            session_factory=session_factory,
            git_provider=git_provider,
            deploy_trigger=deploy_trigger,
        )
        mcp.tool()(gitops_toolkit.carve_propose_change)
        mcp.tool()(gitops_toolkit.carve_open_pr)
        mcp.tool()(gitops_toolkit.carve_pr_status)
        mcp.tool()(gitops_toolkit.carve_deploy)
        mcp.tool()(gitops_toolkit.carve_merge_and_deploy)

    return mcp
