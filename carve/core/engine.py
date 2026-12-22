"""Core lifecycle engine: validate, plan, apply (two-phase) and verify."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import jsonschema
from pydantic import ValidationError

from carve import __version__
from carve.core.config import ConfigRepository
from carve.core.dag import DependencyDAG
from carve.core.errors import CarveError, PlanIntegrityError, SecretError
from carve.core.models import (
    ApplyResult,
    ChangeAction,
    DeviceConfig,
    Plan,
    SectionApplyResult,
    SectionPlan,
    ValidationIssue,
    ValidationReport,
    VerifyResult,
    utc_now_iso,
)
from carve.core.plugin import (
    PlanContext,
    PluginRegistry,
    SectionPlugin,
    ValidationContext,
    default_registry,
)
from carve.core.secrets import contains_secret_ref, redact_structure, resolver_from_settings
from carve.transport.session import NetmikoSession, SessionProtocol

SessionFactory = Callable[[DeviceConfig], SessionProtocol]


def default_session_factory(device: DeviceConfig) -> SessionProtocol:
    meta = device.metadata
    if not meta.ip:
        raise CarveError(f"{meta.hostname}: no management address (ip/connection.host) configured")
    platform_type = "cisco_asa" if meta.platform == "cisco_asa" else meta.platform
    return NetmikoSession(
        host=meta.ip,
        port=meta.port,
        username=meta.username,
        password=meta.password,
        enable_password=meta.enable_password,
        device_type=platform_type,
    )


def load_plan_file(path: str | Path) -> Plan:
    """Load a saved plan and verify its ``plan_hash``."""
    p = Path(path)
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PlanIntegrityError(f"Cannot read plan file {p}: {exc}") from exc
    try:
        plan = Plan.model_validate(raw)
    except ValidationError as exc:
        raise PlanIntegrityError(f"Invalid plan file {p}: {exc}") from exc
    if plan.plan_hash is None:
        raise PlanIntegrityError(f"Plan file {p} has no plan_hash; re-run 'carve plan --json'")
    if not plan.verify_hash():
        raise PlanIntegrityError(
            f"Plan file {p} failed integrity check: plan_hash does not match its content"
        )
    return plan


class Engine:
    """Orchestrates the CARVE lifecycle for one config repository."""

    def __init__(
        self,
        config_dir: str | Path,
        registry: PluginRegistry | None = None,
        session_factory: SessionFactory | None = None,
    ) -> None:
        self.repo = ConfigRepository(config_dir)
        if registry is not None:
            self.registry = registry
        else:
            self.registry = default_registry()
            custom_dirs = self.repo.settings.get("spec_dirs") or []
            if custom_dirs:
                from carve.generic.engine import SpecDrivenPlugin
                from carve.generic.spec import load_specs_from_dir

                cloned = PluginRegistry()
                cloned.extend(self.registry.list())
                for raw_dir in custom_dirs:
                    spec_dir = Path(raw_dir)
                    if not spec_dir.is_absolute():
                        spec_dir = self.repo.root / spec_dir
                    for spec in load_specs_from_dir(spec_dir):
                        cloned.unregister(spec.platform, spec.section)
                        cloned.register(SpecDrivenPlugin(spec))
                self.registry = cloned
        self.session_factory = session_factory or default_session_factory
        self._resolvers: list = []

    def secret_values(self) -> set[str]:
        """All secret values resolved so far (for redaction of output)."""
        values: set[str] = set()
        for r in self._resolvers:
            values |= r.resolved_values
        return values

    # ------------------------------------------------------------- helpers
    def hosts(self, env: str | None, host: str | list[str] | None) -> list[str]:
        return self.repo.select_hosts(env=env, host=host)

    def _plugins(self, device: DeviceConfig, sections: Iterable[str] | None) -> list[SectionPlugin]:
        platform = device.metadata.platform
        dag = self._dag(platform)
        if not dag.sections:
            return []
        order = dag.forward_order(list(sections) if sections else None)
        return [self.registry.get(platform, name) for name in order]

    def _dag(self, platform: str) -> DependencyDAG:
        return DependencyDAG.from_plugins(self.registry.list(platform), ignore_missing=True)

    @staticmethod
    def _filter(names: Iterable[str] | None) -> list[str] | None:
        if names is None:
            return None
        names = [names] if isinstance(names, str) else list(names)
        return names or None

    def _resolver(self):
        return resolver_from_settings(self.repo.settings, self.repo.root)

    def _device(self, hostname: str, resolve: bool = True, strict: bool = True) -> DeviceConfig:
        """Load and merge a device; resolve secret references when ``resolve``.

        With ``strict=False`` unresolved references are left in place (offline
        validation does not need secret stores or device credentials).
        """
        device = self.repo.load_device(hostname, resolve_secrets=False)
        has_refs = contains_secret_ref(device.sections) or contains_secret_ref(
            device.metadata.model_dump()
        )
        if resolve and has_refs:
            resolver = self._resolver()
            ctx = {
                "host": device.metadata.hostname,
                "ip": device.metadata.ip,
                "env": device.metadata.environment,
            }
            self._resolvers.append(resolver)
            try:
                device.sections = resolver.resolve(device.sections, ctx)
                meta = resolver.resolve(device.metadata.model_dump(), ctx)
            except SecretError:
                if strict:
                    raise
                return device
            device.metadata = type(device.metadata).model_validate(meta)
        return device

    # ------------------------------------------------------------ validate
    def validate(
        self,
        env: str | None = None,
        host: str | list[str] | None = None,
        sections: Iterable[str] | None = None,
    ) -> ValidationReport:
        report = ValidationReport()
        try:
            hostnames = self.hosts(env, host)
        except CarveError as exc:
            report.issues.append(ValidationIssue(section="inventory", message=str(exc)))
            return report.finalize()
        wanted = self._filter(sections)
        for hostname in hostnames:
            report.hosts.append(hostname)
            try:
                device = self._device(hostname, resolve=True, strict=False)
            except CarveError as exc:
                report.issues.append(
                    ValidationIssue(section="device", message=str(exc), host=hostname)
                )
                continue
            platform = device.metadata.platform
            try:
                plugins = self._plugins(device, None)
            except CarveError as exc:
                report.issues.append(
                    ValidationIssue(section="dependencies", message=str(exc), host=hostname)
                )
                continue
            registered = set(self.registry.names(platform))
            for name in sorted(device.sections):
                if registered and name not in registered:
                    report.issues.append(
                        ValidationIssue(
                            section=name,
                            message=f"Unknown section {name!r} for platform {platform!r}",
                            severity="warning",
                            host=hostname,
                        )
                    )
            context = ValidationContext(device=device, sections=device.sections)
            for plugin in plugins:
                if wanted and plugin.name not in wanted:
                    continue
                desired = device.sections.get(plugin.name)
                if desired is None:
                    continue
                schema = plugin.schema()
                if schema:
                    validator = jsonschema.Draft202012Validator(schema)
                    for err in sorted(validator.iter_errors(desired), key=lambda e: list(e.path)):
                        report.issues.append(
                            ValidationIssue(
                                section=plugin.name,
                                message=err.message,
                                path="/".join(str(p) for p in err.path) or None,
                                host=hostname,
                            )
                        )
                for issue in plugin.validate(desired, context):
                    issue.host = issue.host or hostname
                    report.issues.append(issue)
        return report.finalize()

    # ---------------------------------------------------------------- plan
    def build_plan(
        self,
        device: DeviceConfig,
        session: SessionProtocol,
        sections: Iterable[str] | None = None,
    ) -> Plan:
        platform = device.metadata.platform
        dag = self._dag(platform)
        wanted = self._filter(sections)
        plan = Plan(
            carve_version=__version__,
            platform=platform,
            host=device.metadata.hostname,
            environment=device.metadata.environment,
            asa_version=device.metadata.asa_version,
        )
        if dag.sections:
            scope = dag.forward_order(wanted)
            context = PlanContext(device=device, sections=device.sections)
            computed: dict[str, SectionPlan] = {}
            for name in scope:
                plugin = self.registry.get(platform, name)
                desired = device.sections.get(name)
                current = plugin.fetch(session)
                sp = plugin.plan(desired, current, context)
                sp.section = name
                sp.tier = plugin.tier
                for change in sp.changes:
                    change.section = name
                    if change.action == ChangeAction.DELETE:
                        change.phase = "reverse"
                computed[name] = sp
            order = 0
            for name in scope:  # phase 1: forward adds/updates
                sp = computed[name]
                fwd = [
                    c for c in sp.changes if c.phase == "forward" and c.action != ChangeAction.NOOP
                ]
                if fwd:
                    order += 1
                    plan.sections.append(
                        SectionPlan(
                            section=name, tier=sp.tier, order=order, phase="forward", changes=fwd
                        )
                    )
            for name in reversed(scope):  # phase 2: reverse deletes
                sp = computed[name]
                rev = [
                    c for c in sp.changes if c.phase == "reverse" and c.action != ChangeAction.NOOP
                ]
                if rev:
                    order += 1
                    plan.sections.append(
                        SectionPlan(
                            section=name, tier=sp.tier, order=order, phase="reverse", changes=rev
                        )
                    )
        plan.meta = {"generated_at": utc_now_iso(), "sources": list(device.sources)}
        return plan.seal()

    def plan(
        self,
        env: str | None = None,
        host: str | list[str] | None = None,
        sections: Iterable[str] | None = None,
    ) -> list[Plan]:
        plans = []
        for hostname in self.hosts(env, host):
            device = self._device(hostname)
            with self.session_factory(device) as session:
                plans.append(self.build_plan(device, session, sections))
        return plans

    # -------------------------------------------------------------- verify
    def verify_device(
        self, device: DeviceConfig, session: SessionProtocol, sections: Iterable[str] | None = None
    ) -> VerifyResult:
        result = VerifyResult(host=device.metadata.hostname)
        for plugin in self._plugins(device, self._filter(sections)):
            desired = device.sections.get(plugin.name)
            if desired is None:
                continue
            sv = plugin.verify(desired, session)
            sv.section = plugin.name
            result.sections.append(sv)
        result.meta = {"verified_at": utc_now_iso()}
        return result.finalize()

    def verify(
        self,
        env: str | None = None,
        host: str | list[str] | None = None,
        sections: Iterable[str] | None = None,
    ) -> list[VerifyResult]:
        results = []
        for hostname in self.hosts(env, host):
            device = self._device(hostname)
            with self.session_factory(device) as session:
                results.append(self.verify_device(device, session, sections))
        return results

    # --------------------------------------------------------------- apply
    def apply_plan(
        self,
        device: DeviceConfig,
        session: SessionProtocol,
        plan: Plan,
        dry_run: bool = False,
        snapshot: bool = True,
        write_memory: bool = True,
        snapshot_keep: int = 10,
    ) -> ApplyResult:
        result = ApplyResult(
            host=device.metadata.hostname, dry_run=dry_run, plan_hash=plan.plan_hash
        )
        platform = device.metadata.platform
        if dry_run:
            for sp in plan.sections:
                result.sections.append(
                    SectionApplyResult(
                        section=sp.section, phase=sp.phase, commands_sent=sp.commands()
                    )
                )
            return result
        if plan.is_empty:
            result.verified = True
            return result
        try:
            if snapshot:
                result.snapshot = session.create_snapshot()
            phases: list[str] = ["forward", "reverse"]
            for phase in phases:
                for sp in [s for s in plan.sections if s.phase == phase]:
                    plugin = self.registry.get(platform, sp.section)
                    sr = plugin.apply(sp, session)
                    sr.section, sr.phase = sp.section, sp.phase
                    result.sections.append(sr)
                    if not sr.success:
                        raise CarveError(f"Section {sp.section!r} ({phase}) failed: {sr.error}")
            verify = self.verify_device(device, session)
            result.verified = verify.in_sync
            if not verify.in_sync:
                drift = [s.section for s in verify.sections if not s.in_sync]
                raise CarveError("Post-deploy verification found drift in: " + ", ".join(drift))
            if write_memory:
                session.write_memory()
                result.saved = True
            if snapshot and result.snapshot:
                session.prune_snapshots(keep=snapshot_keep)
        except Exception as exc:  # noqa: BLE001 - fail fast and report
            result.success = False
            result.errors.append(str(exc))
            if result.snapshot:
                result.restore_hint = (
                    f"copy {result.snapshot} startup-config && reload  "
                    "(restoring to running-config would merge rather than replace)"
                )
        return result

    def apply(
        self,
        env: str | None = None,
        host: str | list[str] | None = None,
        sections: Iterable[str] | None = None,
        dry_run: bool = False,
        plan_file: str | Path | None = None,
        snapshot: bool = True,
        write_memory: bool = True,
    ) -> list[ApplyResult]:
        approved: Plan | None = load_plan_file(plan_file) if plan_file else None
        results = []
        hostnames = self.hosts(env, host)
        if approved is not None and approved.host not in hostnames:
            if host is None and env is None:
                hostnames = [approved.host]
            else:
                raise PlanIntegrityError(
                    f"Approved plan is for host {approved.host!r}, not {', '.join(hostnames)}"
                )
        keep = int((self.repo.settings.get("snapshots") or {}).get("keep", 10))
        for hostname in hostnames:
            if approved is not None and hostname != approved.host:
                continue
            device = self._device(hostname)
            with self.session_factory(device) as session:
                if approved is not None:
                    current = self.build_plan(device, session, None)
                    if current.plan_hash != approved.plan_hash:
                        raise PlanIntegrityError(
                            f"{hostname}: approved plan is stale; the device or YAML changed since "
                            f"it was created (approved {approved.plan_hash}, "
                            f"current {current.plan_hash}). "
                            "Re-run 'carve plan' and review again."
                        )
                    plan = approved
                else:
                    plan = self.build_plan(device, session, sections)
                results.append(
                    self.apply_plan(
                        device,
                        session,
                        plan,
                        dry_run=dry_run,
                        snapshot=snapshot,
                        write_memory=write_memory,
                        snapshot_keep=keep,
                    )
                )
        return results

    # -------------------------------------------------------------- schema
    def schemas(self, platform: str = "cisco_asa", section: str | None = None) -> dict[str, Any]:
        if section:
            return {section: self.registry.get(platform, section).schema()}
        return {p.name: p.schema() for p in self.registry.list(platform)}


def redact_plans(plans: list[Plan], values: Iterable[str] = ()) -> list[dict[str, Any]]:
    return [redact_structure(p.model_dump(mode="json"), values) for p in plans]
