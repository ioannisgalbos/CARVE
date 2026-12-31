"""Core lifecycle engine: validate, plan, apply (two-phase) and verify."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

import jsonschema
import yaml
from pydantic import ValidationError

from carve import __version__
from carve.core.config import ConfigRepository
from carve.core.confirmations import (
    collect_device_confirmations,
    find_stale_confirmations,
)
from carve.core.dag import DependencyDAG
from carve.core.errors import CarveError, ConfigError, PlanIntegrityError, SecretError
from carve.core.models import (
    ApplyResult,
    Change,
    ChangeAction,
    DeviceConfig,
    ImportedSecret,
    ImportResult,
    ImportSummary,
    Plan,
    RiskFlag,
    RiskSeverity,
    SectionApplyResult,
    SectionImportResult,
    SectionInfo,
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
from carve.core.references import validate_cross_references
from carve.core.secrets import contains_secret_ref, resolver_from_settings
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
        context=meta.context,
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


_MTU_LINE_RE = re.compile(r"^\s*mtu\s+(\S+)\s+(\d+)\s*$")


def _mtu_value(lines: list[str]) -> int | None:
    for line in lines:
        m = _MTU_LINE_RE.match(line)
        if m:
            return int(m.group(2))
    return None


def _defer_mtu_lowering_until_vxlan_removed(computed: dict[str, SectionPlan]) -> None:
    """Move MTU decreases into the reverse phase when the VXLAN VTEP is removed.

    ASA raises the MTU of a VXLAN source interface to at least 1554 and rejects
    lowering it again while ``nve 1`` still uses that interface (ASA 9.20 answers
    ``ERROR: % Invalid input detected``). Forward-phase updates run before
    reverse-phase deletes, so an MTU decrease planned together with the removal of
    ``nve 1`` would be sent too early and rejected. Running that decrease in the
    reverse phase, after the VXLAN deletes, lets the device accept it.
    """
    vxlan = computed.get("vxlan")
    mtu = computed.get("mtu")
    if vxlan is None or mtu is None:
        return
    removes_nve = any(
        c.action == ChangeAction.DELETE and c.target.startswith("nve") for c in vxlan.changes
    )
    if not removes_nve:
        return
    for change in mtu.changes:
        if change.action != ChangeAction.UPDATE or change.phase != "forward":
            continue
        before = _mtu_value(change.before)
        after = _mtu_value(change.after)
        if before is not None and after is not None and after < before:
            change.phase = "reverse"


def _nameif_from_lines(lines: list[str]) -> str | None:
    name = None
    for line in lines:
        text = line.strip()
        if text == "no nameif":
            name = None
        elif text.startswith("nameif "):
            name = text.split(None, 1)[1]
    return name


def _reconcile_mtu_with_nameif_changes(
    computed: dict[str, SectionPlan], device: DeviceConfig
) -> None:
    """Drop or redirect MTU changes when the same plan changes interface names.

    ASA removes an interface's mtu line together with its nameif and rejects
    later MTU commands for that name. Renaming a nameif carries the MTU over to
    the new name.
    """
    mtu = computed.get("mtu")
    if mtu is None:
        return

    removed: set[str] = set()
    renamed: dict[str, str] = {}
    recreated: set[str] = set()
    created: set[str] = set()

    interfaces = computed.get("interface")
    vxlan = computed.get("vxlan")
    for sp in (interfaces, vxlan):
        if sp is None:
            continue
        for change in sp.changes:
            if change.action == ChangeAction.DELETE:
                old = _nameif_from_lines(change.before[1:]) or change.metadata.get("nameif")
                if isinstance(old, str) and old:
                    removed.add(old)
                continue
            if sp is not vxlan:
                before = _nameif_from_lines(change.before[1:])
                current = before
                cleared = False
                for line in change.commands:
                    text = line.strip()
                    if text == "no nameif":
                        current = None
                        cleared = True
                    elif text.startswith("nameif "):
                        current = text.split(None, 1)[1]
                if before and current is None:
                    removed.add(before)
                elif before and current and current != before:
                    renamed[before] = current
                elif before and current == before and cleared:
                    recreated.add(before)
                elif before is None and current:
                    created.add(current)

    if not (removed or renamed or recreated):
        return

    # A name removed from one interface may be assigned to another in the same plan.
    reused = created | set(renamed.values())
    removed -= reused

    desired_mtu: dict[str, int] = {}
    desired_section = device.sections.get("mtu")
    if isinstance(desired_section, dict):
        for item in desired_section.get("interfaces") or []:
            if isinstance(item, dict) and item.get("interface") and item.get("mtu") is not None:
                desired_mtu[str(item["interface"])] = int(item["mtu"])

    kept: list[Change] = []
    for change in mtu.changes:
        match = None
        for line in [*change.before, *change.after, *change.commands]:
            match = _MTU_LINE_RE.match(line)
            if match:
                break
        if not match:
            kept.append(change)
            continue
        name = match.group(1)

        if name in removed:
            continue

        if name in renamed:
            new = renamed[name]
            # The ASA moves the old MTU line to the new name. The new name is
            # handled by its own desired entry, if it has one.
            if change.action == ChangeAction.DELETE and new not in desired_mtu:
                line = f"mtu {new} 1500"
                kept.append(
                    Change(
                        action=ChangeAction.DELETE,
                        section=change.section,
                        target=change.target,
                        commands=[line],
                        before=[f"mtu {new} {match.group(2)}"],
                        after=[line],
                        phase="reverse",
                        risks=change.risks,
                    )
                )
            continue

        if name in recreated:
            # Removing and restoring the same nameif (bridge-group change)
            # resets the MTU to 1500.
            wanted = desired_mtu.get(name)
            if change.action == ChangeAction.DELETE or wanted == 1500:
                continue

        kept.append(change)

    # A recreated nameif loses a custom MTU even when the desired value equals
    # the MTU that was live before the plan.
    for name in sorted(recreated):
        wanted = desired_mtu.get(name)
        if wanted is None or wanted == 1500:
            continue
        already = any(
            any(
                (m := _MTU_LINE_RE.match(line)) is not None and m.group(1) == name
                for line in c.commands
            )
            for c in kept
        )
        if not already:
            line = f"mtu {name} {wanted}"
            kept.append(
                Change(
                    action=ChangeAction.ADD,
                    section="mtu",
                    target=line,
                    commands=[line],
                    before=[f"mtu {name} 1500"],
                    after=[line],
                    phase="forward",
                )
            )

    mtu.changes = kept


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
        raw = [names] if isinstance(names, str) else list(names)
        parsed = [part.strip() for item in raw for part in item.split(",") if part.strip()]
        return parsed or None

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
        confirm: Mapping[str, Any] | Iterable[str] | None = None,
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
            try:
                confirmations = collect_device_confirmations(device, confirm)
            except CarveError as exc:
                report.issues.append(
                    ValidationIssue(section="confirm_removals", message=str(exc), host=hostname)
                )
                confirmations = {}
            for csec in sorted(confirmations):
                if registered and csec not in registered:
                    report.issues.append(
                        ValidationIssue(
                            section="confirm_removals",
                            message=f"Confirmation targets unknown section {csec!r}",
                            severity="warning",
                            host=hostname,
                        )
                    )
            context = ValidationContext(
                device=device,
                sections=device.sections,
                confirm_removals=confirmations,
            )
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
            for issue in validate_cross_references(
                plugins,
                device.sections,
                active_sections=set(wanted) if wanted else None,
                host=hostname,
            ):
                report.issues.append(issue)
            for sec, items in sorted(confirmations.items()):
                if sec not in device.sections:
                    for item in sorted(items):
                        report.issues.append(
                            ValidationIssue(
                                section=sec,
                                severity="warning",
                                message=(
                                    f"Stale confirmation '{sec}:{item}': section '{sec}' "
                                    "is not declared for this host."
                                ),
                                host=hostname,
                            )
                        )
        return report.finalize()

    # ---------------------------------------------------------------- plan
    def _check_acl_references(
        self,
        device: DeviceConfig,
        sections: Iterable[str] | None = None,
    ) -> None:
        plugins = self._plugins(device, None)
        wanted = self._filter(sections)
        issues = validate_cross_references(
            plugins,
            device.sections,
            strict_targets={"access-list"},
            target_sections={"access-list"},
            active_sections=set(wanted) if wanted else None,
            host=device.metadata.hostname,
        )
        errors = [i for i in issues if i.severity == "error"]
        if errors:
            lines = "\n".join(f"  - {e.message}" for e in errors)
            raise ConfigError(
                f"Cross-section ACL reference validation failed for {device.metadata.hostname}:\n"
                f"{lines}"
            )

    def build_plan(
        self,
        device: DeviceConfig,
        session: SessionProtocol,
        sections: Iterable[str] | None = None,
        confirm: Mapping[str, Any] | Iterable[str] | None = None,
    ) -> Plan:
        self._check_acl_references(device, sections)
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
        confirmations = collect_device_confirmations(device, confirm)
        stale_warnings: list[str] = []
        if dag.sections:
            scope = dag.forward_order(wanted)
            context = PlanContext(
                device=device,
                sections=device.sections,
                active_sections=set(scope),
                confirm_removals=confirmations,
            )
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
            if platform == "cisco_asa":
                _reconcile_mtu_with_nameif_changes(computed, device)
            _defer_mtu_lowering_until_vxlan_removed(computed)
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
            for csec, citem in find_stale_confirmations(
                confirmations, context.matched_confirmations, active_sections=set(scope)
            ):
                msg = (
                    f"Stale confirmation '{csec}:{citem}' did not match any guarded operation"
                )
                stale_warnings.append(msg)
                plan.risks.append(
                    RiskFlag(
                        code="STALE_CONFIRMATION",
                        severity=RiskSeverity.LOW,
                        message=msg,
                        section=csec,
                    )
                )
        plan.meta = {"generated_at": utc_now_iso(), "sources": list(device.sources)}
        if stale_warnings:
            plan.meta["warnings"] = stale_warnings
        return plan.seal()

    def plan(
        self,
        env: str | None = None,
        host: str | list[str] | None = None,
        sections: Iterable[str] | None = None,
        confirm: Mapping[str, Any] | Iterable[str] | None = None,
    ) -> list[Plan]:
        plans = []
        for hostname in self.hosts(env, host):
            device = self._device(hostname)
            self._check_acl_references(device, sections)
            with self.session_factory(device) as session:
                plans.append(self.build_plan(device, session, sections, confirm=confirm))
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
        confirm: Mapping[str, Any] | Iterable[str] | None = None,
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
                    plan = self.build_plan(device, session, sections, confirm=confirm)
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


    # -------------------------------------------------------------- import
    def import_device(
        self,
        device: DeviceConfig,
        session: SessionProtocol,
        out_dir: str | Path,
        sections: Iterable[str] | None = None,
        *,
        split: bool = False,
        include_empty: bool = False,
    ) -> ImportResult:
        """Read live state from a device and export schema-valid YAML."""
        out_path = Path(out_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        platform = device.metadata.platform
        requested = self._filter(sections)
        dag = self._dag(platform)
        ordered_names = dag.forward_order(requested)
        if requested:
            req_set = set(requested)
            ordered_names = [n for n in ordered_names if n in req_set]

        imported_sections: dict[str, Any] = {}
        section_results: list[SectionImportResult] = []
        all_secrets: list[ImportedSecret] = []
        all_warnings: list[str] = []

        for name in ordered_names:
            plugin = self.registry.get(platform, name)
            try:
                current = plugin.fetch(session)
            except Exception as exc:  # noqa: BLE001
                warn = f"{name}: fetch failed ({exc}); skipped"
                all_warnings.append(warn)
                section_results.append(
                    SectionImportResult(
                        section=name,
                        tier=plugin.tier,
                        imported=False,
                        item_count=0,
                        warnings=[warn],
                    )
                )
                continue

            export_fn = getattr(plugin, "export_state", None)
            if export_fn is None:
                warn = f"{name}: plugin does not implement export_state; skipped"
                all_warnings.append(warn)
                section_results.append(
                    SectionImportResult(
                        section=name,
                        tier=plugin.tier,
                        imported=False,
                        item_count=0,
                        warnings=[warn],
                    )
                )
                continue

            exported, sec_secrets, sec_warnings = export_fn(current, host=device.hostname)
            all_secrets.extend(sec_secrets)
            all_warnings.extend(sec_warnings)

            if exported is None:
                if include_empty:
                    section_results.append(
                        SectionImportResult(
                            section=name,
                            tier=plugin.tier,
                            imported=False,
                            item_count=0,
                            secrets=sec_secrets,
                            warnings=sec_warnings,
                        )
                    )
                continue

            item_count = len(exported) if isinstance(exported, (list, dict)) else 1
            imported_sections[name] = exported
            sec_file: str | None = None
            if split:
                host_dir = out_path / device.hostname
                host_dir.mkdir(parents=True, exist_ok=True)
                sec_path = host_dir / f"{name}.yaml"
                sec_path.write_text(
                    yaml.safe_dump(
                        {name: exported},
                        sort_keys=False,
                        default_flow_style=False,
                        allow_unicode=True,
                    ),
                    encoding="utf-8",
                )
                sec_file = str(sec_path)

            section_results.append(
                SectionImportResult(
                    section=name,
                    tier=plugin.tier,
                    imported=True,
                    item_count=item_count,
                    file=sec_file,
                    secrets=sec_secrets,
                    warnings=sec_warnings,
                )
            )

        # Build device metadata block (never write plaintext credentials)
        meta_doc: dict[str, Any] = {
            "hostname": device.hostname,
            "platform": platform,
            "environment": device.metadata.environment,
        }
        if device.metadata.groups:
            meta_doc["groups"] = list(device.metadata.groups)
        if device.metadata.asa_version:
            meta_doc["asa_version"] = device.metadata.asa_version
        conn_doc: dict[str, Any] = {
            "host": device.metadata.ip,
            "port": device.metadata.port,
            "username": device.metadata.username,
        }
        raw_dev = self.repo.load_device(device.hostname, resolve_secrets=False)
        raw_meta = raw_dev.metadata
        if raw_meta.password:
            conn_doc["password"] = raw_meta.password
        if raw_meta.enable_password:
            conn_doc["enable_password"] = raw_meta.enable_password
        meta_doc["connection"] = conn_doc

        if split:
            host_dir = out_path / device.hostname
            host_dir.mkdir(parents=True, exist_ok=True)
            dev_path = host_dir / "device.yaml"
            dev_doc: dict[str, Any] = {"metadata": meta_doc}
        else:
            devices_dir = out_path / "devices"
            devices_dir.mkdir(parents=True, exist_ok=True)
            dev_path = devices_dir / f"{device.hostname}.yaml"
            dev_doc = {"metadata": meta_doc, **imported_sections}

        dev_path.write_text(
            yaml.safe_dump(
                dev_doc,
                sort_keys=False,
                default_flow_style=False,
                allow_unicode=True,
            ),
            encoding="utf-8",
        )

        secrets_file: str | None = None
        if all_secrets:
            seen_vars: dict[str, ImportedSecret] = {}
            for s in all_secrets:
                seen_vars.setdefault(s.env_var, s)
            lines = [
                "# Populate these environment variables before running 'carve apply'",
                "# (or store them in your configured secret backend).",
                "",
            ]
            for env_var in sorted(seen_vars):
                sec = seen_vars[env_var]
                lines.append(f"# {sec.section}.{sec.path} -> {sec.placeholder}")
                lines.append(f"export {env_var}='CHANGE_ME'")
            sec_env_path = out_path / "secrets.env.example"
            sec_env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            secrets_file = str(sec_env_path)

        imported_count = sum(1 for r in section_results if r.imported)
        scanned_count = len(ordered_names)
        summary = ImportSummary(
            sections_scanned=scanned_count,
            sections_imported=imported_count,
            sections_empty=scanned_count - imported_count,
            secrets_detected=len(all_secrets),
            warnings=len(all_warnings),
        )
        return ImportResult(
            host=device.hostname,
            platform=platform,
            out_dir=str(out_path),
            device_file=str(dev_path),
            secrets_file=secrets_file,
            sections=section_results,
            secrets=all_secrets,
            warnings=all_warnings,
            summary=summary,
        )

    def import_hosts(
        self,
        out_dir: str | Path,
        env: str | None = None,
        host: str | list[str] | None = None,
        sections: Iterable[str] | None = None,
        *,
        split: bool = False,
        include_empty: bool = False,
    ) -> list[ImportResult]:
        results: list[ImportResult] = []
        for hostname in self.hosts(env, host):
            device = self._device(hostname)
            with self.session_factory(device) as session:
                results.append(
                    self.import_device(
                        device,
                        session,
                        out_dir,
                        sections,
                        split=split,
                        include_empty=include_empty,
                    )
                )
        return results

    # ------------------------------------------------------------ sections
    def list_sections(
        self, platform: str = "cisco_asa", tier: int | None = None
    ) -> list[SectionInfo]:
        infos: list[SectionInfo] = []
        for p in self.registry.list(platform):
            if tier is not None and p.tier != tier:
                continue
            desc = ""
            spec = getattr(p, "spec", None)
            if spec is not None and getattr(spec, "description", ""):
                desc = spec.description
            elif p.__class__.__doc__:
                desc = p.__class__.__doc__.strip().splitlines()[0]
            infos.append(
                SectionInfo(
                    name=p.name,
                    platform=p.platform,
                    tier=p.tier,
                    depends_on=list(p.depends_on),
                    description=desc,
                )
            )
        return infos

    # -------------------------------------------------------------- schema
    def schemas(self, platform: str = "cisco_asa", section: str | None = None) -> dict[str, Any]:
        if section:
            return {section: self.registry.get(platform, section).schema()}
        return {p.name: p.schema() for p in self.registry.list(platform)}
