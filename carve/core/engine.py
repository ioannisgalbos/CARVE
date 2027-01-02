"""Core lifecycle engine: validate, plan, apply (two-phase) and verify."""

from __future__ import annotations

import copy
import json
import math
import re
import time
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime, timedelta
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
from carve.core.deployments import (
    DeploymentSettings,
    DeploymentStore,
    OnErrorPolicy,
    empty_desired_for_rollback,
    generate_deployment_id,
    parse_asp_transactional_commit,
    resolve_deployment_settings,
    spawn_confirm_watcher,
    stop_watcher_process,
)
from carve.core.errors import CarveError, ConfigError, PlanIntegrityError, SecretError
from carve.core.models import (
    ApplyResult,
    Change,
    ChangeAction,
    ConfirmResult,
    DeploymentRecord,
    DeviceConfig,
    ImportedSecret,
    ImportResult,
    ImportSummary,
    Plan,
    RiskFlag,
    RiskSeverity,
    RollbackResult,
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
                dep_settings = resolve_deployment_settings(
                    self.repo.settings, device.settings
                )
                if dep_settings.confirm_reload_fallback and dep_settings.confirm_timeout is None:
                    report.issues.append(
                        ValidationIssue(
                            section="deployment",
                            severity="error",
                            message=(
                                "deployment.confirm_reload_fallback requires "
                                "deployment.confirm_timeout to be set."
                            ),
                            host=hostname,
                        )
                    )
                elif dep_settings.confirm_reload_fallback:
                    report.issues.append(
                        ValidationIssue(
                            section="deployment",
                            severity="warning",
                            message=(
                                "deployment.confirm_reload_fallback is enabled: if management "
                                "connectivity is lost during commit-confirmed, the ASA will "
                                "reload and cause a brief outage."
                            ),
                            host=hostname,
                        )
                    )
                if dep_settings.transactional_commit.mode == "persistent":
                    report.issues.append(
                        ValidationIssue(
                            section="deployment",
                            severity="warning",
                            message=(
                                "deployment.transactional_commit.mode is 'persistent': "
                                "asp rule-engine transactional-commit stays enabled on the ASA "
                                "(review against DISA STIG requirements if applicable)."
                            ),
                            host=hostname,
                        )
                    )
            except CarveError as exc:
                report.issues.append(
                    ValidationIssue(section="deployment", message=str(exc), host=hostname)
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
        try:
            dep_settings = resolve_deployment_settings(self.repo.settings, device.settings)
        except CarveError:
            dep_settings = DeploymentSettings()
        if dep_settings.confirm_reload_fallback:
            plan.risks.append(
                RiskFlag(
                    code="RELOAD_FALLBACK",
                    severity=RiskSeverity.HIGH,
                    message=(
                        "Opt-in on-device 'reload in' fallback is enabled for commit-confirmed: "
                        "an unconfirmed deploy with lost SSH connectivity will reboot the ASA."
                    ),
                    section="deployment",
                )
            )
        if dep_settings.transactional_commit.mode != "off":
            targets = ", ".join(dep_settings.transactional_commit.active_targets())
            plan.risks.append(
                RiskFlag(
                    code="TRANSACTIONAL_COMMIT",
                    severity=RiskSeverity.LOW,
                    message=(
                        f"ASA transactional commit ({targets}) configured in "
                        f"'{dep_settings.transactional_commit.mode}' mode."
                    ),
                    section="deployment",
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
    def _history_dir(
        self,
        settings: DeploymentSettings | None = None,
        override: str | Path | None = None,
    ) -> Path:
        raw = override if override is not None else (
            settings.history_dir if settings is not None else ".carve/deployments"
        )
        p = Path(raw)
        return p if p.is_absolute() else (self.repo.root / p)

    def _deployment_store(
        self,
        settings: DeploymentSettings | None = None,
        override: str | Path | None = None,
    ) -> DeploymentStore:
        return DeploymentStore(self._history_dir(settings, override))

    def _capture_pre_state(
        self,
        device: DeviceConfig,
        session: SessionProtocol,
        touched_sections: list[str],
    ) -> dict[str, Any]:
        """Read and export live state for every section a plan will touch."""
        platform = device.metadata.platform
        pre_state: dict[str, Any] = {}
        for name in touched_sections:
            plugin = self.registry.get(platform, name)
            current = plugin.fetch(session)
            export_fn = getattr(plugin, "export_state", None)
            if export_fn is not None:
                exported, _, _ = export_fn(current, host=device.metadata.hostname)
                pre_state[name] = exported
            else:
                pre_state[name] = None
        return pre_state

    def _enable_transactional_commit(
        self,
        session: SessionProtocol,
        settings: DeploymentSettings,
    ) -> tuple[list[str], list[str]]:
        """Enable ASA transactional commit targets.

        Returns (targets_active, targets_to_restore) where targets_to_restore
        lists targets that CARVE enabled temporarily (for mode == "deploy").
        """
        targets = settings.transactional_commit.active_targets()
        if not targets:
            return [], []
        asp_out = session.send_command("show running-config asp", check=False)
        before = parse_asp_transactional_commit(asp_out)
        to_enable = [t for t in targets if not before.get(t, False)]
        if to_enable:
            cmds = [f"asp rule-engine transactional-commit {t}" for t in to_enable]
            session.send_config(cmds)
        to_restore = to_enable if settings.transactional_commit.mode == "deploy" else []
        return targets, to_restore

    def _restore_transactional_commit(
        self,
        session: SessionProtocol,
        targets_to_restore: list[str],
    ) -> None:
        if not targets_to_restore:
            return
        cmds = [f"no asp rule-engine transactional-commit {t}" for t in targets_to_restore]
        try:
            session.send_config(cmds)
        except Exception:  # noqa: BLE001 - best-effort cleanup
            pass

    def _check_connectivity(
        self,
        device: DeviceConfig,
        current_session: SessionProtocol,
    ) -> tuple[bool, str | None]:
        """Verify that a fresh SSH connection to the device still succeeds."""
        try:
            probe = self.session_factory(device)
            if probe is current_session:
                probe.send_command("show version | include Version", check=False)
            else:
                with probe:
                    probe.send_command("show version | include Version", check=False)
            return True, None
        except Exception as exc:  # noqa: BLE001
            return False, f"Post-deploy SSH connectivity check failed: {exc}"

    @staticmethod
    def _rollback_confirmations(
        touched_sections: list[str],
        post_desired: Mapping[str, Any],
    ) -> dict[str, list[str]]:
        """Auto-confirm removal of items that were declared in the rolled-back deploy."""
        confirms: dict[str, list[str]] = {}
        for sec in touched_sections:
            val = post_desired.get(sec)
            names: list[str] = []
            items: list[Any] = []
            if isinstance(val, list):
                items = val
            elif isinstance(val, Mapping):
                for sub in val.values():
                    if isinstance(sub, list):
                        items.extend(sub)
            for item in items:
                if isinstance(item, Mapping):
                    for key in ("name", "id", "interface", "nameif", "profile", "path"):
                        cand = item.get(key)
                        if isinstance(cand, str) and cand:
                            names.append(cand)
                            break
                elif isinstance(item, str) and item:
                    names.append(item)
            if names:
                confirms[sec] = sorted(set(names))
        return confirms

    def _build_rollback_device(
        self,
        device: DeviceConfig,
        touched_sections: list[str],
        pre_state: Mapping[str, Any],
        post_desired: Mapping[str, Any],
    ) -> DeviceConfig:
        platform = device.metadata.platform
        rollback_sections: dict[str, Any] = {}
        for sec in touched_sections:
            pre_val = pre_state.get(sec)
            if pre_val is not None:
                rollback_sections[sec] = copy.deepcopy(pre_val)
            else:
                plugin = self.registry.get(platform, sec)
                rollback_sections[sec] = empty_desired_for_rollback(
                    plugin.schema(), post_desired.get(sec)
                )
        return DeviceConfig(
            metadata=device.metadata,
            sections=rollback_sections,
            settings={k: v for k, v in device.settings.items() if k != "confirm_removals"},
            sources=["<pre-deploy-snapshot>"],
        )

    def _execute_rollback(
        self,
        device: DeviceConfig,
        session: SessionProtocol,
        touched_sections: list[str],
        pre_state: Mapping[str, Any],
        post_desired: Mapping[str, Any],
        *,
        write_memory: bool = False,
    ) -> tuple[Plan, RollbackResult]:
        """Compute and apply a reverse delta through CARVE's own diff engine.

        Never uses 'copy <file> running-config' (which merges on ASA and
        duplicates ACL remarks). Verifies post-rollback state against pre-state.
        """
        rb = RollbackResult(attempted=True)
        platform = device.metadata.platform
        rollback_device = self._build_rollback_device(
            device, touched_sections, pre_state, post_desired
        )
        auto_confirm = self._rollback_confirmations(touched_sections, post_desired)
        reverse_plan = self.build_plan(
            rollback_device,
            session,
            sections=touched_sections,
            confirm=auto_confirm,
        )
        rb.plan_hash = reverse_plan.plan_hash
        try:
            for phase in ("forward", "reverse"):
                for sp in [s for s in reverse_plan.sections if s.phase == phase]:
                    plugin = self.registry.get(platform, sp.section)
                    sr = plugin.apply(sp, session)
                    sr.section, sr.phase = sp.section, sp.phase
                    rb.sections.append(sr)
                    if not sr.success:
                        rb.errors.append(
                            f"Rollback section {sp.section!r} ({phase}) failed: {sr.error}"
                        )
            verify = self.verify_device(rollback_device, session, sections=touched_sections)
            rb.verified = verify.in_sync
            if not verify.in_sync:
                rb.remaining_drift = [s.section for s in verify.sections if not s.in_sync]
                rb.errors.append(
                    "Post-rollback verification found remaining drift in: "
                    + ", ".join(rb.remaining_drift)
                )
            rb.success = (not rb.errors) and bool(rb.verified)
            if rb.success and write_memory:
                session.write_memory()
                rb.saved = True
        except Exception as exc:  # noqa: BLE001
            rb.success = False
            rb.errors.append(str(exc))
        return reverse_plan, rb

    def apply_plan(
        self,
        device: DeviceConfig,
        session: SessionProtocol,
        plan: Plan,
        dry_run: bool = False,
        snapshot: bool = True,
        write_memory: bool = True,
        snapshot_keep: int = 10,
        *,
        on_error: OnErrorPolicy | None = None,
        confirm_timeout: str | int | None = None,
        reload_fallback: bool | None = None,
        transactional_commit: str | bool | Mapping[str, Any] | None = None,
        connectivity_check: bool | None = None,
        history_dir: str | Path | None = None,
        record_history: bool = True,
        spawn_watcher: bool = True,
    ) -> ApplyResult:
        settings = resolve_deployment_settings(
            self.repo.settings,
            device.settings,
            on_error=on_error,
            confirm_timeout=confirm_timeout,
            reload_fallback=reload_fallback,
            transactional_commit=transactional_commit,
            connectivity_check=connectivity_check,
            history_dir=history_dir,
        )
        timeout_s = settings.confirm_timeout_seconds()
        if settings.confirm_reload_fallback and timeout_s is None:
            raise ConfigError(
                "confirm_reload_fallback requires confirm_timeout to be set."
            )

        result = ApplyResult(
            host=device.metadata.hostname,
            dry_run=dry_run,
            plan_hash=plan.plan_hash,
            on_error=settings.on_error,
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

        deploy_id = generate_deployment_id()
        result.deployment_id = deploy_id
        touched_sections = list(dict.fromkeys(sp.section for sp in plan.sections if sp.has_changes))
        post_desired = {sec: copy.deepcopy(device.sections.get(sec)) for sec in touched_sections}
        pre_state: dict[str, Any] = {}
        tx_to_restore: list[str] = []
        reload_armed = False
        deploy_error: str | None = None

        try:
            if snapshot:
                result.snapshot = session.create_snapshot()

            # Capture structured pre-deploy state for reverse-delta rollback & history.
            pre_state = self._capture_pre_state(device, session, touched_sections)

            # Opt-in ASA transactional commit (access-group / nat).
            if platform == "cisco_asa" and settings.transactional_commit.mode != "off":
                tx_active, tx_to_restore = self._enable_transactional_commit(session, settings)
                result.transactional_commit_used = tx_active

            # Opt-in on-device reload fallback for commit-confirmed (armed before push!).
            if timeout_s is not None and settings.confirm_reload_fallback:
                # Give the detached watcher +1 minute to attempt a non-disruptive rollback first.
                reload_mins = max(1, math.ceil(timeout_s / 60) + 1)
                sched_fn = getattr(session, "schedule_reload", None)
                if sched_fn is None:
                    raise CarveError("Session does not support on-device schedule_reload")
                sched_fn(reload_mins, reason=f"CARVE commit-confirmed {deploy_id}")
                reload_armed = True
                result.reload_fallback_armed = True

            # Two-phase push honouring on_error policy.
            section_failed = False
            for phase in ("forward", "reverse"):
                for sp in [s for s in plan.sections if s.phase == phase]:
                    plugin = self.registry.get(platform, sp.section)
                    sr = plugin.apply(sp, session)
                    sr.section, sr.phase = sp.section, sp.phase
                    result.sections.append(sr)
                    if not sr.success:
                        msg = f"Section {sp.section!r} ({phase}) failed: {sr.error}"
                        result.errors.append(msg)
                        section_failed = True
                        if settings.on_error in ("stop", "stop-and-rollback"):
                            deploy_error = msg
                            break
                if deploy_error is not None:
                    break

            # Connectivity check after push (if push didn't stop early).
            if deploy_error is None and settings.connectivity_check:
                conn_ok, conn_err = self._check_connectivity(device, session)
                result.connectivity_ok = conn_ok
                if not conn_ok:
                    deploy_error = conn_err or "Post-deploy SSH connectivity check failed"
                    result.errors.append(deploy_error)

            # Post-deploy config verification.
            if deploy_error is None:
                verify = self.verify_device(device, session, sections=touched_sections)
                result.verified = verify.in_sync
                if not verify.in_sync:
                    drift = [s.section for s in verify.sections if not s.in_sync]
                    msg = "Post-deploy verification found drift in: " + ", ".join(drift)
                    result.errors.append(msg)
                    section_failed = True
                    if settings.on_error != "continue":
                        deploy_error = msg

            # Handle failure according to on_error policy.
            if deploy_error is not None or section_failed:
                result.success = False
                if settings.on_error == "stop-and-rollback" and pre_state:
                    _, rb = self._execute_rollback(
                        device,
                        session,
                        touched_sections,
                        pre_state,
                        post_desired,
                        write_memory=False,
                    )
                    result.rollback = rb
                    if rb.success and reload_armed:
                        cancel_fn = getattr(session, "cancel_reload", None)
                        if cancel_fn is not None:
                            try:
                                cancel_fn()
                                reload_armed = False
                                result.reload_fallback_armed = False
                            except Exception:  # noqa: BLE001
                                pass
                    if not rb.success and result.snapshot:
                        result.restore_hint = (
                            f"copy {result.snapshot} startup-config && reload  "
                            "(restoring to running-config would merge rather than replace)"
                        )
                elif result.snapshot:
                    result.restore_hint = (
                        f"copy {result.snapshot} startup-config && reload  "
                        "(restoring to running-config would merge rather than replace)"
                    )
            else:
                # Push + connectivity check + verify all succeeded!
                if timeout_s is not None:
                    # Commit-confirmed: do NOT write memory yet.
                    deadline_dt = datetime.now(UTC).replace(microsecond=0) + timedelta(
                        seconds=timeout_s
                    )
                    result.saved = False
                    result.confirm_pending = True
                    result.confirm_deadline = deadline_dt.isoformat()
                else:
                    if write_memory:
                        session.write_memory()
                        result.saved = True
                    if snapshot and result.snapshot:
                        session.prune_snapshots(keep=snapshot_keep)
        except Exception as exc:  # noqa: BLE001 - fail fast, attempt rollback if configured
            result.success = False
            result.errors.append(str(exc))
            if settings.on_error == "stop-and-rollback" and pre_state:
                try:
                    _, rb = self._execute_rollback(
                        device,
                        session,
                        touched_sections,
                        pre_state,
                        post_desired,
                        write_memory=False,
                    )
                    result.rollback = rb
                    if rb.success and reload_armed:
                        cancel_fn = getattr(session, "cancel_reload", None)
                        if cancel_fn is not None:
                            try:
                                cancel_fn()
                                reload_armed = False
                                result.reload_fallback_armed = False
                            except Exception:  # noqa: BLE001
                                pass
                except Exception as rb_exc:  # noqa: BLE001
                    result.rollback = RollbackResult(
                        attempted=True, success=False, errors=[str(rb_exc)]
                    )
            if result.snapshot and not (result.rollback and result.rollback.success):
                result.restore_hint = (
                    f"copy {result.snapshot} startup-config && reload  "
                    "(restoring to running-config would merge rather than replace)"
                )
        finally:
            if tx_to_restore:
                self._restore_transactional_commit(session, tx_to_restore)

        # Persist deployment history record (secrets redacted).
        if record_history:
            store = self._deployment_store(settings)
            secrets_set = self.secret_values()
            if result.success and result.confirm_pending:
                status: Any = "pending_confirm"
            elif result.success:
                status = "succeeded"
            elif result.rollback and result.rollback.attempted:
                status = "rolled_back" if result.rollback.success else "rollback_failed"
            else:
                status = "failed"

            cmds_sent = [cmd for sr in result.sections for cmd in sr.commands_sent]
            record = DeploymentRecord(
                id=deploy_id,
                timestamp=utc_now_iso(),
                host=device.metadata.hostname,
                environment=device.metadata.environment,
                platform=platform,
                status=status,
                on_error=settings.on_error,
                plan_hash=plan.plan_hash,
                snapshot=result.snapshot,
                touched_sections=touched_sections,
                delta_summary=plan.summary,
                commands_sent=(
                    redact_structure(cmds_sent, secrets_set) if secrets_set else cmds_sent
                ),
                pre_state=redact_structure(pre_state, secrets_set) if secrets_set else pre_state,
                post_desired=(
                    redact_structure(post_desired, secrets_set) if secrets_set else post_desired
                ),
                transactional_commit=settings.transactional_commit.model_dump(mode="json"),
                confirm_timeout_s=timeout_s,
                confirm_deadline=result.confirm_deadline,
                reload_fallback_armed=result.reload_fallback_armed,
                rollback=result.rollback,
                errors=list(result.errors),
            )
            store.save(record)
            if result.confirm_pending and spawn_watcher:
                pid = spawn_confirm_watcher(self.repo.root, deploy_id, store.directory)
                record.watcher_pid = pid
                store.save(record)
            store.prune(device.metadata.hostname, keep=settings.history_keep)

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
        *,
        on_error: OnErrorPolicy | None = None,
        confirm_timeout: str | int | None = None,
        reload_fallback: bool | None = None,
        transactional_commit: str | bool | Mapping[str, Any] | None = None,
        connectivity_check: bool | None = None,
        history_dir: str | Path | None = None,
        record_history: bool = True,
        spawn_watcher: bool = True,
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
                        on_error=on_error,
                        confirm_timeout=confirm_timeout,
                        reload_fallback=reload_fallback,
                        transactional_commit=transactional_commit,
                        connectivity_check=connectivity_check,
                        history_dir=history_dir,
                        record_history=record_history,
                        spawn_watcher=spawn_watcher,
                    )
                )
        return results

    # ---------------------------------------------- confirm / rollback / history
    def list_deployments(
        self,
        host: str | None = None,
        limit: int = 20,
        history_dir: str | Path | None = None,
    ) -> list[DeploymentRecord]:
        settings = resolve_deployment_settings(self.repo.settings, history_dir=history_dir)
        return self._deployment_store(settings).list(host=host, limit=limit)

    def confirm(
        self,
        deployment_id: str | None = None,
        *,
        host: str | None = None,
        write_memory: bool = True,
        history_dir: str | Path | None = None,
    ) -> ConfirmResult:
        """Confirm a pending commit-confirmed deployment, cancel timers and save config."""
        settings = resolve_deployment_settings(self.repo.settings, history_dir=history_dir)
        store = self._deployment_store(settings)
        if deployment_id is not None:
            record = store.load(deployment_id)
        elif host is not None:
            found = store.latest_pending(host)
            if found is None:
                raise CarveError(f"No pending commit-confirmed deployment found for host {host!r}")
            record = found
        else:
            pending = [r for r in store.list(limit=200) if r.status == "pending_confirm"]
            if len(pending) == 1:
                record = pending[0]
            elif not pending:
                raise CarveError("No pending commit-confirmed deployments found")
            else:
                ids = ", ".join(r.id for r in pending[:5])
                raise CarveError(
                    f"Multiple pending deployments ({ids}); pass a deployment id or --host."
                )

        if record.status != "pending_confirm":
            raise CarveError(
                f"Deployment {record.id!r} is in status {record.status!r}, not 'pending_confirm'"
            )

        # Transition atomically before touching the device so the watcher backs off.
        record.status = "confirming"
        store.save(record)
        watcher_stopped = stop_watcher_process(record.watcher_pid)

        res = ConfirmResult(
            deployment_id=record.id,
            host=record.host,
            watcher_stopped=watcher_stopped,
        )
        device = self._device(record.host)
        try:
            with self.session_factory(device) as session:
                if record.reload_fallback_armed:
                    cancel_fn = getattr(session, "cancel_reload", None)
                    if cancel_fn is not None:
                        cancel_fn()
                        res.reload_cancelled = True
                if write_memory:
                    session.write_memory()
                    res.saved = True
            res.confirmed = True
            res.confirmed_at = utc_now_iso()
            record.status = "confirmed"
            record.confirmed_at = res.confirmed_at
            record.reload_fallback_armed = False
            store.save(record)
        except Exception as exc:  # noqa: BLE001
            res.confirmed = False
            res.errors.append(str(exc))
            record.status = "pending_confirm"
            record.errors.append(f"confirm failed: {exc}")
            store.save(record)
        return res

    def plan_rollback(
        self,
        deployment_id: str,
        *,
        history_dir: str | Path | None = None,
    ) -> tuple[DeploymentRecord, Plan]:
        """Compute the reverse-delta plan to roll back a past deployment (read-only)."""
        settings = resolve_deployment_settings(self.repo.settings, history_dir=history_dir)
        store = self._deployment_store(settings)
        record = store.load(deployment_id)
        if not record.touched_sections:
            raise CarveError(f"Deployment {deployment_id!r} has no recorded sections to roll back")
        device = self._device(record.host)
        rollback_device = self._build_rollback_device(
            device, record.touched_sections, record.pre_state, record.post_desired
        )
        auto_confirm = self._rollback_confirmations(record.touched_sections, record.post_desired)
        with self.session_factory(device) as session:
            reverse_plan = self.build_plan(
                rollback_device,
                session,
                sections=record.touched_sections,
                confirm=auto_confirm,
            )
        return record, reverse_plan

    def rollback(
        self,
        deployment_id: str,
        *,
        dry_run: bool = False,
        write_memory: bool = True,
        history_dir: str | Path | None = None,
    ) -> tuple[DeploymentRecord, Plan, RollbackResult]:
        """Roll back a recorded deployment using CARVE's reverse-delta diff engine."""
        settings = resolve_deployment_settings(self.repo.settings, history_dir=history_dir)
        store = self._deployment_store(settings)
        record = store.load(deployment_id)
        if not record.touched_sections:
            raise CarveError(f"Deployment {deployment_id!r} has no recorded sections to roll back")
        device = self._device(record.host)
        if dry_run:
            _, reverse_plan = self.plan_rollback(deployment_id, history_dir=history_dir)
            rb = RollbackResult(
                attempted=False,
                success=True,
                plan_hash=reverse_plan.plan_hash,
                sections=[
                    SectionApplyResult(
                        section=sp.section, phase=sp.phase, commands_sent=sp.commands()
                    )
                    for sp in reverse_plan.sections
                ],
            )
            return record, reverse_plan, rb

        # Stop any commit-confirmed watcher first.
        if record.status == "pending_confirm":
            stop_watcher_process(record.watcher_pid)

        with self.session_factory(device) as session:
            reverse_plan, rb = self._execute_rollback(
                device,
                session,
                record.touched_sections,
                record.pre_state,
                record.post_desired,
                write_memory=write_memory,
            )
            if rb.success and record.reload_fallback_armed:
                cancel_fn = getattr(session, "cancel_reload", None)
                if cancel_fn is not None:
                    try:
                        cancel_fn()
                        record.reload_fallback_armed = False
                    except Exception:  # noqa: BLE001
                        pass

        record.rollback = rb
        record.rolled_back_at = utc_now_iso()
        record.status = "rolled_back" if rb.success else "rollback_failed"
        store.save(record)
        return record, reverse_plan, rb

    def run_confirm_watcher(
        self,
        deployment_id: str,
        *,
        history_dir: str | Path | None = None,
        poll_interval: float = 1.0,
    ) -> DeploymentRecord:
        """Wait until confirm_deadline; if still unconfirmed, revert via CARVE diff engine."""
        settings = resolve_deployment_settings(self.repo.settings, history_dir=history_dir)
        store = self._deployment_store(settings)
        record = store.load(deployment_id)
        if record.status != "pending_confirm" or not record.confirm_deadline:
            return record

        deadline = datetime.fromisoformat(record.confirm_deadline)
        while True:
            record = store.load(deployment_id)
            if record.status != "pending_confirm":
                return record
            remaining = (deadline - datetime.now(UTC)).total_seconds()
            if remaining <= 0:
                break
            time.sleep(min(poll_interval, remaining))

        # Re-check status right before reverting to avoid racing with carve confirm.
        record = store.load(deployment_id)
        if record.status != "pending_confirm":
            return record

        record.status = "reverting"
        store.save(record)

        device = self._device(record.host)
        try:
            with self.session_factory(device) as session:
                _, rb = self._execute_rollback(
                    device,
                    session,
                    record.touched_sections,
                    record.pre_state,
                    record.post_desired,
                    write_memory=False,
                )
                if rb.success and record.reload_fallback_armed:
                    cancel_fn = getattr(session, "cancel_reload", None)
                    if cancel_fn is not None:
                        try:
                            cancel_fn()
                            record.reload_fallback_armed = False
                        except Exception:  # noqa: BLE001
                            pass
            record.rollback = rb
            record.rolled_back_at = utc_now_iso()
            record.status = "reverted" if rb.success else "rollback_failed"
            store.save(record)
        except Exception as exc:  # noqa: BLE001
            record.rollback = RollbackResult(
                attempted=True, success=False, errors=[f"Watcher revert failed: {exc}"]
            )
            record.errors.append(f"Watcher revert failed: {exc}")
            record.status = "rollback_failed"
            store.save(record)
        return record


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
