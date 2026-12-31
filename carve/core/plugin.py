"""Section plugin contract and per-platform plugin registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, TypeAlias, runtime_checkable

from carve.core.errors import RegistryError
from carve.core.models import (
    DeviceConfig,
    ImportedSecret,
    SectionApplyResult,
    SectionPlan,
    SectionVerifyResult,
    ValidationIssue,
)
from carve.transport.session import SessionProtocol

SectionConfig: TypeAlias = Any
DeviceState: TypeAlias = Any


@dataclass
class ValidationContext:
    """Context passed to ``validate``: the fully merged device config."""

    device: DeviceConfig | None = None
    sections: dict[str, Any] = field(default_factory=dict)
    confirm_removals: dict[str, set[str]] = field(default_factory=dict)
    matched_confirmations: set[tuple[str, str]] = field(default_factory=set)


@dataclass
class PlanContext:
    """Context passed to ``plan``."""

    device: DeviceConfig | None = None
    sections: dict[str, Any] = field(default_factory=dict)
    phase: str | None = None
    active_sections: set[str] | None = None
    confirm_removals: dict[str, set[str]] = field(default_factory=dict)
    matched_confirmations: set[tuple[str, str]] = field(default_factory=set)


@runtime_checkable
class SectionPlugin(Protocol):
    """Contract implemented by every CARVE configuration section."""

    name: str  # e.g. "ntp", "access-list", "dap"
    platform: str  # e.g. "cisco_asa"
    tier: Literal[0, 1, 2]  # 0 = raw base layer, 1 = spec engine, 2 = specialized plugin
    depends_on: tuple[str, ...]  # sections that must be applied before this one

    def schema(self) -> dict[str, Any]:
        """Return the JSON Schema for this section's YAML."""
        ...

    def validate(self, desired: SectionConfig, context: ValidationContext) -> list[ValidationIssue]:
        """Offline checks: schema, value ranges, cross-references to other sections."""
        ...

    def fetch(self, session: SessionProtocol) -> DeviceState:
        """Read and parse the live state of this section from the device."""
        ...

    def plan(
        self, desired: SectionConfig, current: DeviceState, context: PlanContext
    ) -> SectionPlan:
        """Compute the ordered CLI changes (adds, updates, deletes) and risk flags."""
        ...

    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        """Send the planned CLI (and any SCP file transfers) to the device."""
        ...

    def verify(self, desired: SectionConfig, session: SessionProtocol) -> SectionVerifyResult:
        """Re-read live state and report any remaining drift. Read-only."""
        ...


class BaseSectionPlugin(ABC):
    """Optional convenience base class with shared defaults."""

    name: str
    platform: str = "cisco_asa"
    tier: Literal[0, 1, 2] = 2
    depends_on: tuple[str, ...] = ()
    field_references: tuple[Any, ...] = ()

    def declared_references(self) -> tuple[Any, ...]:
        """Return cross-section FieldReference declarations for this plugin."""
        return self.field_references

    @abstractmethod
    def schema(self) -> dict[str, Any]: ...

    def validate(self, desired: SectionConfig, context: ValidationContext) -> list[ValidationIssue]:
        return []  # schema validation is done by the core

    @abstractmethod
    def fetch(self, session: SessionProtocol) -> DeviceState: ...

    @abstractmethod
    def plan(
        self, desired: SectionConfig, current: DeviceState, context: PlanContext
    ) -> SectionPlan: ...

    def apply(self, plan: SectionPlan, session: SessionProtocol) -> SectionApplyResult:
        commands = plan.commands()
        try:
            output = session.send_config(commands) if commands else ""
        except Exception as exc:  # noqa: BLE001 - reported as a failed section result
            return SectionApplyResult(
                section=plan.section,
                phase=plan.phase,
                success=False,
                commands_sent=commands,
                error=str(exc),
            )
        return SectionApplyResult(
            section=plan.section, phase=plan.phase, commands_sent=commands, output=output
        )

    @abstractmethod
    def verify(self, desired: SectionConfig, session: SessionProtocol) -> SectionVerifyResult: ...

    def export_state(
        self, current: DeviceState, host: str = ""
    ) -> tuple[SectionConfig | None, list[ImportedSecret], list[str]]:
        """Convert parsed live state from ``fetch()`` into schema-valid YAML desired state.

        Returns ``(desired_or_None, imported_secrets, warnings)``.
        Returning ``None`` indicates the section has no live configuration to export.
        """
        return None, [], []


class PluginRegistry:
    """Registry of section plugins keyed by platform and section name."""

    def __init__(self) -> None:
        self._plugins: dict[str, dict[str, SectionPlugin]] = {}

    def register(
        self, plugin: SectionPlugin | type[SectionPlugin], platform: str | None = None
    ) -> SectionPlugin:
        """Register a plugin instance or class. Returns the stored instance."""
        instance: SectionPlugin = plugin() if isinstance(plugin, type) else plugin
        if not getattr(instance, "name", None):
            raise RegistryError("Plugin must define a non-empty 'name'")
        plat = platform or getattr(instance, "platform", None)
        if not plat:
            raise RegistryError(f"Plugin {instance.name!r} has no platform")
        bucket = self._plugins.setdefault(plat, {})
        if instance.name in bucket:
            raise RegistryError(f"Section {instance.name!r} already registered for {plat!r}")
        bucket[instance.name] = instance
        return instance

    def unregister(self, platform: str, name: str) -> None:
        self._plugins.get(platform, {}).pop(name, None)

    def get(self, platform: str, name: str) -> SectionPlugin:
        try:
            return self._plugins[platform][name]
        except KeyError:
            raise RegistryError(
                f"No section {name!r} registered for platform {platform!r}"
            ) from None

    def has(self, platform: str, name: str) -> bool:
        return name in self._plugins.get(platform, {})

    def list(self, platform: str | None = None) -> list[SectionPlugin]:
        if platform is not None:
            bucket = self._plugins.get(platform, {})
            return [bucket[n] for n in sorted(bucket)]
        result: list[SectionPlugin] = []
        for plat in sorted(self._plugins):
            result.extend(self.list(plat))
        return result

    def names(self, platform: str) -> list[str]:
        return sorted(self._plugins.get(platform, {}))

    def platforms(self) -> list[str]:
        return sorted(self._plugins)

    def dependencies(self, platform: str) -> dict[str, tuple[str, ...]]:
        return {p.name: tuple(p.depends_on) for p in self.list(platform)}

    def extend(self, plugins: Iterable[SectionPlugin]) -> None:
        for plugin in plugins:
            self.register(plugin)


_DEFAULT_REGISTRY: PluginRegistry | None = None


def default_registry() -> PluginRegistry:
    """Process-wide registry populated by the platform entrypoints."""
    global _DEFAULT_REGISTRY
    if _DEFAULT_REGISTRY is None:
        _DEFAULT_REGISTRY = PluginRegistry()
        from carve import platforms

        platforms.load_platforms(_DEFAULT_REGISTRY)
    return _DEFAULT_REGISTRY
