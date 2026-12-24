# Writing Tier-2 Plugins & Adding Platforms

Use a **Tier-2 specialized plugin** when a configuration section has behavior that goes beyond declarative flat lines or simple hierarchical blocks:

- Ordered rule tables where insertion position changes security semantics (`access-list`, `nat`)
- Out-of-band file transfers over SCP (`dap` with `dap.xml`, `webvpn` AnyConnect packages/profiles)
- Built-in device defaults that must never be deleted (`DfltGrpPolicy`, `DefaultWEBVPNGroup`)
- High-impact operational guards (`failover` plan-only default, `boot-image` `REQUIRES_RELOAD` flag, `Management0/0` protection)

## Implementing `SectionPlugin`

Subclass `BaseSectionPlugin` (or `AsaTier2Plugin` for Cisco ASA) and implement:

```python
from typing import Any
from carve.core.models import ImportedSecret, SectionPlan, SectionVerifyResult
from carve.core.plugin import BaseSectionPlugin, PlanContext, ValidationContext
from carve.transport.session import SessionProtocol

class MySectionPlugin(BaseSectionPlugin):
    name = "my-section"
    platform = "cisco_asa"
    tier = 2
    depends_on = ("interface",)

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE my-section",
            "type": "object",
            "additionalProperties": False,
            "properties": {},
        }

    def fetch(self, session: SessionProtocol) -> Any:
        output = session.send_command("show running-config my-section")
        return parse_my_section(output)

    def plan(self, desired: Any, current: Any, context: PlanContext) -> SectionPlan:
        ...

    def verify(self, desired: Any, session: SessionProtocol) -> SectionVerifyResult:
        ...

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[Any | None, list[ImportedSecret], list[str]]:
        ...
```

## Registration & Multi-Platform Architecture

- Platform modules live under `carve/platforms/<platform>/` and expose `register(registry: PluginRegistry)`.
- `carve/platforms/__init__.py` calls each platform's `register()` when building `default_registry()`.
- Adding **Cisco IOS / IOS-XE** (`carve/platforms/cisco_ios/`) reuses `carve/core/`, `carve/generic/`, `carve/transport/`, `carve/cli.py`, and `carve/mcp/` without changing the core engine.

## Testing a New Plugin

Every Tier-2 plugin should ship with unit tests under `tests/` covering:

1. **Schema validation:** Valid and invalid YAML payloads against `plugin.schema()`.
2. **Parser round-trip:** Realistic `show running-config` fixtures parsed by `fetch()` via `MockSession`.
3. **Two-phase planning:** Additions, updates, removals, idempotent no-op plans, and expected `RiskFlag` emissions.
4. **Safety rails:** Built-in object protection (e.g., `Management0/0`, `DfltGrpPolicy`) and secret redaction.
5. **Brownfield export:** `export_state()` output validates cleanly against `plugin.schema()`.
