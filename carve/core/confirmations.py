"""Generic confirmation-guarded lifecycle infrastructure for service-affecting operations.

Sections such as interface, nat (object_nat), crypto-pki, and failover mark
destructive or service-affecting removals/changes as GuardedOperations.
Confirmations are non-interactive and GitOps/CI friendly:
  - Top-level YAML: confirm_removals: {interface: [GigabitEthernet0/3], crypto-pki: [OLD_TP]}
  - Per-section YAML: confirm_remove: [OLD_TP]
  - CLI flag: --confirm interface:GigabitEthernet0/3
  - MCP parameter: confirm_removals={...} or ['interface:GigabitEthernet0/3']
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from carve.core.errors import ConfigError


@dataclass(frozen=True)
class GuardedOperation:
    """A destructive or service-affecting operation that requires explicit confirmation."""

    section: str
    item: str
    reason: str
    commands: tuple[str, ...] = ()
    hard_blocked: bool = False


def parse_confirmations(
    raw: Mapping[str, Any] | Iterable[str] | None,
) -> dict[str, set[str]]:
    """Normalize CLI/MCP/YAML confirmation input into {section: {item, ...}}."""
    out: dict[str, set[str]] = {}
    if raw is None:
        return out
    if isinstance(raw, Mapping):
        for sec, items in raw.items():
            sec_s = str(sec).strip()
            if not sec_s:
                continue
            if isinstance(items, str):
                vals = [items]
            elif isinstance(items, Iterable):
                vals = list(items)
            else:
                raise ConfigError(f"confirm_removals.{sec_s} must be a list of item names")
            for val in vals:
                item_s = str(val).strip()
                if item_s:
                    out.setdefault(sec_s, set()).add(item_s)
        return out
    if isinstance(raw, str):
        raw = [raw]
    for entry in raw:
        text = str(entry).strip()
        if not text:
            continue
        if ":" not in text:
            raise ConfigError(
                f"Invalid --confirm value {text!r}; expected SECTION:ITEM "
                "(e.g. interface:GigabitEthernet0/3)"
            )
        sec_s, item_s = text.split(":", 1)
        sec_s, item_s = sec_s.strip(), item_s.strip()
        if not sec_s or not item_s:
            raise ConfigError(
                f"Invalid --confirm value {text!r}; expected non-empty SECTION:ITEM"
            )
        out.setdefault(sec_s, set()).add(item_s)
    return out


def merge_confirmations(*sources: Mapping[str, Iterable[str]] | None) -> dict[str, set[str]]:
    """Merge multiple {section: items} maps into a single normalized dict."""
    merged: dict[str, set[str]] = {}
    for src in sources:
        if not src:
            continue
        for sec, items in src.items():
            bucket = merged.setdefault(sec, set())
            for item in items:
                s = str(item).strip()
                if s:
                    bucket.add(s)
    return merged


def collect_device_confirmations(
    device: Any | None,
    extra: Mapping[str, Any] | Iterable[str] | None = None,
) -> dict[str, set[str]]:
    """Collect confirmations from device.settings, per-section confirm_remove, and CLI/MCP."""
    top: dict[str, set[str]] = {}
    per_sec: dict[str, set[str]] = {}
    if device is not None:
        settings = getattr(device, "settings", None) or {}
        if "confirm_removals" in settings and settings["confirm_removals"] is not None:
            top = parse_confirmations(settings["confirm_removals"])
        sections = getattr(device, "sections", None) or {}
        for sec_name, sec_cfg in sections.items():
            if isinstance(sec_cfg, Mapping) and sec_cfg.get("confirm_remove"):
                raw_list = sec_cfg.get("confirm_remove")
                if isinstance(raw_list, list):
                    per_sec[sec_name] = {
                        str(x).strip() for x in raw_list if isinstance(x, str) and x.strip()
                    }
    cli_extra = parse_confirmations(extra)
    return merge_confirmations(top, per_sec, cli_extra)


def check_confirmation(
    confirmations: Mapping[str, set[str]] | None,
    section: str,
    item: str,
    matched_sink: set[tuple[str, str]] | None = None,
) -> bool:
    """Return True if (section, item) is confirmed, recording the match in matched_sink."""
    if not confirmations:
        return False
    sec_items = confirmations.get(section)
    if not sec_items:
        return False
    if item in sec_items:
        if matched_sink is not None:
            matched_sink.add((section, item))
        return True
    if "*" in sec_items:
        if matched_sink is not None:
            matched_sink.add((section, "*"))
        return True
    return False


def format_guarded_error(
    hard_blocked: list[GuardedOperation],
    unconfirmed: list[GuardedOperation],
) -> str:
    """Build a clear, operator-actionable error message for blocked/unconfirmed operations."""
    parts: list[str] = []
    if hard_blocked:
        lines = [f"  - [{op.section}] {op.item}: {op.reason}" for op in hard_blocked]
        parts.append(
            "Hard-blocked operation(s) (cannot be performed even with confirmation):\n"
            + "\n".join(lines)
        )
    if unconfirmed:
        lines = []
        yaml_hints: dict[str, list[str]] = {}
        cli_hints: list[str] = []
        for op in unconfirmed:
            lines.append(f"  - [{op.section}] {op.item}: {op.reason}")
            yaml_hints.setdefault(op.section, []).append(op.item)
            cli_hints.append(f"--confirm {op.section}:{op.item}")
        yaml_block = "\n".join(
            f"    {sec}: [{items_str}]"
            for sec, items in sorted(yaml_hints.items())
            for items_str in [", ".join(sorted(set(items)))]
        )
        parts.append(
            "Guarded service-affecting operation(s) require explicit confirmation:\n"
            + "\n".join(lines)
            + "\nConfirm in YAML (reviewable in PR):\n  confirm_removals:\n"
            + yaml_block
            + "\nOr pass on the CLI: "
            + " ".join(sorted(set(cli_hints)))
        )
    return "\n\n".join(parts)


def find_stale_confirmations(
    confirmations: Mapping[str, set[str]],
    matched: set[tuple[str, str]],
    active_sections: set[str] | None = None,
) -> list[tuple[str, str]]:
    """Return sorted (section, item) confirmations that matched no guarded operation."""
    stale: list[tuple[str, str]] = []
    for sec in sorted(confirmations):
        if active_sections is not None and sec not in active_sections:
            continue
        for item in sorted(confirmations[sec]):
            if (sec, item) not in matched:
                stale.append((sec, item))
    return stale
