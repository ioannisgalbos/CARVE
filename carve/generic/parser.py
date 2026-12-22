"""ASA running-config parser driven by Tier-1 specs."""

from __future__ import annotations

import re
from typing import Any

from carve.generic.renderer import normalize_record
from carve.generic.spec import BlockSpec, CommandSpec, Tier1Spec


def _match_command(
    cmd: CommandSpec, line: str, *, allow_stripped: bool = False
) -> dict[str, Any] | None:
    m = re.match(cmd.match, line)
    if m is None and allow_stripped:
        m = re.match(cmd.match, line.strip())
    if m is None:
        return None
    if cmd.is_boolean_toggle:
        return {"enabled": True}
    raw: dict[str, Any] = {}
    for fname, val in m.groupdict().items():
        fspec = cmd.fields.get(fname)
        if fspec is not None and fspec.type == "boolean":
            raw[fname] = bool(val and val.strip())
        elif val is not None:
            raw[fname] = val.strip()
    return normalize_record(cmd, raw)


def parse_flat_commands(commands: list[CommandSpec], text: str) -> dict[str, list[dict[str, Any]]]:
    """Parse top-level (non-indented) lines matching flat CommandSpecs."""
    parsed: dict[str, list[dict[str, Any]]] = {cmd.id: [] for cmd in commands}
    for raw_line in (text or "").splitlines():
        line = raw_line.rstrip()
        if not line or line.startswith("!") or line[0].isspace():
            continue
        for cmd in commands:
            rec = _match_command(cmd, line)
            if rec is not None:
                parsed[cmd.id].append(rec)
                break
    return parsed


def parse_blocks(block: BlockSpec, text: str) -> list[dict[str, Any]]:
    """Parse parent/indented-child blocks matching a BlockSpec."""
    parent_cmd = block.parent.model_copy(update={"fields": block.all_parent_fields()})
    blocks: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None

    for raw_line in (text or "").splitlines():
        line = raw_line.rstrip()
        if not line:
            continue
        if line.startswith("!"):
            current = None
            continue
        if not line[0].isspace():
            parent_rec = _match_command(parent_cmd, line)
            if parent_rec is not None:
                current = {
                    "parent": parent_rec,
                    "children": {child.id: [] for child in block.children},
                    "raw_lines": [line],
                }
                blocks.append(current)
            else:
                current = None
            continue
        if current is None:
            continue
        for child in block.children:
            child_rec = _match_command(child, line, allow_stripped=True)
            if child_rec is not None:
                current["children"][child.id].append(child_rec)
                current["raw_lines"].append(line)
                break

    return blocks


def parse_running_config(spec: Tier1Spec, text: str) -> dict[str, Any]:
    """Parse live ASA show running-config output according to spec."""
    return {
        "commands": parse_flat_commands(spec.commands, text) if spec.commands else {},
        "blocks": parse_blocks(spec.block, text) if spec.block is not None else [],
    }
