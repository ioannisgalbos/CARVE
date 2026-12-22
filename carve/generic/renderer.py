"""Declarative CLI renderer, normalization, and secret masking for Tier-1 specs."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from carve.core.models import REDACTED
from carve.generic.spec import CommandSpec, FieldSpec

_OPTIONAL_RE = re.compile(r"\[([^\[\]]+)\]")
_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z0-9_]+)\}")


def _is_present(value: Any) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, str) and value == "":
        return False
    return True


def _format_value(value: Any, field: FieldSpec | None, mask_secrets: bool) -> str:
    if mask_secrets and field is not None and field.secret:
        return REDACTED
    return str(value)


def render_syntax(
    template: str,
    values: Mapping[str, Any],
    fields: Mapping[str, FieldSpec] | None = None,
    *,
    mask_secrets: bool = False,
) -> str:
    """Render a declarative CLI syntax template against values.

    Syntax rules:
    * {field} substitutes values[field].
    * [... {field} ...] is emitted only when every referenced {field}
      inside the brackets is present (not None, False, or "").
    * [flag] (no braces, single token matching a boolean field in fields
      or values) is emitted only when values.get("flag") is truthy.
    """
    fields = fields or {}

    def _replace_optional(match: re.Match[str]) -> str:
        inner = match.group(1)
        placeholders = _PLACEHOLDER_RE.findall(inner)
        if placeholders:
            for name in placeholders:
                if not _is_present(values.get(name)):
                    return ""
            return _PLACEHOLDER_RE.sub(
                lambda m: _format_value(
                    values[m.group(1)], fields.get(m.group(1)), mask_secrets
                ),
                inner,
            )
        token = inner.strip()
        if token in values or token in fields:
            return token if values.get(token) else ""
        return ""

    rendered = _OPTIONAL_RE.sub(_replace_optional, template)
    rendered = _PLACEHOLDER_RE.sub(
        lambda m: _format_value(
            values.get(m.group(1), ""), fields.get(m.group(1)), mask_secrets
        ),
        rendered,
    )
    return " ".join(rendered.split())


def render_command(
    cmd: CommandSpec,
    record: Mapping[str, Any],
    *,
    mask_secrets: bool = False,
    indent: str = "",
) -> str:
    """Render a positive CLI command line from a normalized record."""
    line = render_syntax(cmd.syntax, record, cmd.fields, mask_secrets=mask_secrets)
    return f"{indent}{line}"


def render_negate(
    cmd: CommandSpec,
    record: Mapping[str, Any],
    *,
    mask_secrets: bool = False,
    indent: str = "",
) -> str:
    """Render the negation (delete) CLI command line for a record."""
    if cmd.negate:
        line = render_syntax(cmd.negate, record, cmd.fields, mask_secrets=mask_secrets)
    else:
        positive = render_syntax(cmd.syntax, record, cmd.fields, mask_secrets=mask_secrets)
        line = f"no {positive}"
    return f"{indent}{line}"


def normalize_record(cmd: CommandSpec, raw: Any) -> dict[str, Any]:
    """Normalize a user YAML item or parsed dict into a canonical field dict."""
    if cmd.is_boolean_toggle:
        if isinstance(raw, bool):
            return {"enabled": raw}
        if isinstance(raw, Mapping):
            return {"enabled": bool(raw.get("enabled", True))}
        return {"enabled": bool(raw)}

    if isinstance(raw, Mapping):
        rec = dict(raw)
    elif cmd.single_field_name is not None:
        rec = {cmd.single_field_name: raw}
    else:
        rec = {}

    result: dict[str, Any] = {}
    for fname, fspec in cmd.fields.items():
        val = rec.get(fname)
        if val is None and fspec.default is not None:
            val = fspec.default
        if val is None and fname in cmd.normalize:
            val = cmd.normalize[fname]
        if val is not None:
            types = [fspec.type] if isinstance(fspec.type, str) else fspec.type
            if "integer" in types and isinstance(val, str) and val.isdigit():
                val = int(val)
            elif "boolean" in types and not isinstance(val, bool):
                val = bool(val)
            elif isinstance(val, str) and fname in (cmd.normalize.get("lowercase") or ()):
                val = val.lower()
            result[fname] = val
    return result


def is_masked_secret(value: Any) -> bool:
    """Return True if value looks like an ASA-masked secret (e.g. *****)."""
    return isinstance(value, str) and len(value) >= 3 and set(value) == {"*"}


def records_equal(cmd: CommandSpec, desired: Mapping[str, Any], current: Mapping[str, Any]) -> bool:
    """Compare a normalized desired record with a parsed live record.

    Secret fields displayed as ***** by ASA show running-config are
    treated as matching a non-empty desired secret to prevent false drift.
    """
    all_keys = set(desired) | set(current)
    for key in all_keys:
        fspec = cmd.fields.get(key)
        d_val = desired.get(key)
        c_val = current.get(key)
        if fspec is not None and fspec.secret:
            if d_val and is_masked_secret(c_val):
                continue
        if d_val != c_val:
            return False
    return True


def record_identity(cmd: CommandSpec, record: Mapping[str, Any]) -> tuple[Any, ...]:
    """Return a hashable identity tuple for a record."""
    if cmd.identity:
        return tuple(record.get(k) for k in cmd.identity)
    return tuple(sorted((k, v) for k, v in record.items()))
