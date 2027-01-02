"""Generic cross-section reference registry and offline validator.

Each section plugin declares which of its YAML fields reference items in another
section (for example, access-list, object-network, object-group-network).
During carve validate (and before plan / apply connect to a device),
CARVE resolves every declared reference against the effective merged YAML so
dangling references are caught offline.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from carve.core.models import ValidationIssue

_REGEX_META_CHARS = frozenset("^$*+?[](){}|\\")


@dataclass(frozen=True)
class ExtractedReference:
    """A single reference found in a section's desired YAML."""

    value: str
    item: str
    field: str
    path: str | None = None


@dataclass(frozen=True)
class FieldReference:
    """Declares that a section extracts references targeting target_section."""

    target_section: str
    extractor: Callable[[Any], Iterable[ExtractedReference]]
    target_field: str = "name"


def matches_ignore_pattern(name: str, pattern: str) -> bool:
    """Match an ACL name against an exact name or regex pattern."""
    if not pattern:
        return False
    if any(ch in _REGEX_META_CHARS for ch in pattern):
        try:
            return bool(re.search(pattern, name))
        except re.error:
            return False
    return name == pattern


def extract_access_list_ignore_patterns(desired: Any) -> list[str]:
    """Return configured ignore patterns from mapping-form access-list config."""
    if isinstance(desired, Mapping):
        raw = desired.get("ignore")
        if isinstance(raw, list):
            return [p for p in raw if isinstance(p, str) and p.strip()]
    return []


def extract_declared_names(
    section_name: str,
    desired: Any,
    target_field: str = "name",
) -> set[str]:
    """Return the set of active (non-absent) declared target names in a section."""
    if desired is None:
        return set()

    items: Any = desired
    if isinstance(desired, Mapping):
        for list_key in (
            "acls", "policies", "groups", "records", "bindings", "interfaces", "trustpoints",
            "anyconnect_profiles"
        ):
            if list_key in desired and isinstance(desired[list_key], list):
                items = desired[list_key]
                break

    if isinstance(items, list):
        names: set[str] = set()
        for entry in items:
            if not isinstance(entry, Mapping):
                continue
            if entry.get("state", "present") == "absent":
                continue
            val = entry.get(target_field)
            if isinstance(val, str) and val:
                names.add(val)
        return names

    return set()


def validate_cross_references(
    plugins: Iterable[Any],
    sections: Mapping[str, Any],
    *,
    strict_targets: set[str] | None = None,
    target_sections: set[str] | None = None,
    active_sections: set[str] | None = None,
    host: str | None = None,
) -> list[ValidationIssue]:
    """Validate all declared cross-section references against sections.

    strict_targets: target sections (such as {'access-list'}) that are
    validated even if the target section key is omitted from sections.
    For non-strict targets, validation runs only when target_section is
    present in sections.
    """
    strict = strict_targets if strict_targets is not None else {"access-list"}
    issues: list[ValidationIssue] = []

    acl_ignore = extract_access_list_ignore_patterns(sections.get("access-list"))

    for plugin in plugins:
        sec_name = getattr(plugin, "name", None)
        if not sec_name or sec_name not in sections:
            continue
        if active_sections is not None and sec_name not in active_sections:
            continue
        desired = sections.get(sec_name)
        if desired is None:
            continue

        declared_fn = getattr(plugin, "declared_references", None)
        refs: Iterable[FieldReference] = (
            declared_fn()
            if callable(declared_fn)
            else getattr(plugin, "field_references", ())
        )
        for fref in refs:
            if target_sections is not None and fref.target_section not in target_sections:
                continue
            target_present = (
                fref.target_section in sections and sections.get(fref.target_section) is not None
            )
            if not target_present and fref.target_section not in strict:
                continue

            known = extract_declared_names(
                fref.target_section,
                sections.get(fref.target_section),
                target_field=fref.target_field,
            )

            for extracted in fref.extractor(desired):
                val = extracted.value
                if not val or val in known:
                    continue
                if fref.target_section == "access-list" and any(
                    matches_ignore_pattern(val, pat) for pat in acl_ignore
                ):
                    continue
                if target_present:
                    msg = (
                        f"Section '{sec_name}' item '{extracted.item}' field "
                        f"'{extracted.field}' references {fref.target_section} '{val}', "
                        f"which is not declared in '{fref.target_section}'."
                    )
                else:
                    msg = (
                        f"Section '{sec_name}' item '{extracted.item}' field "
                        f"'{extracted.field}' references {fref.target_section} '{val}', "
                        f"but section '{fref.target_section}' is not declared."
                    )
                issues.append(
                    ValidationIssue(
                        section=sec_name,
                        path=extracted.path,
                        message=msg,
                        host=host,
                    )
                )

    return issues
