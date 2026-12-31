"""Shared utilities for Cisco ASA Tier-2 specialized plugins."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from carve.core.models import (
    REDACTED,
    Change,
    ChangeAction,
    SectionPlan,
    SectionVerifyResult,
)
from carve.core.plugin import BaseSectionPlugin, PlanContext
from carve.transport.session import SessionProtocol

ASA_MASK_RE = re.compile(r"^\*{3,}$")
SECRET_REF_RE = re.compile(r"^\{\{\s*secret:.*\}\}$")


def is_valid_ipv4(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def is_valid_ipv6(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.IPv6Address(value)
        return True
    except ValueError:
        return False


def is_valid_netmask(value: Any) -> bool:
    if not isinstance(value, str) or "." not in value:
        return False
    try:
        ipaddress.IPv4Network(f"0.0.0.0/{value}", strict=False)
        return True
    except ValueError:
        return False


def is_valid_ipv6_prefix(value: Any) -> bool:
    if not isinstance(value, str) or "/" not in value:
        return False
    try:
        ipaddress.IPv6Interface(value)
        return True
    except ValueError:
        return False


def is_asa_masked(value: str | None) -> bool:
    """Return True if a live ASA value is redacted as asterisks (e.g. *****)."""
    return bool(value and ASA_MASK_RE.match(value.strip()))


def is_secret_ref(value: Any) -> bool:
    return isinstance(value, str) and bool(SECRET_REF_RE.match(value.strip()))


def secrets_match(desired: str | None, live: str | None) -> bool:
    """Compare a desired secret against live ASA output (treating ***** as matching)."""
    if desired is None and live is None:
        return True
    if desired is None or live is None:
        return False
    if is_asa_masked(live):
        return True
    return desired == live


def mask_command(command: str, secret: str | None) -> str:
    """Mask a secret value inside a CLI command for display/plan storage."""
    if not secret or is_asa_masked(secret):
        return command
    return command.replace(secret, REDACTED)


def parse_indented_blocks(
    output: str,
    header_prefix: str,
) -> list[tuple[str, list[str]]]:
    """Parse Cisco ASA hierarchical blocks starting with header_prefix.

    Returns a list of (header_line, [indented_child_lines_stripped]).
    """
    blocks: list[tuple[str, list[str]]] = []
    current_header: str | None = None
    current_children: list[str] = []

    for raw in (output or "").splitlines():
        line = raw.rstrip()
        if not line or line.strip() == "!":
            if current_header is not None:
                blocks.append((current_header, current_children))
                current_header = None
                current_children = []
            continue
        if not line[0].isspace():
            if current_header is not None:
                blocks.append((current_header, current_children))
                current_header = None
                current_children = []
            if line.startswith(header_prefix):
                current_header = line.strip()
                current_children = []
        elif current_header is not None:
            current_children.append(line.strip())

    if current_header is not None:
        blocks.append((current_header, current_children))
    return blocks


class AsaTier2Plugin(BaseSectionPlugin):
    """Base class for Cisco ASA Tier-2 plugins with standard verify support."""

    platform = "cisco_asa"
    tier = 2

    def verify(self, desired: Any, session: SessionProtocol) -> SectionVerifyResult:
        current = self.fetch(session)
        sp: SectionPlan = self.plan(desired, current, PlanContext())
        drift = [c for c in sp.changes if c.action != ChangeAction.NOOP]
        return SectionVerifyResult(section=self.name, in_sync=not drift, drift=drift)

    @staticmethod
    def empty_plan(section: str) -> SectionPlan:
        return SectionPlan(section=section, tier=2, changes=[])

    @staticmethod
    def make_change(
        *,
        action: ChangeAction,
        section: str,
        target: str,
        commands: list[str],
        before: list[str] | None = None,
        after: list[str] | None = None,
        phase: str | None = None,
        risks: list[Any] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> Change:
        kwargs: dict[str, Any] = {
            "action": action,
            "section": section,
            "target": target,
            "commands": commands,
            "before": before or [],
            "after": after or [],
            "risks": risks or [],
        }
        if phase is not None:
            kwargs["phase"] = phase
        if metadata:
            kwargs["metadata"] = metadata
        return Change(**kwargs)


_OPT_REGEX_META = frozenset("^$*+?[](){}|\\")


def validate_authoritative_mapping(
    section: str,
    desired: Any,
    list_key: str,
    *,
    allow_confirm_remove: bool = False,
) -> tuple[list[Any] | None, str, list[Any]]:
    """Validate list-form or mapping-form authoritative section input.

    Returns (items_or_None, path_prefix, issues).
    """
    from carve.core.models import ValidationIssue

    issues: list[ValidationIssue] = []
    if isinstance(desired, list):
        return desired, "", issues
    if not isinstance(desired, dict):
        issues.append(
            ValidationIssue(
                section=section,
                message=f"{section} section must be a list or mapping",
            )
        )
        return None, "", issues

    allowed = {"prune_unmanaged", "ignore", list_key}
    if allow_confirm_remove:
        allowed.add("confirm_remove")
    for key in desired:
        if key not in allowed:
            issues.append(
                ValidationIssue(
                    section=section,
                    path=str(key),
                    message=f"Unknown {section} option {key!r}",
                )
            )
    if "prune_unmanaged" in desired and not isinstance(desired["prune_unmanaged"], bool):
        issues.append(
            ValidationIssue(
                section=section,
                path="prune_unmanaged",
                message="prune_unmanaged must be a boolean",
            )
        )
    if "ignore" in desired:
        ign = desired["ignore"]
        if not isinstance(ign, list):
            issues.append(
                ValidationIssue(
                    section=section,
                    path="ignore",
                    message="ignore must be a list of names or regex patterns",
                )
            )
        else:
            for iidx, pat in enumerate(ign):
                if not isinstance(pat, str) or not pat.strip():
                    issues.append(
                        ValidationIssue(
                            section=section,
                            path=f"ignore[{iidx}]",
                            message="ignore pattern must be a non-empty string",
                        )
                    )
                elif any(ch in _OPT_REGEX_META for ch in pat):
                    try:
                        re.compile(pat)
                    except re.error as exc:
                        issues.append(
                            ValidationIssue(
                                section=section,
                                path=f"ignore[{iidx}]",
                                message=f"Invalid ignore regex {pat!r}: {exc}",
                            )
                        )
    if allow_confirm_remove and "confirm_remove" in desired:
        cr = desired["confirm_remove"]
        if not isinstance(cr, list) or not all(isinstance(x, str) and x.strip() for x in cr):
            issues.append(
                ValidationIssue(
                    section=section,
                    path="confirm_remove",
                    message="confirm_remove must be a list of non-empty strings",
                )
            )

    raw_items = desired.get(list_key, [])
    if not isinstance(raw_items, list):
        issues.append(
            ValidationIssue(
                section=section,
                path=list_key,
                message=f"{list_key} must be a list",
            )
        )
        return None, list_key, issues
    return raw_items, list_key, issues


def unpack_authoritative(
    desired: Any,
    list_key: str,
) -> tuple[list[dict[str, Any]], bool, list[str]]:
    """Return (items, prune_unmanaged, ignore_patterns) from list or mapping form."""
    if isinstance(desired, list):
        return desired, True, []
    if isinstance(desired, dict):
        items = list(desired.get(list_key) or [])
        prune = bool(desired.get("prune_unmanaged", True))
        ignore = [p for p in (desired.get("ignore") or []) if isinstance(p, str)]
        return items, prune, ignore
    return [], True, []
