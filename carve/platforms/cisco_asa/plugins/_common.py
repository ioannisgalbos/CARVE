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
