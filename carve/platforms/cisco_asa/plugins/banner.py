"""Tier-2 plugin for Cisco ASA login, MOTD, exec, and ASDM banners.

Cisco ASA stores multi-line banners as repeated 'banner <type> <line>' commands,
and sending 'banner <type> <line>' appends to the existing banner rather than
replacing it. Updates therefore emit 'no banner <type>' followed by all desired
lines in order.
"""

from __future__ import annotations

import re
from typing import Any

from carve.core.models import (
    Change,
    ChangeAction,
    ImportedSecret,
    SectionPlan,
    ValidationIssue,
)
from carve.core.plugin import PlanContext, ValidationContext
from carve.platforms.cisco_asa.plugins._common import AsaTier2Plugin
from carve.transport.session import SessionProtocol

BANNER_TYPES: tuple[str, ...] = ("login", "motd", "exec", "asdm")
_BANNER_RE = re.compile(r"^banner (?P<kind>login|motd|exec|asdm) (?P<text>.*)$")


def _normalize_banner(text: str | None) -> str | None:
    if text is None:
        return None
    cleaned = text.replace("\r\n", "\n").rstrip("\n")
    return cleaned if cleaned else None


def parse_banner_config(output: str) -> dict[str, str]:
    """Parse 'show running-config banner' into a {type: text} mapping."""
    grouped: dict[str, list[str]] = {}
    for raw in (output or "").splitlines():
        line = raw.rstrip("\r\n")
        m = _BANNER_RE.match(line)
        if m:
            kind = m.group("kind")
            grouped.setdefault(kind, []).append(m.group("text"))
    return {k: "\n".join(lines) for k, lines in grouped.items()}


class BannerPlugin(AsaTier2Plugin):
    """Tier-2 plugin for Cisco ASA banners (login, motd, exec, asdm)."""

    name = "banner"
    depends_on: tuple[str, ...] = ()

    def schema(self) -> dict[str, Any]:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "CARVE Cisco ASA banner section",
            "description": "Cisco ASA login, MOTD, exec, and ASDM banners (single- or multi-line).",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                kind: {"type": ["string", "null"]} for kind in BANNER_TYPES
            },
        }

    def validate(self, desired: Any, context: ValidationContext) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []
        if desired is None:
            return issues
        if not isinstance(desired, dict):
            return [ValidationIssue(section=self.name, message="banner section must be a mapping")]

        for key, val in desired.items():
            if key not in BANNER_TYPES:
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=str(key),
                        message=(
                            f"Unsupported banner type {key!r} "
                            f"(expected one of {', '.join(BANNER_TYPES)})"
                        ),
                    )
                )
            elif val is not None and not isinstance(val, str):
                issues.append(
                    ValidationIssue(
                        section=self.name,
                        path=str(key),
                        message=f"Banner {key!r} must be a string or null",
                    )
                )
        return issues

    def fetch(self, session: SessionProtocol) -> dict[str, str]:
        output = session.send_command("show running-config banner")
        return parse_banner_config(output)

    def plan(
        self,
        desired: Any,
        current: dict[str, str],
        context: PlanContext,
    ) -> SectionPlan:
        if desired is None:
            return self.empty_plan(self.name)

        cur = current or {}
        changes: list[Change] = []

        for kind in BANNER_TYPES:
            want_text = _normalize_banner(desired.get(kind))
            live_text = _normalize_banner(cur.get(kind))
            if want_text == live_text:
                continue

            target = f"banner {kind}"
            live_lines = (
                [f"banner {kind} {ln}" for ln in live_text.split("\n")] if live_text else []
            )
            want_lines = (
                [f"banner {kind} {ln}" for ln in want_text.split("\n")] if want_text else []
            )

            if want_text and not live_text:
                changes.append(
                    self.make_change(
                        action=ChangeAction.ADD,
                        section=self.name,
                        target=target,
                        commands=want_lines,
                        before=[],
                        after=want_lines,
                        phase="forward",
                    )
                )
            elif want_text and live_text:
                changes.append(
                    self.make_change(
                        action=ChangeAction.UPDATE,
                        section=self.name,
                        target=target,
                        commands=[f"no banner {kind}", *want_lines],
                        before=live_lines,
                        after=want_lines,
                        phase="forward",
                    )
                )
            elif not want_text and live_text:
                changes.append(
                    self.make_change(
                        action=ChangeAction.DELETE,
                        section=self.name,
                        target=target,
                        commands=[f"no banner {kind}"],
                        before=live_lines,
                        after=[],
                        phase="reverse",
                    )
                )

        return SectionPlan(section=self.name, tier=self.tier, changes=changes)

    def export_state(
        self, current: Any, host: str = ""
    ) -> tuple[dict[str, Any] | None, list[ImportedSecret], list[str]]:
        if not isinstance(current, dict):
            return None, [], []
        data = {k: current[k] for k in BANNER_TYPES if current.get(k)}
        return (data if data else None), [], []
