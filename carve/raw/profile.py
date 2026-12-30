"""Platform-neutral profile contract for the raw-CLI base layer.

Platform modules (e.g. carve/platforms/cisco_asa/raw.py,
carve/platforms/cisco_ios/raw.py) supply a RawPlatformProfile defining
ephemeral lines, section ownership rules, negation overrides,
management-access guards, and secret masking patterns.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from carve.core.models import REDACTED
from carve.generic.spec import Tier1Spec

DEFAULT_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)(\b(?:password|passwd|secret|shared-secret|pre-shared-key|preshared-key|"
        r"authentication-key|auth-key|priv-key|key|community)\s+(?:\d\s+)?)(\S+)"
    ),
)

DEFAULT_MGMT_ACCESS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)^(?:no\s+)?ssh\b"),
    re.compile(r"(?i)^(?:no\s+)?http\b"),
    re.compile(r"(?i)^(?:no\s+)?aaa\s+authentication\b"),
    re.compile(r"(?i)^(?:no\s+)?username\b"),
    re.compile(r"(?i)^(?:no\s+)?enable(?:\s+password|\s+secret)?\b"),
    re.compile(r"(?i)^(?:no\s+)?interface\s+(?:Management|Mgmt)\S*"),
    re.compile(r"(?i)^(?:no\s+)?management-only\b"),
    re.compile(r"(?i)^(?:no\s+)?nameif\s+management\b"),
    re.compile(r"(?i)^(?:no\s+)?crypto\s+key\b"),
)


@dataclass(frozen=True)
class OwnershipRule:
    """Declares that CLI lines matching pattern belong to section."""

    section: str
    pattern: re.Pattern[str]
    match_negated: bool = True

    def matches(self, line: str) -> bool:
        stripped = line.strip()
        if self.pattern.search(stripped):
            return True
        if self.match_negated and stripped.lower().startswith("no "):
            positive = stripped[3:].lstrip()
            if self.pattern.search(positive):
                return True
        return False


@dataclass(frozen=True)
class NegationRule:
    """Overrides default 'no <line>' negation for a CLI syntax quirk."""

    pattern: re.Pattern[str]
    replacement: str
    note: str = ""

    def apply(self, line: str) -> str | None:
        stripped = line.strip()
        if not self.pattern.match(stripped):
            return None
        return self.pattern.sub(self.replacement, stripped, count=1)


def ownership_rules_from_specs(specs: Iterable[Tier1Spec]) -> list[OwnershipRule]:
    """Auto-derive ownership rules from all Tier-1 declarative specs.

    Every top-level command regex in spec.commands and every top-level
    parent regex in spec.block.parent becomes an OwnershipRule for spec.section.
    """
    rules: list[OwnershipRule] = []
    for spec in specs:
        for cmd in spec.commands:
            rules.append(
                OwnershipRule(
                    section=spec.section,
                    pattern=re.compile(cmd.match),
                    match_negated=True,
                )
            )
        if spec.block is not None:
            rules.append(
                OwnershipRule(
                    section=spec.section,
                    pattern=re.compile(spec.block.parent.match),
                    match_negated=True,
                )
            )
    return rules


@dataclass(frozen=True)
class RawPlatformProfile:
    """Per-platform rules consumed by carve.raw.plugin.RawCliPlugin."""

    platform: str
    show_command: str = "show running-config"
    exit_command: str = "exit"
    indent_unit: str = " "
    ephemeral_patterns: tuple[re.Pattern[str], ...] = ()
    ownership_rules: tuple[OwnershipRule, ...] = ()
    negation_overrides: tuple[NegationRule, ...] = ()
    mgmt_access_patterns: tuple[re.Pattern[str], ...] = DEFAULT_MGMT_ACCESS_PATTERNS
    secret_patterns: tuple[re.Pattern[str], ...] = DEFAULT_SECRET_PATTERNS

    def is_ephemeral(self, line: str) -> bool:
        stripped = line.strip()
        return any(p.search(stripped) for p in self.ephemeral_patterns)

    def owner_of(self, line: str) -> str | None:
        """Return the Tier-1/Tier-2 section name that owns line, or None."""
        stripped = line.strip()
        if not stripped:
            return None
        for rule in self.ownership_rules:
            if rule.matches(stripped):
                return rule.section
        return None

    def negate(self, line: str) -> str:
        """Return the negated CLI form for line."""
        stripped = line.strip()
        for rule in self.negation_overrides:
            res = rule.apply(stripped)
            if res is not None:
                return res
        if stripped.lower().startswith("no "):
            return stripped[3:].lstrip()
        return f"no {stripped}"

    def touches_mgmt_access(self, lines: Iterable[str]) -> bool:
        """Return True if any line in lines touches management access."""
        for line in lines:
            stripped = line.strip()
            if any(p.search(stripped) for p in self.mgmt_access_patterns):
                return True
        return False

    def mask_line(self, line: str) -> str:
        """Mask secret tokens in a single CLI line."""
        masked = line
        for pattern in self.secret_patterns:
            masked = pattern.sub(lambda m: m.group(1) + REDACTED, masked)
        return masked

    def mask_text(self, text: str) -> str:
        """Mask secret tokens across multi-line CLI output."""
        if not text:
            return text
        return "\n".join(self.mask_line(ln) for ln in text.splitlines())

    def extract_secret_token(self, line: str) -> tuple[str, str] | None:
        """If line contains a secret token, return (prefix_with_keyword, secret_value)."""
        for pattern in self.secret_patterns:
            m = pattern.search(line)
            if m:
                return m.group(1), m.group(2)
        return None
