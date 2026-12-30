"""Platform-neutral indentation-based running-config tree parser.

Parses CLI running configurations (Cisco ASA, IOS/IOS-XE, Huawei VRP, etc.)
into a recursive tree of parent lines and indented child lines.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field


def normalize_line(line: str) -> str:
    """Strip carriage returns and trailing whitespace, preserving leading indent."""
    return line.rstrip("\r\n \t")


@dataclass
class ConfigNode:
    """A single CLI line in a running-config tree and its indented children."""

    line: str
    indent: int = 0
    children: list[ConfigNode] = field(default_factory=list)

    def render(self, indent_unit: str = " ", depth: int = 0) -> list[str]:
        """Render this node and its subtree back into indented CLI lines."""
        prefix = indent_unit * depth
        out = [f"{prefix}{self.line}"]
        for child in self.children:
            out.extend(child.render(indent_unit=indent_unit, depth=depth + 1))
        return out

    def iter_lines(self) -> Iterator[str]:
        """Yield this node's line and all descendant lines in pre-order."""
        yield self.line
        for child in self.children:
            yield from child.iter_lines()

    def child_map(self) -> dict[str, ConfigNode]:
        """Map direct child line text to its ConfigNode (merging duplicates if any)."""
        mapping: dict[str, ConfigNode] = {}
        for child in self.children:
            if child.line in mapping:
                existing = mapping[child.line]
                mapping[child.line] = ConfigNode(
                    line=existing.line,
                    indent=existing.indent,
                    children=[*existing.children, *child.children],
                )
            else:
                mapping[child.line] = child
        return mapping


@dataclass
class ConfigTree:
    """Top-level parsed running configuration."""

    roots: list[ConfigNode] = field(default_factory=list)

    def find_roots(self, line: str) -> list[ConfigNode]:
        """Return all root nodes whose line text equals line."""
        target = line.strip()
        return [node for node in self.roots if node.line == target]

    def merged_root(self, line: str) -> ConfigNode | None:
        """Return a root node matching line, merging children if repeated."""
        matches = self.find_roots(line)
        if not matches:
            return None
        if len(matches) == 1:
            return matches[0]
        merged_children: list[ConfigNode] = []
        for m in matches:
            merged_children.extend(m.children)
        return ConfigNode(line=matches[0].line, indent=matches[0].indent, children=merged_children)

    def has_root(self, line: str) -> bool:
        target = line.strip()
        return any(node.line == target for node in self.roots)

    def root_lines(self) -> set[str]:
        return {node.line for node in self.roots}

    def total_lines(self) -> int:
        return sum(sum(1 for _ in root.iter_lines()) for root in self.roots)


def parse_config_tree(
    text: str,
    *,
    ephemeral_patterns: Iterable[re.Pattern[str]] = (),
) -> ConfigTree:
    """Parse indented CLI configuration text into a ConfigTree.

    Blank lines and lines matching any pattern in ephemeral_patterns are
    skipped. Indentation is measured by leading space count (tabs expanded to
    single spaces for consistent nesting).
    """
    patterns = tuple(ephemeral_patterns)
    tree = ConfigTree()
    stack: list[tuple[int, ConfigNode]] = []

    for raw in (text or "").splitlines():
        cleaned = normalize_line(raw)
        if not cleaned or not cleaned.strip():
            continue
        stripped = cleaned.lstrip(" \t")
        if any(p.search(stripped) for p in patterns):
            continue

        leading = cleaned[: len(cleaned) - len(stripped)]
        indent = len(leading.replace("\t", " "))

        node = ConfigNode(line=stripped, indent=indent)

        while stack and stack[-1][0] >= indent:
            stack.pop()

        if not stack:
            tree.roots.append(node)
        else:
            stack[-1][1].children.append(node)

        stack.append((indent, node))

    return tree
