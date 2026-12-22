"""Two-phase dependency DAG.

Each section declares ``depends_on``. Phase 1 (forward, topological order,
dependencies first) applies adds and updates; phase 2 (reverse topological
order, dependants first) applies deletes.
"""

from __future__ import annotations

import heapq
from collections.abc import Iterable, Mapping

from carve.core.errors import DependencyError


class DependencyDAG:
    """Directed acyclic graph of section dependencies."""

    def __init__(self, dependencies: Mapping[str, Iterable[str]] | None = None) -> None:
        self._deps: dict[str, set[str]] = {}
        self._known: set[str] = set()
        for name, deps in (dependencies or {}).items():
            self.add(name, deps)

    @classmethod
    def from_plugins(
        cls, plugins: Iterable[object], *, ignore_missing: bool = False
    ) -> DependencyDAG:
        plugin_list = list(plugins)
        known = {p.name for p in plugin_list}  # type: ignore[attr-defined]
        dag = cls()
        for plugin in plugin_list:
            # type: ignore[attr-defined]
            deps = tuple(getattr(plugin, "depends_on", ()) or ())
            if ignore_missing:
                deps = tuple(d for d in deps if d in known)
            dag.add(plugin.name, deps)  # type: ignore[attr-defined]
        return dag

    def add(self, name: str, depends_on: Iterable[str] = ()) -> None:
        deps = set(depends_on)
        if name in deps:
            raise DependencyError(f"Section {name!r} cannot depend on itself")
        self._deps.setdefault(name, set()).update(deps)
        self._known.add(name)

    @property
    def sections(self) -> list[str]:
        return sorted(self._known)

    def dependencies_of(self, name: str) -> set[str]:
        return set(self._deps.get(name, set()))

    def validate(self) -> None:
        """Raise ``DependencyError`` on missing dependencies or cycles."""
        missing: list[str] = []
        for name in sorted(self._deps):
            for dep in sorted(self._deps[name]):
                if dep not in self._known:
                    missing.append(f"{name!r} depends on unknown section {dep!r}")
        if missing:
            raise DependencyError("Missing dependencies: " + "; ".join(missing))
        cycle = self._find_cycle()
        if cycle:
            raise DependencyError("Dependency cycle detected: " + " -> ".join(cycle))

    def _find_cycle(self) -> list[str] | None:
        WHITE, GREY, BLACK = 0, 1, 2
        color = dict.fromkeys(self._known, WHITE)
        stack: list[str] = []

        def visit(node: str) -> list[str] | None:
            color[node] = GREY
            stack.append(node)
            for dep in sorted(self._deps.get(node, ())):
                if dep not in color:
                    continue
                if color[dep] == GREY:
                    return stack[stack.index(dep) :] + [dep]
                if color[dep] == WHITE:
                    found = visit(dep)
                    if found:
                        return found
            stack.pop()
            color[node] = BLACK
            return None

        for node in sorted(self._known):
            if color[node] == WHITE:
                found = visit(node)
                if found:
                    return found
        return None

    def _closure(self, sections: Iterable[str] | None) -> set[str]:
        if sections is None:
            return set(self._known)
        selected = list(sections)
        unknown = sorted(s for s in selected if s not in self._known)
        if unknown:
            raise DependencyError("Unknown section(s): " + ", ".join(repr(s) for s in unknown))
        result: set[str] = set()
        todo = list(selected)
        while todo:
            node = todo.pop()
            if node in result:
                continue
            result.add(node)
            todo.extend(self._deps.get(node, ()))
        return result

    def forward_order(self, sections: Iterable[str] | None = None) -> list[str]:
        """Topological order (dependencies first) for adds and updates.

        When ``sections`` is given, transitive dependencies are included.
        Ties are broken alphabetically for deterministic output.
        """
        self.validate()
        nodes = self._closure(sections)
        indegree = {n: 0 for n in nodes}
        dependants: dict[str, list[str]] = {n: [] for n in nodes}
        for node in nodes:
            for dep in self._deps.get(node, ()):
                if dep in nodes:
                    indegree[node] += 1
                    dependants[dep].append(node)
        ready = [n for n, d in indegree.items() if d == 0]
        heapq.heapify(ready)
        order: list[str] = []
        while ready:
            node = heapq.heappop(ready)
            order.append(node)
            for child in dependants[node]:
                indegree[child] -= 1
                if indegree[child] == 0:
                    heapq.heappush(ready, child)
        if len(order) != len(nodes):  # pragma: no cover - validate() catches cycles first
            raise DependencyError("Dependency cycle detected")
        return order

    def reverse_order(self, sections: Iterable[str] | None = None) -> list[str]:
        """Reverse topological order (dependants first) for deletes."""
        return list(reversed(self.forward_order(sections)))
