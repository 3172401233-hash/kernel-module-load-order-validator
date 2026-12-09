"""Expected module graph and its unique, explainable load order."""

from __future__ import annotations

import heapq

from .metadata import ModuleMetadataDB


class DependencyCycleError(Exception):
    def __init__(self, cycle: list[str]):
        self.cycle = cycle
        super().__init__("dependency cycle: " + " -> ".join(cycle))


class ExpectedGraph:
    """Dependency closure of the declared target modules.

    The load order is produced by Kahn's algorithm with a lexicographic
    tie-break, so for a given metadata fingerprint the order is unique
    and every step can be explained ("loaded X because target Y depends
    on it").
    """

    def __init__(self, db: ModuleMetadataDB, targets: list[str]):
        self.db = db
        self.targets = list(targets)
        self.members: set[str] = set()
        self.edges: dict[str, set[str]] = {}       # module -> deps
        self.reverse: dict[str, set[str]] = {}     # module -> dependents
        self.reason: dict[str, str] = {}           # module -> why it is expected
        self._build()
        self.order: list[str] = self._topological_order()

    def _build(self) -> None:
        stack = list(self.targets)
        for target in self.targets:
            self.reason.setdefault(target, "declared target")
        while stack:
            name = stack.pop()
            if name in self.members:
                continue
            info = self.db.modules.get(name)
            if info is None:
                raise KeyError(f"unknown module: {name}")
            if info.builtin:
                self.reason.setdefault(name, "built into kernel")
                continue
            self.members.add(name)
            deps = set(info.deps)
            self.edges.setdefault(name, set()).update(deps)
            for dep in deps:
                self.reverse.setdefault(dep, set()).add(name)
                self.reason.setdefault(dep, f"dependency of {name}")
                stack.append(dep)

    def _topological_order(self) -> list[str]:
        indegree = {name: len(self.edges.get(name, ())) for name in self.members}
        ready = [name for name, degree in indegree.items() if degree == 0]
        heapq.heapify(ready)
        order: list[str] = []
        while ready:
            name = heapq.heappop(ready)
            order.append(name)
            for dependent in sorted(self.reverse.get(name, ())):
                if dependent not in indegree:
                    continue
                indegree[dependent] -= 1
                if indegree[dependent] == 0:
                    heapq.heappush(ready, dependent)
        if len(order) != len(self.members):
            remaining = [n for n in self.members if n not in set(order)]
            raise DependencyCycleError(sorted(remaining))
        return order

    def dependent_chain(self, name: str) -> set[str]:
        """The module itself plus everything that (transitively) needs it."""
        chain = {name}
        stack = [name]
        while stack:
            current = stack.pop()
            for dependent in self.reverse.get(current, ()):
                if dependent not in chain:
                    chain.add(dependent)
                    stack.append(dependent)
        return chain

    def explain(self, name: str) -> str:
        return self.reason.get(name, "not part of the expected graph")
