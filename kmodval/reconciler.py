"""Reconcile the actual loaded set back to the expected combination."""

from __future__ import annotations

from dataclasses import dataclass, field

from .graph import ExpectedGraph


@dataclass
class RecoveryPlan:
    """Deterministic plan to reach the unique expected combination."""

    to_unload: list = field(default_factory=list)
    to_load: list = field(default_factory=list)
    blocked: dict = field(default_factory=dict)
    keep: list = field(default_factory=list)

    def is_noop(self) -> bool:
        return not self.to_unload and not self.to_load and not self.blocked


class Reconciler:
    def __init__(self, graph: ExpectedGraph):
        self.graph = graph

    def plan(self, actual_loaded: set, blocked: dict | None = None) -> RecoveryPlan:
        """Diff expected vs actual into an explainable recovery plan.

        * unexpected modules unload in reverse topological order
          (dependents first), the only safe unload direction;
        * missing expected modules load in topological order;
        * blocked modules (and their dependent chains) stay absent and
          are reported with their reason instead of being substituted.
        """
        blocked = dict(blocked or {})
        expected = set(self.graph.members) - set(blocked)
        actual = set(actual_loaded) & set(self.graph.members)
        unexpected = set(actual_loaded) - set(self.graph.members)
        order = self.graph.order
        rank = {name: index for index, name in enumerate(order)}
        to_load = [name for name in order if name in expected - actual]
        unloadable = unexpected | (set(self.graph.members) & set(actual_loaded) - expected)
        to_unload = sorted(unloadable, key=lambda n: rank.get(n, len(rank)), reverse=True)
        keep = [name for name in order if name in expected & actual]
        return RecoveryPlan(
            to_unload=to_unload,
            to_load=to_load,
            blocked=blocked,
            keep=keep,
        )
