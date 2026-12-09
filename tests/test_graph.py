"""Expected graph: unique explainable order, chains, cycle detection."""

import unittest

from helpers import make_synth_db
from kmodval.graph import DependencyCycleError, ExpectedGraph


def synth_spec():
    return {
        "base": {"deps": []},
        "mid": {"deps": ["base"]},
        "leaf_a": {"deps": ["mid"]},
        "leaf_b": {"deps": ["mid", "base"]},
        "solo": {"deps": []},
    }


class ExpectedGraphTest(unittest.TestCase):
    def setUp(self):
        self.db, self._tmp = make_synth_db(synth_spec())

    def test_order_respects_dependencies(self):
        graph = ExpectedGraph(self.db, ["leaf_a", "leaf_b"])
        position = {name: i for i, name in enumerate(graph.order)}
        self.assertLess(position["base"], position["mid"])
        self.assertLess(position["mid"], position["leaf_a"])
        self.assertLess(position["mid"], position["leaf_b"])
        self.assertNotIn("solo", graph.members)

    def test_order_is_unique_across_builds(self):
        orders = {
            tuple(ExpectedGraph(self.db, ["leaf_b", "leaf_a"]).order)
            for _ in range(20)
        }
        self.assertEqual(len(orders), 1)

    def test_target_order_does_not_change_result(self):
        first = ExpectedGraph(self.db, ["leaf_a", "leaf_b"]).order
        second = ExpectedGraph(self.db, ["leaf_b", "leaf_a"]).order
        self.assertEqual(first, second)

    def test_dependent_chain(self):
        graph = ExpectedGraph(self.db, ["leaf_a", "leaf_b"])
        self.assertEqual(
            graph.dependent_chain("base"), {"base", "mid", "leaf_a", "leaf_b"}
        )
        self.assertEqual(graph.dependent_chain("leaf_a"), {"leaf_a"})

    def test_explain_reason(self):
        graph = ExpectedGraph(self.db, ["leaf_a"])
        self.assertEqual(graph.explain("leaf_a"), "declared target")
        self.assertIn("dependency of", graph.explain("base"))

    def test_cycle_detected(self):
        db, _ = make_synth_db({
            "a": {"deps": ["b"]},
            "b": {"deps": ["a"]},
        })
        with self.assertRaises(DependencyCycleError):
            ExpectedGraph(db, ["a"])

    def test_unknown_target_raises(self):
        with self.assertRaises(KeyError):
            ExpectedGraph(self.db, ["does_not_exist"])


if __name__ == "__main__":
    unittest.main()
