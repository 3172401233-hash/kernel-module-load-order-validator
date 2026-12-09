"""Acceptance: repeated boots with fault injection on real metadata.

Covers the required budgets:

* zero erroneous module loads and zero unexpected taints, always;
* fault recovery completes within 10 seconds;
* dependency resolution adds at most 20% to normal boot latency;
* in-memory dependency state is fully restored across reboots.
"""

import os
import tempfile
import unittest

from helpers import make_synth_db, real_db, requires_real_metadata
from kmodval.boot import BootLoader, Fault
from kmodval.state import ModuleStateStore
from kmodval.trust import PolicyMode, Taint, TrustPolicy

RECOVERY_BUDGET_S = 10.0
RESOLUTION_OVERHEAD = 0.20


def distro_policy():
    return TrustPolicy(
        mode=PolicyMode.DISTRO, expected_taint=Taint.UNSIGNED_MODULE
    )


@requires_real_metadata
class RealBootScenarioTest(unittest.TestCase):
    """Repeated boots against the running kernel's real metadata."""

    TARGETS = ["kvm_intel", "kvm_amd", "msr", "kheaders"]

    @classmethod
    def setUpClass(cls):
        cls.db = real_db()

    def make_loader(self, tmpdir):
        store = ModuleStateStore(os.path.join(tmpdir, "state.json"))
        return BootLoader(self.db, self.TARGETS, policy=distro_policy(),
                          state_store=store)

    def assert_clean(self, report):
        self.assertEqual(report.erroneous_loads, [])
        self.assertEqual(report.unexpected_taints, [])
        self.assertTrue(report.ok)

    def test_normal_boot_zero_errors_zero_taint(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = self.make_loader(tmp).boot()
            self.assert_clean(report)
            self.assertIn("kvm", report.loaded)
            self.assertIn("irqbypass", report.loaded)

    def test_signature_failure_blocks_chain_no_substitute(self):
        with tempfile.TemporaryDirectory() as tmp:
            loader = self.make_loader(tmp)
            faults = [Fault(kind="signature", module="kvm", at_boot=0)]
            report = loader.boot(boot_index=0, faults=faults)
            self.assert_clean(report)
            for name in ("kvm", "kvm_intel", "kvm_amd"):
                self.assertIn(name, report.blocked)
                self.assertNotIn(name, report.loaded)
            self.assertIn("irqbypass", report.loaded)
            self.assertIn("msr", report.loaded)

    def test_init_crash_blocks_dependents(self):
        with tempfile.TemporaryDirectory() as tmp:
            loader = self.make_loader(tmp)
            faults = [Fault(kind="crash", module="irqbypass", at_boot=0)]
            report = loader.boot(boot_index=0, faults=faults)
            self.assert_clean(report)
            for name in ("irqbypass", "kvm", "kvm_intel", "kvm_amd"):
                self.assertIn(name, report.blocked)
                self.assertNotIn(name, loader.loaded)

    def test_repeated_boots_with_faults_and_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            faults = [
                Fault(kind="signature", module="kvm", at_boot=2),
                Fault(kind="crash", module="msr", at_boot=4),
                Fault(kind="signature", module="irqbypass", at_boot=6),
            ]
            for index in range(8):
                with self.subTest(boot=index):
                    # Every boot is a fresh loader: memory is rebuilt
                    # from persisted state, then loading resumes.
                    loader = self.make_loader(tmp)
                    recovery = loader.recover(boot_index=index)
                    self.assert_clean(recovery)
                    self.assertLessEqual(
                        recovery.recover_ms / 1000.0, RECOVERY_BUDGET_S
                    )
                    report = loader.boot(boot_index=index, faults=faults)
                    self.assert_clean(report)
                    self.assertLessEqual(
                        (recovery.recover_ms + report.total_ms) / 1000.0,
                        RECOVERY_BUDGET_S,
                    )
            # After the faults stop, the system converges back to the
            # unique full combination.
            final = self.make_loader(tmp)
            final.recover(boot_index=99)
            final.boot(boot_index=99)
            self.assertEqual(final.loaded, set(final.graph.members))

    def test_state_fully_restored_after_reboot(self):
        with tempfile.TemporaryDirectory() as tmp:
            loader = self.make_loader(tmp)
            loader.boot()
            store = ModuleStateStore(os.path.join(tmp, "state.json"))
            snapshot = store.restore(release=self.db_release(),
                                     fingerprint=self.db.fingerprint())
            self.assertIsNotNone(snapshot)
            restored = self.make_loader(tmp)
            self.assertEqual(restored.loaded, set())
            restored.recover()
            self.assertEqual(restored.graph.order, snapshot["expected_order"])
            self.assertEqual(restored.blocked, {})
            self.assertEqual(int(restored.trust.taint_mask),
                             snapshot["taint_mask"])
            self.assertEqual(set(restored.trust.decisions),
                             set(snapshot["decisions"]))
            self.assertEqual(restored.persisted_loaded,
                             set(snapshot["loaded"]))
            # Verified loading converges to the identical combination.
            restored.boot()
            self.assertEqual(restored.loaded, set(snapshot["loaded"]))

    def db_release(self):
        return self.db.release

    def test_unique_explainable_combination(self):
        orders = set()
        loader = None
        for _ in range(5):
            loader = BootLoader(self.db, self.TARGETS, policy=distro_policy())
            orders.add(tuple(loader.graph.order))
        self.assertEqual(len(orders), 1)
        for name in loader.graph.order:
            self.assertTrue(loader.graph.explain(name))


class PerformanceBudgetTest(unittest.TestCase):
    """Latency budgets on a large synthetic module set."""

    @staticmethod
    def big_spec(count=400):
        spec = {}
        for index in range(count):
            deps = []
            if index >= 1:
                deps.append(f"mod_{index - 1:04d}")
            if index >= 7:
                deps.append(f"mod_{index - 7:04d}")
            spec[f"mod_{index:04d}"] = {"deps": deps}
        return spec

    def test_resolution_overhead_within_20_percent(self):
        db, _tmp = make_synth_db(self.big_spec())
        targets = [f"mod_{i:04d}" for i in range(0, 400, 3)]
        loader = BootLoader(db, targets, policy=distro_policy(),
                            load_delay_s=0.0005)
        report = loader.boot()
        self.assertTrue(report.ok)
        self.assertGreater(report.load_ms, 0)
        overhead = report.resolve_ms / report.load_ms
        self.assertLessEqual(overhead, RESOLUTION_OVERHEAD)

    def test_recovery_within_10_seconds(self):
        db, _tmp = make_synth_db(self.big_spec())
        targets = [f"mod_{i:04d}" for i in range(0, 400, 3)]
        with tempfile.TemporaryDirectory() as tmp:
            loader = BootLoader(
                db, targets, policy=distro_policy(),
                state_store=ModuleStateStore(os.path.join(tmp, "state.json")),
                load_delay_s=0.0005,
            )
            loader.boot(faults=[Fault(kind="signature",
                                      module="mod_0100", at_boot=0)])
            # Reboot: fresh loader recovers state, then finishes loading.
            restored = BootLoader(
                db, targets, policy=distro_policy(),
                state_store=ModuleStateStore(os.path.join(tmp, "state.json")),
                load_delay_s=0.0005,
            )
            recovery = restored.recover()
            followup = restored.boot(boot_index=1)
            self.assertTrue(recovery.ok)
            self.assertTrue(followup.ok)
            total_s = (recovery.recover_ms + followup.total_ms) / 1000.0
            self.assertLessEqual(total_s, RECOVERY_BUDGET_S)
            self.assertEqual(restored.loaded, set(restored.graph.members))


if __name__ == "__main__":
    unittest.main()
