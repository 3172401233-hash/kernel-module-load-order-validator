"""Persistent state: round-trip restore and staleness rejection."""

import os
import tempfile
import unittest

from helpers import RELEASE, make_synth_db
from kmodval.boot import BootLoader
from kmodval.state import ModuleStateStore
from kmodval.trust import Taint, TrustPolicy


def policy():
    return TrustPolicy(expected_taint=Taint.UNSIGNED_MODULE)


class StateStoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = ModuleStateStore(
            os.path.join(self.tmp.name, "state.json")
        )
        self.db, _ = make_synth_db({
            "base": {"deps": []},
            "mid": {"deps": ["base"]},
            "leaf": {"deps": ["mid"]},
        })

    def tearDown(self):
        self.tmp.cleanup()

    def test_round_trip_restores_everything(self):
        loader = BootLoader(self.db, ["leaf"], policy=policy(),
                            state_store=self.store)
        report = loader.boot()
        restored = self.store.restore(
            release=self.db.release, fingerprint=self.db.fingerprint()
        )
        self.assertIsNotNone(restored)
        self.assertEqual(restored["expected_order"], loader.graph.order)
        self.assertEqual(set(restored["loaded"]), set(report.loaded))
        self.assertEqual(restored["taint_mask"], report.taint_mask)
        self.assertEqual(restored["kernel_release"], RELEASE)

    def test_stale_fingerprint_rejected(self):
        loader = BootLoader(self.db, ["leaf"], policy=policy(),
                            state_store=self.store)
        loader.boot()
        self.assertIsNone(
            self.store.restore(release=self.db.release, fingerprint="0" * 64)
        )

    def test_stale_release_rejected(self):
        loader = BootLoader(self.db, ["leaf"], policy=policy(),
                            state_store=self.store)
        loader.boot()
        self.assertIsNone(
            self.store.restore(
                release="0.0.0-other", fingerprint=self.db.fingerprint()
            )
        )

    def test_missing_file_restores_none(self):
        self.assertIsNone(
            self.store.restore(
                release=self.db.release, fingerprint=self.db.fingerprint()
            )
        )

    def test_recover_rebuilds_in_memory_state(self):
        loader = BootLoader(self.db, ["leaf"], policy=policy(),
                            state_store=self.store)
        loader.boot()
        snapshot = self.store.restore(
            release=self.db.release, fingerprint=self.db.fingerprint()
        )
        # Fresh process after a reboot: the kernel is empty, only the
        # dependency bookkeeping comes back from disk.
        restored_loader = BootLoader(self.db, ["leaf"], policy=policy(),
                                     state_store=self.store)
        self.assertEqual(restored_loader.loaded, set())
        report = restored_loader.recover()
        self.assertEqual(restored_loader.graph.order,
                         snapshot["expected_order"])
        self.assertEqual(report.taint_mask, snapshot["taint_mask"])
        self.assertEqual(restored_loader.persisted_loaded,
                         set(snapshot["loaded"]))
        # Verified loading then converges to the same combination.
        restored_loader.boot()
        self.assertEqual(restored_loader.loaded, set(snapshot["loaded"]))


if __name__ == "__main__":
    unittest.main()
