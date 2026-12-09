"""Trust policy decisions and taint accounting."""

import unittest

from helpers import make_synth_db
from kmodval.trust import PolicyMode, Taint, TrustPolicy, TrustState


def spec():
    return {
        "signed_ok": {"sig_ok": True},
        "unsigned_intree": {"sig_ok": None, "intree": True},
        "unsigned_out_of_tree": {"sig_ok": None, "intree": False},
        "bad_signer": {"sig_ok": True, "signer": "Mallory Keys"},
        "proprietary": {"sig_ok": True, "license": "Proprietary"},
    }


class TrustPolicyTest(unittest.TestCase):
    def setUp(self):
        self.db, self._tmp = make_synth_db(spec())

    def evaluate(self, policy, name):
        return TrustState(policy).evaluate(self.db.modules[name])

    def test_strict_mode(self):
        policy = TrustPolicy(mode=PolicyMode.STRICT)
        self.assertTrue(self.evaluate(policy, "signed_ok").allowed)
        self.assertFalse(self.evaluate(policy, "unsigned_intree").allowed)
        self.assertFalse(self.evaluate(policy, "unsigned_out_of_tree").allowed)

    def test_distro_mode(self):
        policy = TrustPolicy(mode=PolicyMode.DISTRO)
        self.assertTrue(self.evaluate(policy, "signed_ok").allowed)
        self.assertTrue(self.evaluate(policy, "unsigned_intree").allowed)
        self.assertFalse(self.evaluate(policy, "unsigned_out_of_tree").allowed)

    def test_trusted_signers(self):
        policy = TrustPolicy(
            mode=PolicyMode.STRICT, trusted_signers=frozenset({"Distro CA"})
        )
        self.assertFalse(self.evaluate(policy, "bad_signer").allowed)

    def test_unsigned_taint_recorded(self):
        state = TrustState(TrustPolicy(mode=PolicyMode.DISTRO))
        decision = state.evaluate(self.db.modules["unsigned_intree"])
        self.assertTrue(decision.allowed)
        self.assertTrue(state.taint_mask & Taint.UNSIGNED_MODULE)

    def test_unexpected_taint_flagged(self):
        state = TrustState(TrustPolicy(mode=PolicyMode.DISTRO))
        state.evaluate(self.db.modules["unsigned_intree"])
        self.assertFalse(state.is_clean())
        state = TrustState(
            TrustPolicy(
                mode=PolicyMode.DISTRO, expected_taint=Taint.UNSIGNED_MODULE
            )
        )
        state.evaluate(self.db.modules["unsigned_intree"])
        self.assertTrue(state.is_clean())

    def test_proprietary_license_taints(self):
        state = TrustState(TrustPolicy(mode=PolicyMode.STRICT))
        state.evaluate(self.db.modules["proprietary"])
        self.assertTrue(state.taint_mask & Taint.PROPRIETARY_MODULE)


if __name__ == "__main__":
    unittest.main()
