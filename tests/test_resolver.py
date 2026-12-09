"""Alias resolution: compatibility checks, no incompatible substitutes."""

import unittest

from helpers import RELEASE, make_synth_db, real_db, requires_real_metadata
from kmodval.resolver import AliasResolver


def alias_spec():
    return {
        "nic_old": {
            "aliases": ["pci:v00008086d0000100Esv*sd*bc*sc*i*"],
            "vermagic": "5.15.0-old SMP preempt",
        },
        "nic_new": {
            "aliases": ["pci:v00008086d0000100Esv*sd*bc*sc*i*"],
            "vermagic": f"{RELEASE} SMP preempt",
        },
        "nic_other": {
            "aliases": ["pci:v00008086d000015F3sv*sd*bc*sc*i*"],
        },
    }


class AliasResolverTest(unittest.TestCase):
    def setUp(self):
        self.db, self._tmp = make_synth_db(alias_spec())
        self.resolver = AliasResolver(self.db)

    def test_incompatible_version_rejected(self):
        result = self.resolver.resolve(
            "pci:v00008086d0000100Esv00001sd00001bc02sc00i00"
        )
        self.assertEqual(result.chosen, "nic_new")
        rejected = dict(result.rejected)
        self.assertIn("nic_old", rejected)
        self.assertIn("vermagic mismatch", rejected["nic_old"])

    def test_all_incompatible_means_no_load(self):
        db, _ = make_synth_db({
            "only_old": {
                "aliases": ["pci:v00001AF4d00001000sv*sd*bc*sc*i*"],
                "vermagic": "5.15.0-old SMP preempt",
            },
        })
        result = AliasResolver(db).resolve(
            "pci:v00001AF4d00001000sv00001sd00001bc02sc00i00"
        )
        self.assertIsNone(result.chosen)
        self.assertEqual(result.reason, "all candidates are incompatible")

    def test_unknown_alias(self):
        result = self.resolver.resolve("usb:v0000p0000d0000dc00dsc00dp00")
        self.assertIsNone(result.chosen)
        self.assertIn("no module", result.reason)

    def test_deterministic_choice(self):
        choices = {
            self.resolver.resolve(
                "pci:v00008086d0000100Esv00001sd00001bc02sc00i00"
            ).chosen
            for _ in range(10)
        }
        self.assertEqual(choices, {"nic_new"})


@requires_real_metadata
class RealAliasTest(unittest.TestCase):
    def test_real_cpu_modalias_resolves(self):
        db = real_db()
        resolver = AliasResolver(db)
        result = resolver.resolve("cpu:type:x86,ven*fam*mod*:feature:*00C2*")
        self.assertIsNotNone(result.chosen)
        self.assertIn(result.chosen, ("kvm_amd", "kvm_intel"))
        info = db.modules[result.chosen]
        self.assertTrue(info.vermagic.startswith(RELEASE))


if __name__ == "__main__":
    unittest.main()
