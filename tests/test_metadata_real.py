"""Parsing of the real /lib/modules metadata of the running kernel."""

import unittest

from helpers import RELEASE, real_db, requires_real_metadata


@requires_real_metadata
class RealMetadataTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = real_db()

    def test_dep_file_parsed(self):
        self.assertGreater(len(self.db.modules), 100)
        self.assertIn("kvm", self.db.modules)
        kvm_intel = self.db.modules["kvm_intel"]
        self.assertIn("kvm", kvm_intel.deps)

    def test_alias_file_parsed(self):
        self.assertGreater(len(self.db.alias_patterns), 1000)
        matches = self.db.match_alias(
            "cpu:type:x86,ven*fam*mod*:feature:*00C2*"
        )
        self.assertIn("kvm_amd", matches)

    def test_modinfo_enrichment(self):
        info = self.db.enrich("kvm")
        self.assertTrue(info.vermagic.startswith(RELEASE))
        self.assertEqual(info.license, "GPL")
        self.assertTrue(info.intree)

    def test_fingerprint_stable(self):
        other = real_db()
        self.assertEqual(self.db.fingerprint(), other.fingerprint())

    def test_dep_names_match_proc_modules_style(self):
        # Module names must be normalized like /proc/modules entries.
        for name in self.db.modules:
            self.assertNotIn("-", name)
            self.assertNotIn(".ko", name)


if __name__ == "__main__":
    unittest.main()
