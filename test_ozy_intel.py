import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ozy_intel


class OzyIntelTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def configure_root(self):
        ozy_intel.ROOT = self.root
        ozy_intel.DATA = self.root / "data"
        ozy_intel.REPORTS = self.root / "reports"
        ozy_intel.CASES = self.root / "cases"
        for path in (ozy_intel.DATA, ozy_intel.REPORTS, ozy_intel.CASES):
            path.mkdir(parents=True, exist_ok=True)

    def test_threat_check_works_with_no_ioc_file(self):
        self.configure_root()
        result = ozy_intel.threat_check("clean text")
        self.assertEqual(result["indicator_count"], 0)
        self.assertEqual(result["matches"], [])

    def test_add_and_find_ioc(self):
        self.configure_root()
        self.assertEqual(ozy_intel.add_ioc("malware.example", "domain", "test"), 1)
        result = ozy_intel.threat_check("traffic to MALWARE.EXAMPLE detected")
        self.assertEqual(result["indicator_count"], 1)

    def test_save_report_avoids_same_second_collision(self):
        self.configure_root()
        with patch("ozy_intel.stamp", return_value="2027-01-01T00:00:00+00:00"):
            first = ozy_intel.save_report("analysis", {"one": 1})
            second = ozy_intel.save_report("analysis", {"two": 2})
        self.assertNotEqual(first, second)
        self.assertEqual(len(list(ozy_intel.REPORTS.glob("*.json"))), 2)


if __name__ == "__main__":
    unittest.main()
