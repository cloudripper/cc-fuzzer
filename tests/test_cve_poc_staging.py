"""CVE PoC seeds are staged into each declared harness's quarantine.

The retired single-harness fuzz/corpus/ is never written (the validator
rejects it), and nothing is staged before a harness is declared.
"""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LIB = REPO / "scripts" / "_lib"


def _load_builder():
    sys.path.insert(0, str(LIB))
    try:
        spec = importlib.util.spec_from_file_location("cve_context_builder",
                                                      LIB / "cve-context-builder.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.path.remove(str(LIB))


class CvePocStagingTest(unittest.TestCase):
    def setUp(self):
        self.b = _load_builder()
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        # a plugin root whose safety scan always passes
        self.plugin = root / "plugin"
        (self.plugin / "scripts").mkdir(parents=True)
        safety = self.plugin / "scripts" / "check-seed-safety.sh"
        safety.write_text("#!/bin/sh\nexit 0\n")
        safety.chmod(0o755)
        self.project = root / "project"
        (self.project / "fuzz" / "state").mkdir(parents=True)
        self.poc = root / "cache" / "poc.bin"
        self.poc.parent.mkdir()
        self.poc.write_bytes(b"\x89PNG")

    def tearDown(self):
        self._tmp.cleanup()

    def _declare(self, *names):
        cfg = {"schema": "fuzz-config/v3", "harnesses": [{"name": n} for n in names]}
        (self.project / "fuzz" / "state" / "fuzz-config.json").write_text(json.dumps(cfg))

    def test_staged_into_every_harness_quarantine(self):
        self._declare("parser", "decoder")
        self.assertTrue(self.b._try_promote(self.poc, "CVE-2024-1", self.plugin, self.project))
        for h in ("parser", "decoder"):
            q = self.project / "fuzz" / "harnesses" / h / "corpus-quarantine"
            self.assertEqual(sorted(p.name for p in q.iterdir()), ["cve_CVE-2024-1.bin"])
        self.assertFalse((self.project / "fuzz" / "corpus").exists())

    def test_nothing_staged_without_a_declared_harness(self):
        self.assertFalse(self.b._try_promote(self.poc, "CVE-2024-1", self.plugin, self.project))
        self.assertFalse((self.project / "fuzz" / "corpus").exists())
        self.assertFalse((self.project / "fuzz" / "harnesses").exists())


if __name__ == "__main__":
    unittest.main()
