"""ctxctl is an optional companion plugin, off by default.

The SessionStart hook (scripts/env-check.sh) must say nothing about ctxctl,
installed or not, unless the user opts in with CC_FUZZER_CTXCTL=1.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
ENV_CHECK = REPO / "scripts" / "env-check.sh"


def _run(home: Path, cwd: Path, **extra: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        # never chmod the repo from a test
        "CC_FUZZER_DISABLE_READONLY_LOCK": "1",
        **extra,
    }
    r = subprocess.run(["bash", str(ENV_CHECK)], cwd=cwd, env=env,
                       capture_output=True, text=True, timeout=120)
    return r.stdout + r.stderr


class CtxctlOptInTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.home = root / "home"
        self.home.mkdir()
        self.cwd = root / "project"
        (self.cwd / "fuzz").mkdir(parents=True)  # a COLD project: no current.json

    def tearDown(self):
        self._tmp.cleanup()

    def _install_fake_ctxctl(self):
        gate = self.home / ".claude" / "plugins" / "ctxctl" / "scripts" / "gate.sh"
        gate.parent.mkdir(parents=True)
        gate.write_text("#!/bin/sh\n")

    def test_default_is_silent_without_ctxctl(self):
        self.assertNotIn("ctxctl", _run(self.home, self.cwd))

    def test_default_is_silent_with_ctxctl_installed(self):
        self._install_fake_ctxctl()
        self.assertNotIn("ctxctl", _run(self.home, self.cwd))

    def test_explicit_zero_is_off(self):
        self._install_fake_ctxctl()
        self.assertNotIn("ctxctl", _run(self.home, self.cwd, CC_FUZZER_CTXCTL="0"))

    def test_opted_in_and_installed_reports_allowlist(self):
        self._install_fake_ctxctl()
        out = _run(self.home, self.cwd, CC_FUZZER_CTXCTL="1")
        self.assertIn("ctxctl opted in", out)
        self.assertIn("ScheduleWakeup", out)

    def test_opted_in_but_missing_says_so(self):
        out = _run(self.home, self.cwd, CC_FUZZER_CTXCTL="1")
        self.assertIn("ctxctl was not found", out)


if __name__ == "__main__":
    unittest.main()
