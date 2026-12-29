"""Real strace detonation of every demo fixture. Linux with strace, node and npm only.

Runs automatically in the canarycage-selftest check (Chainguard microVM) and is
skipped on Windows/macOS. Set CANARYCAGE_E2E=1 to force it on a Linux machine
you are happy to use as a sandbox (decoys go into a scratch HOME).
"""

import io
import os
import shutil
import sys
import unittest

import _bootstrap
from canarycage import selftest
from canarycage.config import Config

LINUX = sys.platform.startswith("linux")
TOOLS = all(shutil.which(t) for t in ("strace", "node", "npm"))
ALLOWED = os.environ.get("CANARYCAGE_E2E") == "1" or bool(os.environ.get("CG_CPUS") or os.environ.get("CHAINGUARD_BASE_REVISION"))


@unittest.skipUnless(LINUX and TOOLS and ALLOWED, "needs Linux + strace + node/npm in a disposable VM (set CANARYCAGE_E2E=1)")
class FixtureDetonationTests(unittest.TestCase):
    def test_all_fixtures_match_expectations(self):
        out = io.StringIO()
        code = selftest.run_fixtures(_bootstrap.REPO_ROOT, Config(), out)
        self.assertEqual(code, 0, out.getvalue())


class FixtureSpecTests(unittest.TestCase):
    def test_spec_is_consistent(self):
        fixtures = selftest.load_fixture_spec(_bootstrap.REPO_ROOT)
        self.assertIsNotNone(fixtures)
        names = {f["name"] for f in fixtures}
        for required in ("npm-benign-utils", "npm-canary-stealer", "py-lazy-import-trap", "npm-persistence-dropper",
                         "npm-agent-backdoor", "py-proc-dropper"):
            self.assertIn(required, names)
        self.assertEqual(len(fixtures), 9)
        for fx in fixtures:
            if fx.get("path"):
                self.assertTrue(os.path.isdir(os.path.join(_bootstrap.REPO_ROOT, fx["path"])), fx["path"])
        expected = {r for fx in fixtures for rules in (fx.get("expect") or {}).values() for r in rules}
        from canarycage.rules import RULE_TITLES
        self.assertTrue(expected <= set(RULE_TITLES))
        missing = {r for r in RULE_TITLES if r not in expected} - {"CC006_SENSITIVE_SYSTEM_READ", "CC007_SANDBOX_TIMEOUT"}
        self.assertEqual(missing, set(), "every CRITICAL rule must be exercised by a live fixture")

    def test_evaluate_fixture_logic(self):
        from canarycage.reporter import PackageResult
        from canarycage.rules import Finding

        f = Finding("CC001_CANARY_FILE_ACCESS", "CRITICAL", "import", "", "")
        res = PackageResult(None, [f])
        self.assertTrue(selftest.evaluate_fixture({"expect": {"import": ["CC001_CANARY_FILE_ACCESS"]}}, res)[0])
        self.assertFalse(selftest.evaluate_fixture({"must_pass": True}, res)[0])
        self.assertFalse(selftest.evaluate_fixture({"expect": {"install": ["CC004_SUSPICIOUS_EXEC"]}}, res)[0])
        self.assertFalse(selftest.evaluate_fixture({"expect_clean_phases": ["import"]}, res)[0])


if __name__ == "__main__":
    unittest.main()
