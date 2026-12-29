import json
import os
import unittest

import _bootstrap  # noqa: F401
from _freshrepo import FreshRepoCase
from canarycage.cli import is_ephemeral, seconds_left


class HelperTests(unittest.TestCase):
    def test_is_ephemeral(self):
        self.assertTrue(is_ephemeral({"CG_DEADLINE": "2026-12-23T15:04:05Z"}))
        self.assertTrue(is_ephemeral({"CI": "true"}))
        self.assertFalse(is_ephemeral({}))

    def test_seconds_left(self):
        self.assertIsNone(seconds_left({}))
        self.assertLess(seconds_left({"CG_DEADLINE": "2000-01-01T00:00:00Z"}), 0)


class BundledCliTests(FreshRepoCase):
    """CLI behaviour of the bundled zipapp in a repo that has only .chainguard/ci.yaml."""

    def add_dependency(self):
        self.write("package.json", json.dumps({"name": "x", "dependencies": {"ms": "^2.1.3"}}, indent=2))
        self.commit("dep")

    def test_dry_run_lists_changes_with_file_line(self):
        self.add_dependency()
        proc = self.run_pyz("--dry-run")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("npm:ms ^2.1.3 at package.json:4", proc.stdout)

    def test_bad_repo_config_is_a_scanner_error(self):
        self.write(".canarycage.json", '{"install_timeout_sec": "soon"}')
        self.commit("cfg")
        proc = self.run_check()
        self.assertEqual(proc.returncode, 2, proc.stdout)
        self.assertIn("::error title=CanaryCage configuration::", proc.stdout)

    def test_bad_env_config_is_a_scanner_error(self):
        proc = self.run_check(CANARYCAGE_FAIL_ON_WARNING="perhaps")
        self.assertEqual(proc.returncode, 2, proc.stdout)
        self.assertIn("CANARYCAGE_FAIL_ON_WARNING", proc.stdout)

    def test_config_change_in_pr_is_announced(self):
        self.write(".canarycage.json", json.dumps({"ignore_packages": ["ms"]}))
        self.commit("cfg")
        self.add_dependency()
        proc = self.run_pyz("--dry-run", "--base", "HEAD~2")
        self.assertIn("changes .canarycage.json", proc.stdout)
        self.assertIn("'ms' is in ignore_packages", proc.stdout)

    def test_format_json_and_json_out(self):
        proc = self.run_pyz("--format", "json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual((report["schema"], report["result"], report["packages"]), ("canarycage-report/v1", "PASSED", []))
        self.assertIn("No new or upgraded", proc.stderr)
        self.add_dependency()
        out = os.path.join(self.tmp.name, "nested", "report.json")
        proc = self.run_pyz("--dry-run", "--json-out", out)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(out, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertTrue(any("npm:ms ^2.1.3 at package.json:4" in s for s in data["skipped"]))

    def test_non_linux_or_local_run_does_not_detonate(self):
        self.add_dependency()
        proc = self.run_check()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("::warning title=CanaryCage::", proc.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.repo, "node_modules")))


if __name__ == "__main__":
    unittest.main()
