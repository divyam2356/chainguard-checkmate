"""The portable artifact: .chainguard/ci.yaml."""

import os
import time
import unittest

import _bootstrap
import build_check_yaml
from _freshrepo import FreshRepoCase, extract_check_script
from canarycage.cli import SKIP_LINE

ARG_MAX_SINGLE = 131072  # Linux MAX_ARG_STRLEN for one argv string


class ChainguardDirTests(unittest.TestCase):
    def test_chainguard_dir_contains_only_ci_yaml(self):
        root = os.path.join(_bootstrap.REPO_ROOT, ".chainguard")
        self.assertEqual(sorted(os.listdir(root)), ["ci.yaml"],
                         ".chainguard/ must contain only ci.yaml (the validator rejects other files)")
        self.assertTrue(os.path.isfile(_bootstrap.CHECK_YAML))

    def test_bundle_is_in_sync_with_source(self):
        problems = build_check_yaml.is_stale()
        self.assertEqual(problems, [], "run: python scripts/build_check_yaml.py")

    def test_embedded_zipapp_matches_every_source_file(self):
        with open(_bootstrap.CHECK_YAML, encoding="utf-8") as fh:
            embedded = build_check_yaml.embedded_files(fh.read())
        for fname in os.listdir(_bootstrap.PACKAGE_DIR):
            if fname.endswith(".py"):
                with open(os.path.join(_bootstrap.PACKAGE_DIR, fname), "rb") as fh:
                    self.assertEqual(embedded[f"canarycage/{fname}"], fh.read().replace(b"\r\n", b"\n"), fname)
        self.assertIn("__main__.py", embedded)

    def test_scripts_fit_in_one_argv_string(self):
        with open(_bootstrap.CHECK_YAML, encoding="utf-8") as fh:
            text = fh.read()
        for check in ("canarycage", "canarycage-selftest"):
            script = extract_check_script(text, check)
            self.assertLess(len(script.encode()), ARG_MAX_SINGLE, check)
            compile(script, check, "exec")

    def test_yaml_shape(self):
        with open(_bootstrap.CHECK_YAML, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        self.assertIn("version: 1", lines)
        self.assertIn("    - python-3.13", lines)
        self.assertEqual(lines.count("    shell: python-3.13"), 2)
        self.assertIn("      requested: true", lines)
        for host in ("registry.npmjs.org", "pypi.org", "files.pythonhosted.org"):
            self.assertEqual(lines.count(f"        - {host}"), 2)


class PortabilityTests(FreshRepoCase):
    """Copy ONLY .chainguard/ci.yaml into a fresh Go repo and run the check."""

    def test_readme_only_commit_exits_zero_quietly(self):
        self.write("README.md", "# docs only\n")
        self.commit("docs")
        t = time.monotonic()
        proc = self.run_check()
        elapsed = time.monotonic() - t
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.strip(), SKIP_LINE)
        self.assertEqual(proc.stderr.strip(), "")
        self.assertLess(elapsed, 5.0)
        self.assertEqual(os.listdir(os.path.join(self.repo, ".chainguard")), ["ci.yaml"])
        self.assertTrue(os.path.isfile(self.pyz))
        status = os.popen(f'git -C "{self.repo}" status --porcelain').read()
        self.assertEqual(status.strip(), "", "the check must not write into the repository")

    def test_selftest_check_skips_cleanly_in_unseen_repo(self):
        proc = self.run_check("canarycage-selftest")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("unit tests skipped", proc.stdout)
        self.assertIn("fixtures skipped", proc.stdout)

    def test_corrupt_payload_is_refused(self):
        path = os.path.join(self.repo, ".chainguard", "ci.yaml")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        marker = 'PAYLOAD = """\n'
        i = text.index(marker) + len(marker)
        j = text.index("\n", i)
        line = text[i:j]
        flipped = line[:-5] + ("A" if line[-5] != "A" else "B") + line[-4:]
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text[:i] + flipped + text[j:])
        proc = self.run_check()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("SHA-256", proc.stdout)


if __name__ == "__main__":
    unittest.main()
