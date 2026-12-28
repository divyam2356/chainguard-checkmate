"""Helpers that simulate an unseen repository containing ONLY .chainguard/ci.yaml.

The check script is pulled out of the YAML with a small independent reader (no
PyYAML, no bundler code) and executed the way Chainguard Checks runs a
`shell: python-3.13` script: `python3 -c <script>` from the repository root.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import _bootstrap


def extract_check_script(yaml_text: str, check: str) -> str:
    """Return the dedented `script: |` block of `checks.<check>`."""
    lines = yaml_text.splitlines()
    try:
        start = lines.index(f"  {check}:")
    except ValueError:
        raise AssertionError(f"check {check!r} not found") from None
    i = start + 1
    while i < len(lines) and not (lines[i].startswith("  ") and not lines[i].startswith("   ") and lines[i].strip()):
        if lines[i] == "    script: |":
            body = []
            for line in lines[i + 1:]:
                if line.strip() and not line.startswith("      "):
                    break
                body.append(line[6:])
            return "\n".join(body).rstrip("\n") + "\n"
        i += 1
    raise AssertionError(f"check {check!r} has no script block")


class FreshRepoCase(unittest.TestCase):
    """A git repo with a Go file and only .chainguard/ci.yaml copied in."""

    def setUp(self):
        if shutil.which("git") is None:
            self.skipTest("git not installed")
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = os.path.join(self.tmp.name, "repo")
        os.makedirs(os.path.join(self.repo, ".chainguard"))
        shutil.copy2(_bootstrap.CHECK_YAML, os.path.join(self.repo, ".chainguard", "ci.yaml"))
        self.pyz = os.path.join(self.tmp.name, "canarycage.pyz")
        for args in (["init", "-q"], ["config", "user.email", "t@example.com"], ["config", "user.name", "t"],
                     ["config", "commit.gpgsign", "false"]):
            self.git(*args)
        self.write("main.go", "package main\n")
        self.commit("base")

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        subprocess.run(["git", "-c", "safe.directory=*", *args], cwd=self.repo, check=True, capture_output=True)

    def write(self, rel, text):
        path = os.path.join(self.repo, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    def commit(self, msg):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", msg)

    def env(self, **extra):
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("CG_", "CHAINGUARD_", "GITHUB_", "CANARYCAGE_", "PYTHON"))}
        env.update({"CI": "false", "CANARYCAGE_PYZ": self.pyz, "PYTHONIOENCODING": "utf-8"})
        env.update(extra)
        return env

    def run_check(self, check="canarycage", **env):
        """Execute the check's embedded script exactly as Chainguard would (`python3 -c <script>`).

        Windows caps a whole command line at 32,767 characters, so there the same
        script text is fed on stdin instead. Linux allows 128 KiB per argument.
        """
        with open(os.path.join(self.repo, ".chainguard", "ci.yaml"), encoding="utf-8") as fh:
            script = extract_check_script(fh.read(), check)
        if os.name == "nt":
            cmd, stdin = [sys.executable, "-"], script
        else:
            cmd, stdin = [sys.executable, "-c", script], None
        return subprocess.run(cmd, cwd=self.repo, capture_output=True, text=True, input=stdin,
                              encoding="utf-8", env=self.env(**env), timeout=120)

    def run_pyz(self, *args, **env):
        """Run the unpacked zipapp with extra CLI arguments (after run_check unpacked it)."""
        if not os.path.exists(self.pyz):
            self.run_check()
        return subprocess.run([sys.executable, "-I", "-B", self.pyz, *args], cwd=self.repo, capture_output=True,
                              text=True, encoding="utf-8", env=self.env(**env), timeout=120)
