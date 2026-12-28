"""Make the repo-root `canarycage/` package importable for every test runner.

Imported first by each test module so the suite works under pytest on Windows
and under `python3 -m unittest` (the self-test check) in the Chainguard VM.
"""

import os
import sys

sys.dont_write_bytecode = True  # keep __pycache__ out of the source tree

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE_DIR = os.path.join(REPO_ROOT, "canarycage")
CHECK_YAML = os.path.join(REPO_ROOT, ".chainguard", "ci.yaml")
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")
FIXTURES = os.path.join(REPO_ROOT, "tests", "fixtures")

for _p in (SCRIPTS_DIR, REPO_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)
