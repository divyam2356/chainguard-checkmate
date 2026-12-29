import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest

import _bootstrap  # noqa: F401
from canarycage import manifests as mf
from canarycage.config import Config, parse_config
from canarycage.diff_detector import detect_changes, manifest_type, resolve_base

HAS_GIT = shutil.which("git") is not None


class ManifestParserTests(unittest.TestCase):
    def test_package_json_lines_any_formatting(self):
        text = '{"name":"a",\n"dependencies":{"x":"1",\n  "y" :  "2"},\r\n"devDependencies": {\n\n"z": "3"}}'
        deps = mf.parse_package_json(text)
        self.assertEqual({k: v.line for k, v in deps.items()}, {"x": 2, "y": 3, "z": 6})

    def test_package_json_nested_same_key_not_confused(self):
        text = '{\n "config": {"dependencies": {"x": "9"}},\n "dependencies": {\n  "x": "1"\n }\n}\n'
        self.assertEqual(mf.parse_package_json(text)["x"].line, 4)

    def test_npm_spec_classes(self):
        self.assertEqual(mf.classify_npm_spec("file:../x"), "local")
        self.assertEqual(mf.classify_npm_spec("^1.2.3"), "registry")
        self.assertEqual(mf.classify_npm_spec("npm:other@1"), "registry")
        self.assertEqual(mf.classify_npm_spec("user/repo#main"), "git")
        self.assertEqual(mf.classify_npm_spec("git+https://github.com/a/b"), "git")
        self.assertEqual(mf.classify_npm_spec("workspace:*"), "workspace")
        self.assertEqual(mf.classify_npm_spec("https://x/y.tgz"), "url")

    def test_requirements_lines_and_forms(self):
        files = {
            "req/requirements.txt": "# top\nRequests[socks] >= 2.31 ; python_version > '3'  # c\n\nflask==3.0.0 \\\n  --hash=sha256:aa\n-r ../common.txt\n--index-url https://x\n",
            "common.txt": "six\n",
        }
        reqs, notes = mf.parse_requirements("req/requirements.txt", files.get, "/repo")
        self.assertEqual([(r.key, r.file, r.line) for r in reqs],
                         [("requests", "req/requirements.txt", 2), ("flask", "req/requirements.txt", 4), ("six", "common.txt", 1)])
        self.assertEqual(reqs[0].install, "Requests[socks]>=2.31")
        self.assertEqual(notes, [])

    def test_pyproject_pep621_and_poetry_lines(self):
        text = ('[project]\nname = "x"\ndependencies = [\n    "requests>=2",\n    "click",\n]\n'
                '[project.optional-dependencies]\ndev = [\n  "pytest",\n]\n'
                '[tool.poetry.dependencies]\npython = "^3.11"\nhttpx = "^0.27"\n'
                '[tool.poetry.group.dev.dependencies.black]\nversion = "^24.1"\n')
        reqs, _ = mf.parse_pyproject(text, "pyproject.toml", "/repo")
        got = {r.key: (r.line, r.install) for r in reqs}
        self.assertEqual(got["requests"][0], 4)
        self.assertEqual(got["click"][0], 5)
        self.assertEqual(got["pytest"][0], 9)
        self.assertEqual(got["httpx"], (13, "httpx>=0.27,<0.28"))
        self.assertEqual(got["black"][0], 14)

    def test_poetry_constraints(self):
        cases = {"^1.2.3": ">=1.2.3,<2.0.0", "^0.2.3": ">=0.2.3,<0.3.0", "^0.0.3": ">=0.0.3,<0.0.4",
                 "~1.2": ">=1.2,<1.3", "~1": ">=1,<2", "1.2.3": "==1.2.3", "*": "", ">=1,<2 || >=3": ">=1,<2"}
        for src, want in cases.items():
            self.assertEqual(mf.poetry_to_pep440(src), want, src)

    def test_lockfile_v3_and_v1(self):
        v3 = ('{\n "lockfileVersion": 3,\n "packages": {\n  "": {},\n  "node_modules/a": {"version": "1.0.0", '
              '"dependencies": {"b": "^2"}},\n  "node_modules/a/node_modules/b": {"version": "2.0.0"}\n }\n}')
        e = mf.parse_package_lock(v3)
        self.assertEqual(e["node_modules/a/node_modules/b"].name, "b")
        self.assertEqual(e["node_modules/a/node_modules/b"].line, 6)
        self.assertEqual(mf.lock_reachable(e, {"a"}), {"a", "b"})
        v1 = '{\n "lockfileVersion": 1,\n "dependencies": {\n  "a": {\n   "version": "1.0.0",\n   "dependencies": {\n    "b": {"version": "2.0.0"}\n   }\n  }\n }\n}'
        e1 = mf.parse_package_lock(v1)
        self.assertEqual((e1["node_modules/a/node_modules/b"].version, e1["node_modules/a/node_modules/b"].line), ("2.0.0", 7))

    def test_manifest_type(self):
        self.assertEqual(manifest_type("apps/web/package.json"), "package.json")
        self.assertEqual(manifest_type("requirements-dev.txt"), "requirements")
        self.assertEqual(manifest_type("requirements/base.txt"), "requirements")
        self.assertIsNone(manifest_type("node_modules/x/package.json"))
        self.assertIsNone(manifest_type(".chainguard/canarycage/package.json"))
        self.assertIsNone(manifest_type("README.md"))


@unittest.skipUnless(HAS_GIT, "git not installed")
class GitDetectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        self.git("init", "-q")
        self.git("config", "user.email", "t@example.com")
        self.git("config", "user.name", "t")
        self.git("config", "commit.gpgsign", "false")

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        subprocess.run(["git", "-c", "safe.directory=*", *args], cwd=self.repo, check=True, capture_output=True)

    def write(self, rel, text):
        path = os.path.join(self.repo, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)

    def commit(self, msg="c"):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", msg)

    def test_added_upgraded_unchanged_and_monorepo(self):
        self.write("apps/web/package.json", json.dumps({"dependencies": {"lodash": "4.17.20", "ms": "2.1.3"}}, indent=2))
        self.write("requirements.txt", "requests==2.31.0\nsix==1.16.0\n")
        self.commit("base")
        self.write("apps/web/package.json", json.dumps(
            {"dependencies": {"lodash": "4.17.21", "ms": "2.1.3", "local-thing": "file:../../libs/thing"}}, indent=2))
        self.write("requirements.txt", "requests==2.31.0\nsix==1.16.0\nclick>=8\n")
        self.write("README.md", "x")
        self.commit("pr")
        res = detect_changes(self.repo, Config(), env={})
        got = {(c.ecosystem, c.name): c for c in res.changes}
        self.assertEqual(set(got), {("npm", "lodash"), ("npm", "local-thing"), ("pypi", "click")})
        lodash = got[("npm", "lodash")]
        self.assertEqual((lodash.old_specifier, lodash.manifest_path, lodash.line_number, lodash.resolved_install_target),
                         ("4.17.20", "apps/web/package.json", 3, "lodash@4.17.21"))
        local = got[("npm", "local-thing")]
        self.assertTrue(local.is_local)
        self.assertEqual(local.resolved_install_target, os.path.normpath(os.path.join(self.repo, "libs", "thing")))
        self.assertEqual(got[("pypi", "click")].line_number, 3)
        self.assertEqual(res.base.how, "HEAD~1")

    def test_fast_path_readme_only(self):
        self.write("package.json", '{"dependencies": {"ms": "2.1.3"}}')
        self.commit("base")
        self.write("README.md", "docs")
        self.commit("docs")
        t = time.monotonic()
        res = detect_changes(self.repo, Config(), env={})
        self.assertEqual(res.changes, [])
        self.assertLess(time.monotonic() - t, 3.0)

    def test_new_manifest_and_merge_commit_base(self):
        self.write("README.md", "x")
        self.commit("base")
        base_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo, capture_output=True, text=True).stdout.strip()
        self.git("checkout", "-q", "-b", "feature")
        self.write("svc/pyproject.toml", '[project]\nname = "svc"\ndependencies = ["httpx>=0.27"]\n')
        self.commit("feat")
        self.git("checkout", "-q", "-")
        self.write("other.txt", "y")
        self.commit("main moves")
        self.git("merge", "-q", "--no-ff", "-m", "merge", "feature")
        base = resolve_base(self.repo, env={})
        self.assertEqual(base.how, "HEAD^1 (merge commit)")
        res = detect_changes(self.repo, Config(), env={})
        self.assertEqual([(c.name, c.manifest_path, c.line_number) for c in res.changes], [("httpx", "svc/pyproject.toml", 3)])
        env_res = resolve_base(self.repo, env={"CHAINGUARD_BASE_REVISION": base_sha})
        self.assertEqual(env_res.sha, base_sha)
        # CHAINGUARD_BASE_REVISION wins over GITHUB_BASE_SHA and over the merge-commit parent.
        head1 = subprocess.run(["git", "rev-parse", "HEAD^1"], cwd=self.repo, capture_output=True, text=True).stdout.strip()
        both = resolve_base(self.repo, env={"GITHUB_BASE_SHA": head1, "CHAINGUARD_BASE_REVISION": base_sha})
        self.assertEqual((both.sha, both.how), (base_sha, "CHAINGUARD_BASE_REVISION"))
        self.assertNotEqual(base_sha, head1)
        bogus = resolve_base(self.repo, env={"CHAINGUARD_BASE_REVISION": "0" * 40})
        self.assertEqual(bogus.how, "HEAD^1 (merge commit)")

    def test_lockfile_v2_nested_upgrade_and_new_transitive_with_exact_lines(self):
        """Lockfile-only change (no package.json edit): a nested dep is upgraded and a new one appears."""
        def lock(entries):
            return json.dumps({"name": "app", "lockfileVersion": 2, "requires": True,
                               "packages": {"": {"dependencies": {"a": "^1.0.0"}}, **entries}}, indent=2) + "\n"

        base = {"node_modules/a": {"version": "1.0.0", "dependencies": {"b": "^2.0.0"}},
                "node_modules/a/node_modules/b": {"version": "2.0.0"}}
        self.write("package.json", json.dumps({"dependencies": {"a": "^1.0.0"}}, indent=2))
        self.write("package-lock.json", lock(base))
        self.commit("base")
        head = dict(base)
        head["node_modules/a/node_modules/b"] = {"version": "2.0.1", "dependencies": {"c": "1.0.0"}}
        head["node_modules/c"] = {"version": "1.0.0", "resolved": "https://registry.npmjs.org/c/-/c-1.0.0.tgz"}
        head["node_modules/local-link"] = {"version": "0.0.1", "resolved": "file:../x", "link": True}
        text = lock(head)
        self.write("package-lock.json", text)
        self.commit("lock bump")
        res = detect_changes(self.repo, Config(), env={})
        got = {c.name: c for c in res.changes}
        self.assertEqual(set(got), {"b", "c"})
        lines = text.splitlines()
        for name, key, old in (("b", '"node_modules/a/node_modules/b"', "2.0.0"), ("c", '"node_modules/c"', None)):
            c = got[name]
            self.assertTrue(c.transitive)
            self.assertEqual((c.manifest_path, c.old_specifier, c.resolved_install_target),
                             ("package-lock.json", old, f"{name}@{c.specifier}"))
            self.assertIn(key, lines[c.line_number - 1], name)
        self.assertEqual(got["b"].change_type, "upgraded")
        self.assertEqual(got["c"].change_type, "added")

    def test_lockfile_in_monorepo_subdir(self):
        self.write("README.md", "x")
        self.commit("base")
        self.write("apps/web/package-lock.json", json.dumps(
            {"lockfileVersion": 3, "packages": {"": {}, "node_modules/left-pad": {"version": "1.3.0"}}}, indent=2))
        self.commit("lock")
        res = detect_changes(self.repo, Config(), env={})
        self.assertEqual([(c.name, c.location) for c in res.changes], [("left-pad", "apps/web/package-lock.json:5")])

    def test_scan_lockfiles_can_be_disabled(self):
        self.write("README.md", "x")
        self.commit("base")
        self.write("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {"node_modules/x": {"version": "1"}}}))
        self.commit("lock")
        self.assertEqual(detect_changes(self.repo, Config(scan_lockfiles=False), env={}).changes, [])

    def test_lockfile_transitive_and_covered(self):
        lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.0.0"}}}
        self.write("package.json", json.dumps({"dependencies": {"a": "1.0.0"}}))
        self.write("package-lock.json", json.dumps(lock, indent=1))
        self.commit("base")
        lock["packages"]["node_modules/evil-transitive"] = {"version": "0.0.1"}
        lock["packages"]["node_modules/a"]["version"] = "1.0.0"
        self.write("package-lock.json", json.dumps(lock, indent=1))
        self.commit("bump")
        res = detect_changes(self.repo, Config(), env={})
        self.assertEqual([(c.name, c.transitive, c.resolved_install_target) for c in res.changes],
                         [("evil-transitive", True, "evil-transitive@0.0.1")])
        self.assertEqual(res.changes[0].manifest_path, "package-lock.json")

    def test_ignore_limit_git_deps_and_self_modification(self):
        self.write("README.md", "x")
        self.commit("base")
        deps = {f"p{i}": "1.0.0" for i in range(5)}
        deps["gitdep"] = "github:user/repo"
        self.write("package.json", json.dumps({"dependencies": deps}, indent=2))
        self.write(".chainguard/ci.yaml", "version: 1\n")
        self.commit("pr")
        cfg = parse_config({"max_packages_per_pr": 2, "ignore_packages": ["p0"]})
        res = detect_changes(self.repo, cfg, env={})
        self.assertEqual([c.name for c in res.changes], ["p1", "p2"])
        self.assertEqual([c.name for c in res.truncated], ["p3", "p4"])
        self.assertTrue(any("gitdep" in n for n in res.notices))
        self.assertTrue(res.self_modified)

    def test_scan_all(self):
        self.write("package.json", '{"dependencies": {"ms": "2.1.3"}}')
        self.commit("only")
        res = detect_changes(self.repo, Config(), scan_all=True, env={})
        self.assertEqual([c.name for c in res.changes], ["ms"])

    def test_invalid_manifest_warns_without_crashing(self):
        self.write("README.md", "x")
        self.commit("base")
        self.write("package.json", "{not json")
        self.commit("bad")
        res = detect_changes(self.repo, Config(), env={})
        self.assertEqual(res.changes, [])
        self.assertTrue(res.warnings)


if __name__ == "__main__":
    unittest.main()
