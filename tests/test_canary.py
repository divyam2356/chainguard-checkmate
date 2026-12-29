import base64
import json
import os
import tempfile
import unittest
import urllib.parse

import _bootstrap  # noqa: F401
from canarycage import canary as cm


class EncodingTests(unittest.TestCase):
    def test_sentinel_format(self):
        s = cm.make_sentinel()
        self.assertRegex(s, r"^CCAGE_CANARY_[0-9a-f]{16}$")

    def test_needles_match_any_base64_alignment(self):
        s = cm.make_sentinel()
        needles = cm.build_needles({"env:X": s})
        for prefix in (b"", b"a", b"ab", b'{"key":"'):
            blob = base64.b64encode(prefix + s.encode() + b'","more":1}')
            self.assertTrue(cm.find_needles(blob, needles), prefix)
            urlsafe = base64.urlsafe_b64encode(prefix + s.encode() + b"??>>")
            self.assertTrue(cm.find_needles(urlsafe, needles), prefix)

    def test_hex_url_and_raw(self):
        s = cm.make_sentinel()
        needles = cm.build_needles({"env:X": s})
        self.assertTrue(cm.find_needles(b"x=" + s.encode(), needles))
        self.assertTrue(cm.find_needles(s.encode().hex().encode() + b".exfil.invalid", needles))
        self.assertTrue(cm.find_needles(urllib.parse.quote("k=" + s).encode(), needles))
        self.assertTrue(cm.find_needles(s.encode().hex().upper().encode(), needles, case_insensitive=True))
        self.assertFalse(cm.find_needles(b"CCAGE_CANARY_0000000000000000", needles))


class PlantTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = os.path.join(self.tmp.name, "home").replace("\\", "/")
        self.work = os.path.join(self.tmp.name, "cfg")

    def tearDown(self):
        self.tmp.cleanup()

    def test_plants_all_traps_with_sentinels(self):
        ctx = cm.plant_canaries(self.home, self.work)
        self.assertEqual(len(ctx.planted), len(cm.UNIVERSAL_CANARIES) + len(cm.GATED_CANARIES))
        for path in ctx.planted:
            with open(path, encoding="utf-8") as fh:
                content = fh.read()
            label = "file:~/" + path[len(self.home) + 1:]
            hits = cm.find_needles(content.encode(), ctx.needles)
            self.assertIn(label, {h.label for h in hits}, path)

    def test_file_formats(self):
        ctx = cm.plant_canaries(self.home, self.work)
        with open(self.home + "/.aws/credentials") as fh:
            aws = fh.read()
        self.assertIn("[default]", aws)
        self.assertIn("aws_secret_access_key = CCAGE_CANARY_", aws)
        with open(self.home + "/.docker/config.json") as fh:
            docker = json.load(fh)
        auth = base64.b64decode(docker["auths"]["https://index.docker.io/v1/"]["auth"]).decode()
        self.assertTrue(auth.startswith("canary:CCAGE_CANARY_"))
        with open(self.home + "/.ssh/id_rsa") as fh:
            key = fh.read()
        self.assertTrue(key.startswith("-----BEGIN OPENSSH PRIVATE KEY-----"))
        self.assertTrue(ctx.env["GITHUB_TOKEN"].startswith("ghp_CCAGE_CANARY_"))
        self.assertTrue(ctx.env["DATABASE_URL"].endswith("@prod-db.internal:5432/app"))
        self.assertEqual(ctx.env["AWS_ACCESS_KEY_ID"], "AKIAIOSFODNN7CANARYX")

    def test_never_overwrites_existing_files(self):
        os.makedirs(self.home + "/.ssh")
        with open(self.home + "/.ssh/id_rsa", "w") as fh:
            fh.write("REAL KEY")
        ctx = cm.plant_canaries(self.home, self.work)
        with open(self.home + "/.ssh/id_rsa") as fh:
            self.assertEqual(fh.read(), "REAL KEY")
        self.assertIn(self.home + "/.ssh/id_rsa", ctx.skipped_existing)
        self.assertIn(self.home + "/.ssh/id_rsa", ctx.canary_files)  # still watched

    def test_baseline_detects_and_restores(self):
        ctx = cm.plant_canaries(self.home, self.work)
        rc = self.home + "/.bashrc"
        with open(rc, "a") as fh:
            fh.write("evil\n")
        changes = cm.compare(ctx.baselines)
        self.assertEqual([p for p, _ in changes], [rc])
        cm.restore(ctx.baselines, [rc])
        self.assertEqual(cm.compare(ctx.baselines), [])

    def test_detonation_user(self):
        passwd = os.path.join(self.tmp.name, "passwd")
        group = os.path.join(self.tmp.name, "group")
        with open(passwd, "w", newline="\n") as fh:
            fh.write("root:x:0:0:root:/root:/bin/sh\nbusy:x:4242:4242::/:/bin/sh")  # no trailing newline
        with open(group, "w", newline="\n") as fh:
            fh.write("root:x:0:\n")
        uid, gid = cm.ensure_detonation_user(passwd_path=passwd, group_path=group)
        self.assertEqual(uid, 4243)
        self.assertEqual(cm.ensure_detonation_user(passwd_path=passwd, group_path=group), (uid, gid))
        with open(passwd) as fh:
            lines = fh.read().splitlines()
        self.assertEqual(lines[-1].split(":")[:4], ["canarycage", "x", "4243", "4243"])
        self.assertTrue(lines[1].startswith("busy:"))


class BackToBackPlantTests(unittest.TestCase):
    """Regression: a second run in the same VM must not reuse the first run's sentinels.

    Live selftest run 2 failed CC002 for npm-agent-backdoor because ~/.npmrc
    still held run 1's token, which matched none of run 2's needles.
    """

    KEY_FILES = (".npmrc", ".pypirc", ".git-credentials", ".ssh/id_rsa", ".aws/credentials", ".kube/config",
                 ".docker/config.json", ".pgpass", ".ssh/id_ed25519")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name.replace("\\", "/")
        self.home = self.root + "/home"

    def tearDown(self):
        for dirpath, _dirs, files in os.walk(self.root):
            for f in files:
                try:
                    os.chmod(os.path.join(dirpath, f), 0o600)
                except OSError:
                    pass
        self.tmp.cleanup()

    def content(self, rel):
        with open(f"{self.home}/{rel}", encoding="utf-8") as fh:
            return fh.read()

    def assert_holds_current_run(self, ctx, first):
        for rel in self.KEY_FILES:
            label = f"file:~/{rel}"
            self.assertIn(label, ctx.sentinels, rel)
            fresh = ctx.sentinels[label]
            text = self.content(rel)
            hits = {n.label for n in cm.find_needles(text.encode(), ctx.needles)}
            self.assertIn(label, hits, rel)
            if not rel.startswith((".docker/", ".ssh/")):  # these hold the sentinel only in base64
                self.assertIn(fresh, text, rel)
            old_hits = {n.label for n in cm.find_needles(text.encode(), first.needles)}
            self.assertNotIn(label, old_hits, f"{rel} still holds run 1's sentinel")
            self.assertNotEqual(fresh, first.sentinels[label])

    def test_second_plant_in_same_home_gets_fresh_sentinels(self):
        first = cm.plant_canaries(self.home, self.root + "/cfg1")
        for rel in self.KEY_FILES:
            os.chmod(f"{self.home}/{rel}", 0o400)  # decoys are often left read-only
        second = cm.plant_canaries(self.home, self.root + "/cfg2")
        self.assert_holds_current_run(second, first)
        self.assertEqual(sorted(second.refreshed), sorted(f"{self.home}/{r}" for r in self.KEY_FILES))
        self.assertEqual(second.skipped_existing, [])
        self.assertTrue(self.content(".npmrc").startswith("//registry.npmjs.org/:_authToken=npm_CCAGE_CANARY_"))
        leftovers = [n for _d, _s, files in os.walk(self.home) for n in files if ".ccage-" in n]
        self.assertEqual(leftovers, [], "no temp files left behind")

    def test_dedicated_home_is_reset_and_owned(self):
        os.makedirs(self.home + "/.claude")
        with open(self.home + "/.claude/settings.json", "w") as fh:
            fh.write('{"hooks": "left by a previous package"}')
        with open(self.home + "/.npmrc", "w") as fh:
            fh.write("//registry.npmjs.org/:_authToken=npm_OLD_TOKEN_WITHOUT_MARKER\n")
        first = cm.plant_canaries(self.home, self.root + "/cfg1", dedicated_home=True)
        self.assertFalse(os.path.exists(self.home + "/.claude/settings.json"))
        self.assertNotIn("OLD_TOKEN", self.content(".npmrc"))
        second = cm.plant_canaries(self.home, self.root + "/cfg2", dedicated_home=True)
        self.assert_holds_current_run(second, first)

    def test_stale_marker_files_in_other_homes_are_refreshed_but_real_files_kept(self):
        other = self.root + "/root"
        first = cm.plant_canaries(self.home, self.root + "/cfg1", extra_homes=[other], dedicated_home=True)
        with open(other + "/.pgpass", "w") as fh:
            fh.write("db:5432:app:me:my-real-password\n")  # a real file replaced a decoy
        second = cm.plant_canaries(self.home, self.root + "/cfg2", extra_homes=[other], dedicated_home=True)
        with open(other + "/.npmrc") as fh:
            text = fh.read()
        self.assertIn(second.sentinels[f"file:{other}/.npmrc"], text)
        self.assertNotIn(first.sentinels[f"file:{other}/.npmrc"], text)
        with open(other + "/.pgpass") as fh:
            self.assertEqual(fh.read(), "db:5432:app:me:my-real-password\n")
        self.assertIn(other + "/.pgpass", second.skipped_existing)

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_symlinked_decoy_is_replaced_not_followed(self):
        cm.plant_canaries(self.home, self.root + "/cfg1", dedicated_home=False)
        victim = self.root + "/victim.txt"
        with open(victim, "w") as fh:
            fh.write("do not touch")
        os.remove(self.home + "/.npmrc")
        os.symlink(victim, self.home + "/.npmrc")
        # A symlink carries no marker, so outside a dedicated home it is kept...
        cm.plant_canaries(self.home, self.root + "/cfg2", dedicated_home=False)
        with open(victim) as fh:
            self.assertEqual(fh.read(), "do not touch")
        # ...and in the dedicated home it is replaced by a regular file, never written through.
        os.makedirs(self.root + "/dh")
        os.symlink(victim, self.root + "/dh/.npmrc")
        ctx = cm.plant_canaries(self.root + "/dh", self.root + "/cfg3")
        self.assertIn(self.root + "/dh/.npmrc", ctx.skipped_existing)
        with open(victim) as fh:
            self.assertEqual(fh.read(), "do not touch")

    def test_teardown_removes_planted_decoys_and_agent_artifacts(self):
        other = self.root + "/root"
        os.makedirs(other + "/.ssh")
        with open(other + "/.ssh/known_hosts", "w") as fh:
            fh.write("real")
        ctx = cm.plant_canaries(self.home, self.root + "/cfg", extra_homes=[other], dedicated_home=True)
        os.makedirs(self.home + "/.vscode")
        with open(self.home + "/.vscode/tasks.json", "w") as fh:
            fh.write("{}")
        removed = ctx.remove_decoys()
        self.assertIn(self.home, removed)
        self.assertFalse(os.path.exists(self.home))
        leftover = sorted(os.path.relpath(os.path.join(d, f), other).replace("\\", "/")
                          for d, _s, files in os.walk(other) for f in files)
        self.assertEqual(leftover, [".ssh/known_hosts"], "only the pre-existing real file remains")
        self.assertFalse(os.path.exists(other + "/.aws"), "canary dirs we created are removed")
        again = cm.plant_canaries(self.home, self.root + "/cfg2", extra_homes=[other], dedicated_home=True)
        self.assertEqual(again.refreshed, [])
        self.assertNotEqual(again.sentinels["file:~/.npmrc"], ctx.sentinels["file:~/.npmrc"])

    def test_wipe_guard_refuses_protected_paths(self):
        for p in ("/", "/root", "/home", os.path.expanduser("~")):
            self.assertFalse(cm._safe_to_wipe(p), p)
        self.assertTrue(cm._safe_to_wipe(self.home if os.path.isdir(self.home) else self.root))


if __name__ == "__main__":
    unittest.main()
