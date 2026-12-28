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
            if path in ctx.gated_files:
                label = f"file:{path}"
            else:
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


if __name__ == "__main__":
    unittest.main()
