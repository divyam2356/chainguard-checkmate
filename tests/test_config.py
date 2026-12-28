import json
import os
import tempfile
import unittest

import _bootstrap  # noqa: F401
from canarycage.config import CONFIG_FILENAME, Config, ConfigError, env_overrides, load_config, parse_config


class ConfigTests(unittest.TestCase):
    def test_defaults(self):
        cfg = Config()
        self.assertEqual((cfg.install_timeout_sec, cfg.import_timeout_sec, cfg.max_packages_per_pr), (90, 15, 25))
        self.assertTrue(cfg.enable_import_phase)
        self.assertEqual(CONFIG_FILENAME, ".canarycage.json")

    def test_merge_and_unknown_key(self):
        cfg = parse_config({"allowed_hosts": ["NPM.pkg.github.com"], "fail_on_warning": True, "bogus": 1, "_comment": "x"})
        self.assertEqual(cfg.allowed_hosts, ["npm.pkg.github.com"])
        self.assertTrue(cfg.fail_on_warning)
        self.assertEqual(len(cfg.warnings), 1)

    def test_type_errors(self):
        for bad in ({"install_timeout_sec": "90"}, {"install_timeout_sec": True}, {"fail_on_warning": 1},
                    {"allowed_hosts": "x.com"}, {"allowed_hosts": ["https://x.com"]}, {"max_packages_per_pr": 0}):
            with self.assertRaises(ConfigError, msg=bad):
                parse_config(bad)

    def test_ignore_packages(self):
        cfg = parse_config({"ignore_packages": ["lodash", "pypi:Flask_Login"]})
        self.assertTrue(cfg.is_ignored("npm", "Lodash"))
        self.assertTrue(cfg.is_ignored("pypi", "flask-login"))
        self.assertFalse(cfg.is_ignored("npm", "flask-login"))


class LoadConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        self.path = os.path.join(self.repo, CONFIG_FILENAME)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, data):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write(data if isinstance(data, str) else json.dumps(data))

    def test_no_file_no_env_means_defaults(self):
        cfg = load_config(env={}, repo_root=self.repo)
        self.assertEqual(cfg.source, Config().source)

    def test_repo_root_file(self):
        self.write({"max_processes": 50, "allowed_hosts": ["npm.pkg.github.com"]})
        cfg = load_config(env={}, repo_root=self.repo)
        self.assertEqual((cfg.max_processes, cfg.allowed_hosts), (50, ["npm.pkg.github.com"]))

    def test_invalid_json_and_missing_explicit_file(self):
        self.write("{not json")
        with self.assertRaises(ConfigError):
            load_config(env={}, repo_root=self.repo)
        with self.assertRaises(ConfigError):
            load_config(os.path.join(self.repo, "missing.json"), env={})
        with self.assertRaises(ConfigError):
            load_config(env={"CANARYCAGE_CONFIG": os.path.join(self.repo, "missing.json")}, repo_root=self.repo)

    def test_env_overrides_file(self):
        self.write({"allowed_hosts": ["a.example.com"], "fail_on_warning": False, "install_timeout_sec": 60})
        env = {"CANARYCAGE_ALLOWED_HOSTS": "npm.pkg.github.com, *.corp.example.com",
               "CANARYCAGE_FAIL_ON_WARNING": "true", "CANARYCAGE_IMPORT_TIMEOUT_SEC": "20",
               "CANARYCAGE_IGNORE_PACKAGES": "lodash pypi:six", "CANARYCAGE_SCAN_LOCKFILES": "off"}
        cfg = load_config(env=env, repo_root=self.repo)
        self.assertEqual(cfg.allowed_hosts, ["npm.pkg.github.com", "*.corp.example.com"])
        self.assertTrue(cfg.fail_on_warning)
        self.assertEqual((cfg.install_timeout_sec, cfg.import_timeout_sec), (60, 20))
        self.assertEqual(cfg.ignore_packages, ["lodash", "pypi:six"])
        self.assertFalse(cfg.scan_lockfiles)
        self.assertIn("CANARYCAGE_* environment variables", cfg.source)

    def test_env_only_and_validation(self):
        cfg = load_config(env={"CANARYCAGE_FAIL_ON_WARNING": "1"}, repo_root=self.repo)
        self.assertTrue(cfg.fail_on_warning)
        for env in ({"CANARYCAGE_FAIL_ON_WARNING": "maybe"}, {"CANARYCAGE_MAX_PROCESSES": "lots"},
                    {"CANARYCAGE_ALLOWED_HOSTS": "https://bad"}, {"CANARYCAGE_INSTALL_TIMEOUT_SEC": "1"}):
            with self.assertRaises(ConfigError, msg=env):
                load_config(env=env, repo_root=self.repo)
        self.assertEqual(env_overrides({"CANARYCAGE_ALLOWED_HOSTS": "  "}), {})


if __name__ == "__main__":
    unittest.main()
