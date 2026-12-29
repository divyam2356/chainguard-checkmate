"""The Firedrill dashboard: static, dependency-free, XSS-safe, and fed by real engine output."""

import json
import os
import re
import unittest

import _bootstrap
import build_check_yaml
import build_dashboard_samples
from canarycage.reporter import JSON_SCHEMA
from canarycage.rules import RULE_TITLES

DASH = os.path.join(_bootstrap.REPO_ROOT, "dashboard")


def read(name):
    with open(os.path.join(DASH, name), encoding="utf-8") as fh:
        return fh.read()


def samples():
    text = read("sample-reports.js")
    return json.loads(text[text.index("= ") + 2:].rstrip().rstrip(";"))


class DashboardTests(unittest.TestCase):
    def test_files_exist_and_are_self_contained(self):
        for name in ("index.html", "styles.css", "app.js", "sample-reports.js"):
            self.assertTrue(os.path.isfile(os.path.join(DASH, name)), name)
        html = read("index.html")
        self.assertIn("Content-Security-Policy", html)
        self.assertIn("connect-src 'none'", html)
        scripts = re.findall(r'<script[^>]*src="([^"]+)"', html)
        self.assertEqual(scripts, ["./sample-reports.js", "./app.js"])
        for ref in re.findall(r'(?:href|src)="([^"]+)"', html):
            # Relative paths keep it working on GitHub Pages subpaths (/<repo>/dashboard/) and localhost.
            self.assertTrue(ref.startswith(("./", "#", "data:", "https://")), f"non-relative asset path: {ref}")
        self.assertNotRegex(html, r"<script(?![^>]*src=)[^>]*>", "no inline scripts")
        self.assertNotRegex(html, r"\son[a-z]+=", "no inline event handlers")
        external = set(re.findall(r'(?:href|src)="(https?://[^/"]+)', html))
        self.assertEqual(external, {"https://fonts.googleapis.com", "https://fonts.gstatic.com"})
        self.assertIn("Outfit", read("styles.css"))

    def test_app_never_parses_report_strings_as_html(self):
        js = read("app.js")
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(sink, js, sink)
        for rule in RULE_TITLES:
            self.assertIn(rule, js, "the rule filter must list every rule")

    def test_samples_are_in_sync_with_the_engine(self):
        self.assertEqual(read("sample-reports.js"), build_dashboard_samples.render(),
                         "run: python scripts/build_dashboard_samples.py")

    def test_samples_cover_the_three_scenarios_in_report_schema(self):
        data = {s["id"]: s["report"] for s in samples()}
        self.assertEqual(set(data), {"npm-agent-backdoor", "py-proc-dropper", "clean-pr"})
        for report in data.values():
            self.assertEqual((report["schema"], report["tool"]), (JSON_SCHEMA, "canarycage"))
            for key in ("result", "exit_code", "packages", "critical", "warnings", "generated_at"):
                self.assertIn(key, report)
        rules = lambda r: {f["rule_id"] for p in r["packages"] for f in p["findings"]}  # noqa: E731
        self.assertEqual(rules(data["npm-agent-backdoor"]), {"CC001_CANARY_FILE_ACCESS", "CC002_CANARY_EXFILTRATION",
                                                            "CC003_UNAUTHORIZED_EGRESS", "CC005_FS_PERSISTENCE"})
        self.assertEqual(rules(data["py-proc-dropper"]), {"CC005_FS_PERSISTENCE", "CC008_PROC_MEMORY_SCRAPE",
                                                         "CC009_DROP_AND_EXEC"})
        self.assertEqual((data["clean-pr"]["result"], data["clean-pr"]["exit_code"], rules(data["clean-pr"])),
                         ("PASSED", 0, set()))
        for r in (data["npm-agent-backdoor"], data["py-proc-dropper"]):
            self.assertEqual((r["result"], r["exit_code"]), ("FAILED", 1))
            for p in r["packages"]:
                for f in p["findings"]:
                    self.assertRegex(f["location"], r"^(package\.json|requirements\.txt):\d+$")
                    self.assertTrue(f["remediation"] and f["remediation_command"], f["rule_id"])
                    if f["pid"] is not None:
                        self.assertTrue(f["lineage"] and f["lineage"][-1]["pid"] == f["pid"])
                        self.assertTrue(f["syscall_evidence"])

    def test_dashboard_is_not_part_of_the_check(self):
        with open(_bootstrap.CHECK_YAML, encoding="utf-8") as fh:
            embedded = build_check_yaml.embedded_files(fh.read())
        self.assertFalse([n for n in embedded if not (n == "__main__.py" or n.startswith("canarycage/"))])
        self.assertEqual(os.listdir(os.path.join(_bootstrap.REPO_ROOT, ".chainguard")), ["ci.yaml"])


if __name__ == "__main__":
    unittest.main()
