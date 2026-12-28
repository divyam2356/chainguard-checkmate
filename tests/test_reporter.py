import io
import json
import os
import tempfile
import unittest

import _bootstrap  # noqa: F401
from canarycage.diff_detector import DependencyChange
from canarycage.reporter import (
    MAX_ANNOTATIONS,
    PackageResult,
    PhaseRun,
    Report,
    emit,
    escape_data,
    escape_property,
    render_annotations,
)
from canarycage.rules import CRITICAL, WARNING, Finding


def change(name="npm-canary-stealer", line=14):
    return DependencyChange("npm", name, "file:./demo-packages/x", None, "package.json", line, True, "/abs")


def finding(rule="CC001_CANARY_FILE_ACCESS", sev=CRITICAL, pkg="npm-canary-stealer", line=14, detail="read key"):
    return Finding(rule, sev, "install", "t", detail, ["openat(...) = 3"], "npm (1) -> sh -c (2)", "Remove it.",
                   pkg, "npm", "package.json", line, "install (postinstall hook)")


class ReporterTests(unittest.TestCase):
    def test_exit_codes(self):
        r = Report("HEAD^1")
        self.assertEqual(r.exit_code(), 0)
        r.results.append(PackageResult(change(), [finding(sev=WARNING)]))
        self.assertEqual(r.exit_code(), 0)
        r.fail_on_warning = True
        self.assertEqual(r.exit_code(), 1)
        r.fail_on_warning = False
        r.errors.append("strace missing")
        self.assertEqual(r.exit_code(), 2)
        r.results[0].findings.append(finding())
        self.assertEqual(r.exit_code(), 1)

    def test_escaping(self):
        self.assertEqual(escape_data("a%b\nc\r"), "a%25b%0Ac%0D")
        self.assertEqual(escape_property("a:b,c"), "a%3Ab%2Cc")

    def test_annotation_format_and_cap(self):
        r = Report("HEAD^1")
        r.results.append(PackageResult(change(), [finding(detail="multi\nline")]))
        line = render_annotations(r)[0]
        self.assertTrue(line.startswith("::error file=package.json,line=14,title=CanaryCage CC001_CANARY_FILE_ACCESS (npm-canary-stealer)::"))
        self.assertNotIn("\n", line)
        many = Report("x", results=[PackageResult(change(f"p{i}", i + 1), [finding(pkg=f"p{i}", line=i + 1)]) for i in range(80)])
        self.assertEqual(len(render_annotations(many)), MAX_ANNOTATIONS)

    def test_full_output(self):
        r = Report("HEAD^1 (abc)")
        r.results.append(PackageResult(change(), [finding(), finding("CC003_UNAUTHORIZED_EGRESS", detail="198.51.100.42:443")],
                                       [PhaseRun("install", exit_code=0, duration_sec=3.2, process_count=4)]))
        r.results.append(PackageResult(change("npm-benign-utils", 15), [], [PhaseRun("install", exit_code=0)]))
        buf = io.StringIO()
        with tempfile.TemporaryDirectory() as td:
            jp = os.path.join(td, "r.json")
            code = emit(r, buf, jp)
            with open(jp) as fh:
                data = json.load(fh)
        text = buf.getvalue()
        self.assertEqual(code, 1)
        self.assertIn("[CRITICAL] CC001_CANARY_FILE_ACCESS — package.json:14 (npm-canary-stealer)", text)
        self.assertIn("Summary: 1 package PASSED, 0 WARN, 1 FAILED (2 critical, 0 warnings)", text)
        self.assertIn("::sandbox-summary::", text)
        self.assertTrue(text.rstrip().splitlines()[-1].startswith("::error "))
        self.assertEqual(data["critical"], 2)
        self.assertEqual(data["packages"][0]["findings"][0]["location"], "package.json:14")
        for ln in text.splitlines():
            if ln.startswith("::"):
                self.assertRegex(ln, r"^::(error|warning|notice|sandbox-summary|end-sandbox-summary)\b")


if __name__ == "__main__":
    unittest.main()
