"""Stage 4: terminal report, Chainguard/GitHub annotations, Markdown summary, JSON.

Annotations use the GitHub Actions workflow-command format, which Chainguard
Checks reads from the last 1 MiB of the log (max 50 per check), so they are
printed at the very end.
"""

from __future__ import annotations

import datetime
import json
import os
import tempfile
from dataclasses import dataclass, field
from typing import Any, TextIO

from .rules import CRITICAL, WARNING, Finding

RULE_LINE = "=" * 72
THIN_LINE = "-" * 72
MAX_ANNOTATIONS = 50

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_SCANNER_ERROR = 2


@dataclass
class PhaseRun:
    phase: str
    command: list[str] = field(default_factory=list)
    exit_code: int | None = None
    timed_out: bool = False
    duration_sec: float = 0.0
    process_count: int = 0
    trace_lines: int = 0
    notes: list[str] = field(default_factory=list)
    skipped: str = ""
    untrusted_processes: int = 0     # processes running package code (lifecycle scripts, build hooks, imports)
    stdout_tail: str = ""
    stderr_tail: str = ""
    network: list[str] = field(default_factory=list)  # decoded connects / DNS queries, for diagnostics


@dataclass
class PackageResult:
    change: Any                     # DependencyChange
    findings: list[Finding] = field(default_factory=list)
    phases: list[PhaseRun] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    scanner_errors: list[str] = field(default_factory=list)   # detonation could not be trusted (exit 2)

    @property
    def verdict(self) -> str:
        if any(f.severity == CRITICAL for f in self.findings):
            return "FAILED"
        if self.scanner_errors:
            return "ERROR"
        if self.findings:
            return "WARN"
        return "PASSED"


@dataclass
class Report:
    base_desc: str
    results: list[PackageResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    notices: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    fail_on_warning: bool = False
    duration_sec: float = 0.0
    environment: dict[str, Any] = field(default_factory=dict)
    generated_at: str = field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc)
                              .replace(microsecond=0).isoformat().replace("+00:00", "Z"))

    @property
    def findings(self) -> list[Finding]:
        return [f for r in self.results for f in r.findings]

    @property
    def criticals(self) -> int:
        return sum(1 for f in self.findings if f.severity == CRITICAL)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == WARNING)

    def exit_code(self) -> int:
        if self.criticals:
            return EXIT_FINDINGS
        if self.errors:
            return EXIT_SCANNER_ERROR
        if self.warning_count and self.fail_on_warning:
            return EXIT_FINDINGS
        return EXIT_OK

    @property
    def result_word(self) -> str:
        code = self.exit_code()
        if code == EXIT_FINDINGS:
            return "FAILED"
        if code == EXIT_SCANNER_ERROR:
            return "ERROR"
        return "PASSED with warnings" if self.warning_count else "PASSED"


# --------------------------------------------------------------------------
# Escaping
# --------------------------------------------------------------------------


def escape_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(text: str) -> str:
    return escape_data(text).replace(":", "%3A").replace(",", "%2C")


def _safe_line(text: str) -> str:
    """Never let report text start a line with '::' (would be read as a command)."""
    return "\n".join((" " + ln) if ln.startswith("::") else ln for ln in text.split("\n"))


# --------------------------------------------------------------------------
# Text report
# --------------------------------------------------------------------------


def _pkg_label(change: Any) -> str:
    extra = " (transitive, from lockfile)" if getattr(change, "transitive", False) else ""
    return f"{change.name}{extra}"


def format_finding(f: Finding) -> str:
    via = f" via {f.via}" if f.via else ""
    lines = [f"[{f.severity}] {f.rule_id} — {f.location} ({f.package}{via})"]
    lines.append(f"  Phase:       {f.phase_detail or f.phase}")
    if f.process_lineage:
        lines.append(f"  Lineage:     {f.process_lineage}")
    for i, ev in enumerate(f.syscall_evidence):
        lines.append(f"  {'Syscall:' if i == 0 else '':<12} {ev}")
    lines.append(f"  Detail:      {f.detail}")
    lines.append(f"  Remediation: {f.remediation}")
    return "\n".join(lines)


def render_text(report: Report, json_path: str | None = None) -> str:
    out = [RULE_LINE, "CanaryCage — Dynamic Dependency Detonation Report", RULE_LINE]
    out.append(f"Base ref: {report.base_desc} | Scanned: {len(report.results)} new/changed dependencies | "
               f"Result: {report.result_word}")
    out.append("")
    for r in report.results:
        c = r.change
        old = f" (was {c.old_specifier})" if getattr(c, "old_specifier", None) else ""
        out.append(f"• {c.ecosystem}:{_pkg_label(c)} {c.specifier}{old} — {c.location} — {r.verdict}")
        for ph in r.phases:
            if ph.skipped:
                out.append(f"    {ph.phase}: skipped ({ph.skipped})")
                continue
            status = "timeout" if ph.timed_out else f"exit {ph.exit_code}"
            out.append(f"    {ph.phase}: {status}, {ph.duration_sec:.1f}s, {ph.process_count} processes traced")
            for n in ph.notes:
                out.append(f"      note: {n}")
        for n in r.notes:
            out.append(f"    note: {n}")
    out.append("")
    for f in sorted(report.findings, key=lambda x: (x.severity != CRITICAL, x.manifest_path, x.line_number, x.rule_id)):
        out.append(format_finding(f))
        out.append("")
    for e in report.errors:
        out.append(f"[ERROR] {e}")
    for s in report.skipped:
        out.append(f"[SKIPPED] {s}")
    out.append(THIN_LINE)
    passed = sum(1 for r in report.results if r.verdict == "PASSED")
    warned = sum(1 for r in report.results if r.verdict == "WARN")
    failed = sum(1 for r in report.results if r.verdict in {"FAILED", "ERROR"})
    out.append(f"Summary: {passed} package{'s' if passed != 1 else ''} PASSED, {warned} WARN, {failed} FAILED "
               f"({report.criticals} critical, {report.warning_count} warnings) in {report.duration_sec:.1f}s")
    if json_path:
        out.append(f"JSON report written to: {json_path}")
    out.append(RULE_LINE)
    return _safe_line("\n".join(out))


# --------------------------------------------------------------------------
# Annotations and Markdown summary
# --------------------------------------------------------------------------


def render_annotations(report: Report) -> list[str]:
    lines: list[str] = []
    grouped: dict[tuple[str, int, str, str], list[Finding]] = {}
    for f in report.findings:
        grouped.setdefault((f.manifest_path, f.line_number, f.package, f.rule_id), []).append(f)
    ordered = sorted(grouped.items(), key=lambda kv: (kv[1][0].severity != CRITICAL, kv[0]))
    for (path, line, pkg, rule), fs in ordered:
        if len(lines) >= MAX_ANNOTATIONS:
            break
        f = fs[0]
        level = "error" if f.severity == CRITICAL else "warning"
        title = f"CanaryCage {rule} ({pkg})"
        msg = f"{f.detail}"
        if f.process_lineage:
            msg += f"\nLineage: {f.process_lineage}"
        if f.syscall_evidence:
            msg += f"\nSyscall: {f.syscall_evidence[0][:400]}"
        if len(fs) > 1:
            msg += f"\n(+{len(fs) - 1} more {rule} findings for this package)"
        msg += f"\nFix: {f.remediation}"
        props = f"title={escape_property(title)}"
        if path:
            props = f"file={escape_property(path)},line={max(1, line)}," + props
        lines.append(f"::{level} {props}::{escape_data(msg)}")
    for e in report.errors[: max(0, MAX_ANNOTATIONS - len(lines))]:
        lines.append(f"::error title=CanaryCage scanner error::{escape_data(e)}")
    return lines


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def _code(text: str) -> str:
    """Content for a Markdown code span: backticks would end the span."""
    return text.replace("`", "'").replace("|", "\\|")


def render_markdown(report: Report) -> str:
    icon = {"FAILED": "❌", "ERROR": "⛔", "WARN": "⚠️", "PASSED": "✅"}
    out = [f"### CanaryCage: {report.result_word}", ""]
    out.append(f"Detonated {len(report.results)} new or upgraded dependencies under `strace` "
               f"(base: `{_code(report.base_desc)}`). {report.criticals} critical, {report.warning_count} warnings.")
    out.append("")
    if report.results:
        out.append("| Package | Manifest | Verdict | Findings |")
        out.append("| --- | --- | --- | --- |")
        for r in report.results:
            c = r.change
            rules = ", ".join(sorted({f.rule_id for f in r.findings})) or "none"
            out.append(f"| `{_code(c.name)}` {_md(c.specifier)} | `{_code(c.location)}` | {icon[r.verdict]} {r.verdict} | {_md(rules)} |")
        out.append("")
    for f in report.findings:
        if f.severity != CRITICAL:
            continue
        out.append(f"<details><summary>{_md(f.rule_id)} in <code>{_md(f.package)}</code> at <code>{_md(f.location)}</code></summary>")
        out.append("")
        out.append(f"- **Phase:** {_md(f.phase_detail or f.phase)}")
        if f.process_lineage:
            out.append(f"- **Lineage:** `{_code(f.process_lineage)}`")
        if f.syscall_evidence:
            out.append(f"- **Syscall:** `{_code(f.syscall_evidence[0][:300])}`")
        out.append(f"- **Detail:** {_md(f.detail)}")
        out.append(f"- **Fix:** {_md(f.remediation)}")
        out.append("")
        out.append("</details>")
    for e in report.errors:
        out.append(f"- **Scanner error:** {_md(e)}")
    return "\n".join(out)


# --------------------------------------------------------------------------
# JSON + output
# --------------------------------------------------------------------------


def default_json_path() -> str:
    return os.path.join(tempfile.gettempdir(), "canarycage-report.json")


JSON_SCHEMA = "canarycage-report/v1"


def to_json(report: Report) -> dict[str, Any]:
    """Structured report: per package, its file:line, phases, and findings with lineage and syscalls."""
    from . import __version__

    def change_dict(c: Any) -> dict[str, Any]:
        keys = ("ecosystem", "name", "specifier", "old_specifier", "manifest_path", "line_number", "is_local",
                "resolved_install_target", "section", "transitive", "kind")
        d = {k: getattr(c, k, None) for k in keys}
        d["location"] = f"{d['manifest_path']}:{d['line_number']}" if d.get("manifest_path") else ""
        return d

    return {
        "schema": JSON_SCHEMA,
        "tool": "canarycage",
        "version": __version__,
        "generated_at": report.generated_at,
        "result": report.result_word,
        "exit_code": report.exit_code(),
        "base": report.base_desc,
        "duration_sec": round(report.duration_sec, 2),
        "critical": report.criticals,
        "warnings": report.warning_count,
        "environment": report.environment,
        "packages": [
            {
                "change": change_dict(r.change),
                "verdict": r.verdict,
                "phases": [dict(ph.__dict__) for ph in r.phases],
                "notes": r.notes,
                "scanner_errors": r.scanner_errors,
                "findings": [f.to_dict() for f in r.findings],
            }
            for r in report.results
        ],
        "errors": report.errors,
        "notices": report.notices,
        "scanner_warnings": report.warnings,
        "skipped": report.skipped,
    }


def write_json(report: Report, path: str) -> str | None:
    try:
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(to_json(report), fh, indent=2, default=str)
        return path
    except OSError:
        return None


def emit(report: Report, stream: TextIO, json_path: str | None = None, fmt: str = "text") -> int:
    """Print the report and return the exit code.

    `text` prints the log report, Markdown summary and PR annotations. `json`
    prints only the JSON document, for tools and the dashboard.
    """
    written = write_json(report, json_path) if json_path else None
    if fmt == "json":
        stream.write(json.dumps(to_json(report), indent=2, default=str) + "\n")
        stream.flush()
        return report.exit_code()
    for n in report.notices:
        stream.write(f"::notice title=CanaryCage::{escape_data(n)}\n")
    for w in report.warnings:
        stream.write(f"::warning title=CanaryCage::{escape_data(w)}\n")
    stream.write(render_text(report, written) + "\n")
    stream.write("::sandbox-summary::\n")
    stream.write(_safe_line(render_markdown(report)) + "\n")
    stream.write("::end-sandbox-summary::\n")
    for line in render_annotations(report):
        stream.write(line + "\n")
    stream.flush()
    return report.exit_code()
