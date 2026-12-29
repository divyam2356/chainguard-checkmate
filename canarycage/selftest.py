"""On-demand self-test: platform probe, unit tests, and demo fixture detonation.

Run with `cli.py --self-test [all|probe|unit|fixtures]`. In repositories that
copy only `.chainguard/` (no tests/ or demo-packages/), the unit and fixture
modes print a skip line and pass.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import TextIO

from .config import Config, is_ephemeral
from .diff_detector import DependencyChange
from .reporter import PackageResult


def run_probe(out: TextIO) -> int:
    """Print the microVM facts CanaryCage depends on."""
    from . import sandbox

    w = out.write
    w("== CanaryCage platform probe ==\n")
    w(f"platform: {platform.platform()} machine={platform.machine()} python={sys.version.split()[0]}\n")
    if hasattr(os, "geteuid"):
        w(f"euid={os.geteuid()} HOME={os.environ.get('HOME')} cwd={os.getcwd()}\n")
    for t in ("strace", "node", "npm", "git", "python3", "unshare"):
        w(f"tool {t}: {shutil.which(t)}\n")
    npm = shutil.which("npm")
    if npm:
        w(f"npm version: {sandbox.npm_version(npm) or '?'}\n")
        for key in ("ignore-scripts", "install-links", "allow-scripts", "strict-allow-scripts"):
            try:
                val = subprocess.run([npm, "config", "get", key], capture_output=True, timeout=60,
                                     stdin=subprocess.DEVNULL).stdout.decode("utf-8", "replace").strip()
            except (OSError, subprocess.SubprocessError):
                val = "?"
            w(f"npm config {key}={val}\n")
    strace = shutil.which("strace")
    if strace:
        user = "nobody" if _user_exists("nobody") else None
        caps = sandbox.probe_strace(strace, user)
        w(f"strace: {caps.version} seccomp_bpf={caps.seccomp_bpf} kill_on_exit={caps.kill_on_exit} "
          f"-u {user}={caps.user_ok}\n")
    w(f"netns (os.unshare CLONE_NEWNET): {sandbox.netns_supported() if hasattr(os, 'unshare') else False}\n")
    servers, search = sandbox.read_resolv_conf()
    w(f"resolv.conf nameservers={servers} search={search}\n")
    for k in sorted(os.environ):
        if k.startswith(("CG_", "CHAINGUARD_")) or k in sandbox.CERT_VARS or k in sandbox.PROXY_VARS or k == "CI":
            w(f"env {k}={os.environ[k]}\n")
    w(f"resolved registry.npmjs.org={sorted(sandbox.resolve_hosts(['registry.npmjs.org']))}\n")
    if strace:
        _probe_trace(strace, out)
    return 0


def _user_exists(name: str) -> bool:
    try:
        with open("/etc/passwd", encoding="utf-8") as fh:
            return any(line.split(":", 1)[0] == name for line in fh)
    except OSError:
        return False


def _probe_trace(strace: str, out: TextIO) -> None:
    code = (
        "import socket\n"
        "try: socket.getaddrinfo('canarycage-probe.invalid', 443)\n"
        "except OSError as e: print('dns:', e)\n"
        "s = socket.socket(); s.settimeout(2)\n"
        "try: s.connect(('198.51.100.42', 443))\n"
        "except OSError as e: print('connect:', e)\n"
    )
    with tempfile.TemporaryDirectory() as td:
        log = os.path.join(td, "probe.strace")
        cmd = [strace, "-f", "-yy", "-x", "-q", "-s", "256", "-e", "trace=connect,sendto,sendmmsg,recvfrom",
               "-o", log, "--", sys.executable, "-I", "-c", code]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=30)
            out.write(f"probe program output: {proc.stdout.decode(errors='replace').strip()}\n")
        except (OSError, subprocess.SubprocessError) as exc:
            out.write(f"probe trace failed: {exc}\n")
            return
        try:
            with open(log, encoding="utf-8", errors="replace") as fh:
                out.write("probe trace:\n")
                for line in fh.readlines()[:40]:
                    out.write("  " + line.rstrip()[:300] + "\n")
        except OSError:
            pass


def run_unit(repo: str, out: TextIO) -> int:
    tests_dir = os.path.join(repo, "tests")
    if not os.path.isdir(tests_dir):
        out.write("[CanaryCage self-test] no tests/ directory in this repository; unit tests skipped.\n")
        return 0
    sys.dont_write_bytecode = True
    if tests_dir not in sys.path:
        sys.path.insert(0, tests_dir)
    suite = unittest.defaultTestLoader.discover(start_dir=tests_dir, pattern="test_*.py", top_level_dir=tests_dir)
    result = unittest.TextTestRunner(stream=out, verbosity=1).run(suite)
    return 0 if result.wasSuccessful() else 1


def load_fixture_spec(repo: str) -> list[dict] | None:
    path = os.path.join(repo, "demo-packages", "selftest.json")
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as fh:
        return json.load(fh).get("fixtures", [])


def fixture_change(repo: str, fx: dict) -> DependencyChange:
    eco = fx["ecosystem"]
    if fx.get("path"):
        target = os.path.normpath(os.path.join(repo, fx["path"]))
        spec = ("file:./" if eco == "npm" else "./") + fx["path"]
        return DependencyChange(eco, fx["name"], spec, None, "demo-packages/selftest.json", 1, True, target,
                                "selftest", False, "local")
    return DependencyChange(eco, fx["name"], fx["target"], None, "demo-packages/selftest.json", 1, False,
                            fx["target"], "selftest", False, "registry")


def evaluate_fixture(fx: dict, res: PackageResult) -> tuple[bool, str]:
    """Compare actual findings against the fixture's expectations."""
    actual = {"install": set(), "import": set()}
    for f in res.findings:
        actual.setdefault(f.phase, set()).add(f.rule_id)
    if res.scanner_errors:
        return False, "scanner error: " + "; ".join(res.scanner_errors)
    if fx.get("must_pass"):
        if res.findings:
            return False, f"expected no findings, got {sorted(actual['install'] | actual['import'])}"
        return True, "no findings"
    problems = []
    for phase, rules in (fx.get("expect") or {}).items():
        missing = set(rules) - actual.get(phase, set())
        if missing:
            problems.append(f"{phase} missing {sorted(missing)}")
    for phase in fx.get("expect_clean_phases", []):
        if actual.get(phase):
            problems.append(f"{phase} expected clean, got {sorted(actual[phase])}")
    if problems:
        return False, "; ".join(problems)
    got = {p: sorted(r) for p, r in actual.items() if r}
    return True, f"detected {got}"


def write_output_tails(out: TextIO, ph) -> None:
    """Show what the package manager printed, so skipped scripts are diagnosable from the log."""
    for label, text in (("stdout", ph.stdout_tail), ("stderr", ph.stderr_tail)):
        out.write(f"      {ph.phase} {label}:{'' if text else ' (empty)'}\n")
        for line in text.splitlines():
            out.write(f"        | {line}\n")


def run_fixtures(repo: str, cfg: Config, out: TextIO) -> int:
    from . import sandbox

    fixtures = load_fixture_spec(repo)
    if fixtures is None:
        out.write("[CanaryCage self-test] no demo-packages/selftest.json in this repository; fixtures skipped.\n")
        return 0
    if not sys.platform.startswith("linux") or not shutil.which("strace"):
        out.write("[CanaryCage self-test] fixture detonation needs Linux with strace; skipped.\n")
        return 0
    if not (is_ephemeral(os.environ) or os.environ.get("CANARYCAGE_E2E") == "1"):
        out.write("[CanaryCage self-test] not in a disposable CI VM; set CANARYCAGE_E2E=1 to detonate fixtures here.\n")
        return 0
    ecosystems = {fx["ecosystem"] for fx in fixtures}
    rt = sandbox.create_runtime(repo, cfg, ephemeral=is_ephemeral(os.environ), ecosystems=ecosystems)
    out.write(f"runtime: user={rt.run_as or 'current'} strace={rt.caps.version} seccomp={rt.caps.seccomp_bpf} "
              f"netns={rt.netns} npm={rt.npm_version or '?'} notes={rt.notes}\n")
    failures = 0
    try:
        for idx, fx in enumerate(fixtures):
            change = fixture_change(repo, fx)
            res = sandbox.detonate(rt, cfg, change, idx)
            ok, why = evaluate_fixture(fx, res)
            failures += 0 if ok else 1
            out.write(f"[{'PASS' if ok else 'FAIL'}] {fx['ecosystem']}:{fx['name']}: {why}\n")
            for ph in res.phases:
                out.write(f"    {ph.phase}: exit={ph.exit_code} timeout={ph.timed_out} procs={ph.process_count} "
                          f"untrusted_procs={ph.untrusted_processes} {ph.skipped} {' | '.join(ph.notes)}\n")
                if not ok and not ph.skipped:
                    write_output_tails(out, ph)
                    for line in ph.network:
                        out.write(f"      net | {line}\n")
            for e in res.scanner_errors:
                out.write(f"    scanner error: {e}\n")
            for n in res.notes:
                out.write(f"    note: {n}\n")
            for f in res.findings:
                out.write(f"    {f.severity} {f.rule_id} [{f.phase_detail}] {f.detail[:200]}\n")
                if f.process_lineage:
                    out.write(f"        lineage: {f.process_lineage}\n")
    finally:
        sandbox.cleanup(rt)
    out.write(f"[CanaryCage self-test] fixtures: {len(fixtures) - failures}/{len(fixtures)} matched expectations\n")
    return 0 if failures == 0 else 1


def run(mode: str, repo: str, cfg: Config, out: TextIO) -> int:
    codes = []
    if mode in {"all", "probe"}:
        codes.append(run_probe(out))
    if mode in {"all", "unit"}:
        codes.append(run_unit(repo, out))
    if mode in {"all", "fixtures"}:
        codes.append(run_fixtures(repo, cfg, out))
    return max(codes) if codes else 0
