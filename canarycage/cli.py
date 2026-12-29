#!/usr/bin/env python3
"""CanaryCage entrypoint: orchestrates Stages 0-4.

In Chainguard Checks this runs from the zipapp that `.chainguard/ci.yaml`
unpacks to /tmp/canarycage.pyz. From a source checkout run
`python3 -I -B canarycage/cli.py`; `-I` drops the script directory from
sys.path, so the package's parent is added back here.
"""

from __future__ import annotations

import os
import sys

sys.dont_write_bytecode = True
_PKG_PARENT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PKG_PARENT not in sys.path:
    sys.path.insert(0, _PKG_PARENT)

import argparse  # noqa: E402
import datetime  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import time  # noqa: E402

from canarycage import __version__  # noqa: E402
from canarycage.config import ConfigError, is_ephemeral, load_config  # noqa: E402
from canarycage.diff_detector import DependencyChange, detect_changes, find_repo_root  # noqa: E402
from canarycage.reporter import EXIT_SCANNER_ERROR, Report, default_json_path, emit, escape_data, to_json, write_json  # noqa: E402

SKIP_LINE = "[CanaryCage] No new or upgraded Node.js/Python dependencies in this PR. Skipping detonation."

__all__ = ["main", "is_ephemeral", "seconds_left", "SKIP_LINE"]


def seconds_left(env: dict[str, str]) -> float | None:
    raw = env.get("CG_DEADLINE")
    if not raw:
        return None
    try:
        deadline = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (deadline - datetime.datetime.now(datetime.timezone.utc)).total_seconds()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="canarycage", description="Dynamic dependency detonation sandbox for Chainguard Checks.")
    p.add_argument("--version", action="version", version=f"canarycage {__version__}")
    p.add_argument("--base", help="git ref to diff against (default: CHAINGUARD_BASE_REVISION / merge parent / HEAD~1)")
    p.add_argument("--scan-all", action="store_true", help="treat every dependency in every manifest as new")
    p.add_argument("--repo", help="repository root (default: git toplevel of the current directory)")
    p.add_argument("--config", help="path to a JSON config file (default: <repo>/.canarycage.json; "
                                    "CANARYCAGE_<KEY> environment variables override it)")
    p.add_argument("--json-out", default=None, metavar="PATH",
                   help=f"write the structured JSON report to PATH (default after a detonation: {default_json_path()})")
    p.add_argument("--format", choices=["text", "json"], default="text",
                   help="stdout format: text (log report + PR annotations) or json (the JSON report only; "
                        "progress lines go to stderr)")
    p.add_argument("--strict", action="store_true", help="fail on WARNING findings too")
    p.add_argument("--dry-run", action="store_true", help="list the dependencies that would be detonated, then exit")
    p.add_argument("--allow-local-detonation", action="store_true",
                   help="detonate outside a disposable CI VM (plants decoys in a scratch HOME only)")
    p.add_argument("--keep-artifacts", action="store_true", help="keep scratch dirs and traces for debugging")
    p.add_argument("--self-test", nargs="?", const="all", choices=["all", "probe", "unit", "fixtures"],
                   help="run CanaryCage's own probe/unit tests/demo fixtures")
    p.add_argument("--probe", action="store_true", help="shortcut for --self-test probe")
    sub = p.add_subparsers(dest="command")
    pt = sub.add_parser("parse-trace", help="debug: parse an strace log")
    pt.add_argument("file")
    pt.add_argument("--phase", choices=["install", "import"], default="install")
    pt.add_argument("--root-cwd", default="/")
    pt.add_argument("--tree", action="store_true", help="print the process tree")
    pt.add_argument("--net", action="store_true", help="print decoded network activity")
    at = sub.add_parser("analyze-trace", help="debug: run the rules over an strace log")
    at.add_argument("file")
    at.add_argument("--phase", choices=["install", "import"], default="install")
    at.add_argument("--root-cwd", default="/")
    at.add_argument("--scratch", default=None, help="sandbox dir (default: --root-cwd)")
    at.add_argument("--home", action="append", default=None, help="canary home(s) to watch (default: /root)")
    at.add_argument("--allowed-host", action="append", default=[])
    at.add_argument("--resolver", action="append", default=[])
    at.add_argument("--package", default="(trace)")
    at.add_argument("--format", choices=["text", "json"], default="text")
    at.add_argument("--json-out", default=None, metavar="PATH")
    pc = sub.add_parser("plant-canaries", help="debug: plant canaries in a directory")
    pc.add_argument("--home", required=True)
    return p


# --------------------------------------------------------------------------
# Debug subcommands
# --------------------------------------------------------------------------


def cmd_parse_trace(args) -> int:
    from canarycage.netdecode import extract_network
    from canarycage.strace_parser import parse_trace_file, process_label

    res = parse_trace_file(args.file, args.phase, args.root_cwd)
    if args.tree:
        def walk(pid: int, depth: int) -> None:
            n = res.tree.nodes[pid]
            mark = " [untrusted]" if n.in_untrusted_code else ""
            print(f"{'  ' * depth}{process_label(n)} ({n.pid}) cwd={n.cwd}{mark}")
            for c in n.children:
                if c in res.tree.nodes:
                    walk(c, depth + 1)
        for pid, n in res.tree.nodes.items():
            if n.ppid is None:
                walk(pid, 0)
    elif args.net:
        facts = extract_network(res.events)
        for c in facts.connections:
            names = ",".join(sorted(facts.names_for(c.ip, c.port))) or "-"
            print(f"{c.kind} pid={c.ev.tgid} {c.proto} {c.ip}:{c.port} names={names} result={c.ev.errno or 'ok'}")
        for q in facts.dns_queries:
            print(f"dns-query pid={q.ev.tgid} {q.name} type={q.qtype} server={q.server}")
        for ip, names in sorted(facts.ip_names.items()):
            print(f"dns-answer {ip} <- {','.join(sorted(names))}")
    else:
        for ev in res.events:
            print(json.dumps({"seq": ev.seq, "pid": ev.pid, "tgid": ev.tgid, "syscall": ev.name, "tainted": ev.tainted,
                              "path": ev.path, "access": ev.access, "argv": ev.argv or None, "ret": ev.ret,
                              "errno": ev.errno}))
    print(f"# {res.line_count} lines, {len(res.events)} events, {res.unparsed} unparsed, "
          f"{res.tree.process_count} processes", file=sys.stderr)
    return 0


def cmd_analyze_trace(args) -> int:
    from canarycage import canary as cm
    from canarycage.reporter import PackageResult
    from canarycage.rules import NetPolicy, PhaseInput, evaluate_phase
    from canarycage.strace_parser import parse_trace_file

    homes = args.home or ["/root"]
    ctx = cm.CanaryContext(run_id="analyze", det_home=homes[0], homes=homes)
    for h in homes:
        for rel, _kind, desc in cm.UNIVERSAL_CANARIES:
            ctx.canary_files[h.rstrip("/") + "/" + rel] = desc
        for d in cm.CANARY_DIRS:
            ctx.canary_dirs.append(h.rstrip("/") + "/" + d)
        for rel, _kind, desc in cm.GATED_CANARIES:
            ctx.gated_files[h.rstrip("/") + "/" + rel] = desc
    res = parse_trace_file(args.file, args.phase, args.root_cwd)
    pol = NetPolicy(allowed_hosts=args.allowed_host if args.phase == "install" else [], resolver_ips=set(args.resolver))
    change = DependencyChange("npm", args.package, "", None, "", 0, False, "")
    inp = PhaseInput(args.phase, res, ctx, pol, args.scratch or args.root_cwd)
    report = Report(base_desc=f"trace {os.path.basename(args.file)}")
    report.results.append(PackageResult(change, evaluate_phase(inp, change)))
    return emit(report, sys.stdout, args.json_out, args.format)


def cmd_plant(args) -> int:
    from canarycage import canary as cm

    ctx = cm.plant_canaries(args.home, os.path.join(args.home, ".canarycage-cfg"))
    print(f"planted {len(ctx.planted)} canaries, kept {len(ctx.skipped_existing)} existing files untouched")
    for p in ctx.planted:
        print(f"  {p}")
    for label, value in ctx.sentinels.items():
        print(f"  sentinel {label} = {value}")
    return 0


# --------------------------------------------------------------------------
# Main scan
# --------------------------------------------------------------------------


_LOG = sys.stdout  # progress/annotation lines; stderr when --format json keeps stdout pure JSON


def _print(msg: str) -> None:
    _LOG.write(msg + "\n")
    _LOG.flush()


def _export_early(args, report: Report, code: int) -> int:
    """Early exits (nothing to detonate, non-Linux, dry run) still honour --json-out/--format json."""
    if args.json_out:
        write_json(report, args.json_out)
    if args.format == "json":
        sys.stdout.write(json.dumps(to_json(report), indent=2, default=str) + "\n")
        sys.stdout.flush()
    return code


def run_scan(args, env: dict[str, str]) -> int:
    t0 = time.monotonic()
    repo = find_repo_root(args.repo or os.getcwd())
    try:
        cfg = load_config(args.config, env, repo_root=repo)
    except ConfigError as exc:
        _print(f"::error title=CanaryCage configuration::{escape_data(str(exc))}")
        return EXIT_SCANNER_ERROR
    if args.strict:
        cfg.fail_on_warning = True
    det = detect_changes(repo, cfg, args.base, args.scan_all, env)
    for w in cfg.warnings + det.warnings:
        _print(f"::warning title=CanaryCage::{escape_data(w)}")
    for n in det.notices:
        _print(f"::notice title=CanaryCage::{escape_data(n)}")
    if det.self_modified:
        _print("::notice title=CanaryCage::This PR changes .chainguard/, so this run uses the PR's own copy of "
               "CanaryCage. Protect .chainguard/ with CODEOWNERS review.")
    if det.config_modified:
        _print("::notice title=CanaryCage::This PR changes .canarycage.json, so its own settings (allowed hosts, "
               "ignored packages) apply to this run. Protect .canarycage.json with CODEOWNERS review.")
    base_desc = (det.base.how + (f" ({det.base.sha[:12]})" if det.base.sha else "")) if det.base else "unknown"
    if not det.changes:
        _print(SKIP_LINE)
        return _export_early(args, Report(base_desc=base_desc, notices=[SKIP_LINE]), 0)

    _print(f"[CanaryCage] {len(det.changes)} new/upgraded dependencies to detonate (base: {base_desc}):")
    for c in det.changes:
        extra = f" (was {c.old_specifier})" if c.old_specifier else ""
        _print(f"  - {c.ecosystem}:{c.name} {c.specifier}{extra} at {c.location}")
    for c in det.covered:
        _print(f"  = {c.ecosystem}:{c.name}@{c.specifier} at {c.location} (covered by its parent's detonation)")
    report = Report(base_desc=base_desc, fail_on_warning=cfg.fail_on_warning)
    report.skipped = [f"{c.ecosystem}:{c.name} at {c.location}: max_packages_per_pr ({cfg.max_packages_per_pr}) reached"
                      for c in det.truncated]
    if args.dry_run:
        report.skipped += [f"{c.ecosystem}:{c.name} {c.specifier} at {c.location}: dry run" for c in det.changes]
        return _export_early(args, report, 0)
    if not sys.platform.startswith("linux"):
        msg = ("Detonation needs Linux with strace; dependencies were listed but not detonated. "
               "Chainguard Checks runs this on Linux.")
        _print(f"::warning title=CanaryCage::{msg}")
        report.warnings.append(msg)
        return _export_early(args, report, 0)
    if not is_ephemeral(env) and not args.allow_local_detonation:
        msg = ("Not running in a disposable CI VM, so untrusted packages were not executed. "
               "Re-run with --allow-local-detonation to detonate with a scratch HOME.")
        _print(f"::warning title=CanaryCage::{msg}")
        report.warnings.append(msg)
        return _export_early(args, report, 0)
    if not shutil.which("strace"):
        report.errors.append("strace not found on PATH; add 'strace' to environment.packages in .chainguard/ci.yaml")
        report.duration_sec = time.monotonic() - t0
        return emit(report, sys.stdout, args.json_out or default_json_path(), args.format)

    from canarycage import sandbox

    ecosystems = {c.ecosystem for c in det.changes}
    rt = sandbox.create_runtime(repo, cfg, is_ephemeral(env), ecosystems)
    report.environment = {
        "strace": rt.caps.version, "seccomp_bpf": rt.caps.seccomp_bpf, "detonation_user": rt.run_as or "current user",
        "network_namespace": rt.netns, "resolvers": sorted(rt.resolver_ips), "run_dir": rt.run_dir,
    }
    _print(f"[CanaryCage] sandbox: user={rt.run_as or 'current'} netns={rt.netns} seccomp={rt.caps.seccomp_bpf} "
           f"canaries={len(rt.canary.planted)}")
    for n in rt.notes:
        report.notices.append(n)
    try:
        for idx, change in enumerate(det.changes):
            left = seconds_left(env)
            budget = cfg.install_timeout_sec + cfg.import_timeout_sec + 30
            if left is not None and left < budget:
                report.skipped.append(f"{change.ecosystem}:{change.name} at {change.location}: check deadline too close")
                continue
            t = time.monotonic()
            res = sandbox.detonate(rt, cfg, change, idx)
            report.results.append(res)
            for err in res.scanner_errors:
                report.errors.append(f"{change.ecosystem}:{change.name} at {change.location}: {err}")
            crit = sum(1 for f in res.findings if f.severity == "CRITICAL")
            _print(f"[CanaryCage] {res.verdict:<6} {change.ecosystem}:{change.name} ({time.monotonic() - t:.1f}s, "
                   f"{crit} critical, {len(res.findings) - crit} warnings)")
    finally:
        sandbox.cleanup(rt, keep=args.keep_artifacts)
    if report.skipped:
        report.warnings.append(f"{len(report.skipped)} dependencies were not detonated (see [SKIPPED] lines)")
    report.duration_sec = time.monotonic() - t0
    return emit(report, sys.stdout, args.json_out or default_json_path(), args.format)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    global _LOG
    _LOG = sys.stderr if getattr(args, "format", "text") == "json" else sys.stdout
    env = dict(os.environ)
    if args.command == "parse-trace":
        return cmd_parse_trace(args)
    if args.command == "analyze-trace":
        return cmd_analyze_trace(args)
    if args.command == "plant-canaries":
        return cmd_plant(args)
    if args.probe or args.self_test:
        from canarycage import selftest

        repo = find_repo_root(args.repo or os.getcwd())
        try:
            cfg = load_config(args.config, env, repo_root=repo)
        except ConfigError as exc:
            _print(f"::error title=CanaryCage configuration::{escape_data(str(exc))}")
            return EXIT_SCANNER_ERROR
        return selftest.run("probe" if args.probe else args.self_test, repo, cfg, sys.stdout)
    return run_scan(args, env)


if __name__ == "__main__":
    sys.exit(main())
