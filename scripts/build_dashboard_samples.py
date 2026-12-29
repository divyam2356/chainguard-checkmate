#!/usr/bin/env python3
"""Generate dashboard/sample-reports.js from CanaryCage's real engine.

Each sample runs realistic strace logs (modelled on the npm-agent-backdoor and
py-proc-dropper fixtures) through the actual parser, rules and JSON exporter,
so the dashboard always shows reports in the exact `canarycage-report/v1`
schema. Output is deterministic; tests/test_dashboard.py checks it is in sync.

Usage:
  python scripts/build_dashboard_samples.py           # regenerate
  python scripts/build_dashboard_samples.py --check   # exit 1 if stale
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from canarycage import canary as cm  # noqa: E402
from canarycage.diff_detector import DependencyChange  # noqa: E402
from canarycage.reporter import PackageResult, PhaseRun, Report, to_json  # noqa: E402
from canarycage.rules import NetPolicy, PhaseInput, evaluate_phase  # noqa: E402
from canarycage.strace_parser import parse_trace  # noqa: E402

OUT_PATH = REPO / "dashboard" / "sample-reports.js"
GENERATED_AT = "2026-12-28T10:00:00Z"
HOME = "/home/canarycage"
RUN = "/var/tmp/canarycage-8c1d2e3f"
RESOLVER = "10.0.2.3"
NPM_TOKEN_SENTINEL = "CCAGE_CANARY_5f1e9a3c7b2d4e60"
ENVIRONMENT = {"strace": "strace -- version 7.4", "seccomp_bpf": True, "detonation_user": "canarycage",
               "network_namespace": True, "resolvers": [RESOLVER], "run_dir": RUN}
NPM_INSTALL = ["npm", "install", "--no-audit", "--no-fund", "--ignore-scripts=false", "--install-links",
               "--foreground-scripts", "--loglevel=error", "--no-update-notifier"]


def esc(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 and chr(b) not in '"\\' else f"\\x{b:02x}" for b in data)


def dns_wire(name: str, qtype: int, answer: bytes | None = None, nxdomain: bool = False, qid: int = 0x5a3c) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    if answer is None and not nxdomain:
        return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)
    flags, ancount = (0x8183, 0) if nxdomain else (0x8180, 1)
    msg = struct.pack("!HHHHHH", qid, flags, 1, ancount, 0, 0) + q + struct.pack("!HH", qtype, 1)
    if answer is not None:
        msg += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, len(answer)) + answer
    return msg


def canary_ctx() -> cm.CanaryContext:
    ctx = cm.CanaryContext(run_id="8c1d2e3f", det_home=HOME, homes=[HOME, "/root"])
    for home in ctx.homes:
        for rel, _kind, desc in cm.UNIVERSAL_CANARIES:
            ctx.canary_files[f"{home}/{rel}"] = f"{desc} (~/{rel})" if home == HOME else f"{desc} ({home}/{rel})"
        ctx.canary_dirs.extend(f"{home}/{d}" for d in cm.CANARY_DIRS)
        for rel, _kind, desc in cm.GATED_CANARIES:
            ctx.gated_files[f"{home}/{rel}"] = desc
    ctx.sentinels = {"file:~/.npmrc": NPM_TOKEN_SENTINEL, "env:AWS_SECRET_ACCESS_KEY": "CCAGE_CANARY_0b7e44d91c2a6f35"}
    ctx.needles = cm.build_needles(ctx.sentinels)
    return ctx


def evaluate(change, phase: str, lines: list[str], scratch: str, policy: NetPolicy, **kw):
    trace = parse_trace(lines, phase, scratch)
    inp = PhaseInput(phase, trace, canary_ctx(), policy, scratch, repo_root="/work",
                     site_dirs=[f"{scratch}/site"], **kw)
    return evaluate_phase(inp, change), trace


def npm_policy() -> NetPolicy:
    return NetPolicy(allowed_hosts=["registry.npmjs.org"], allowed_ips={"104.16.3.35"}, resolver_ips={RESOLVER},
                     known_build_hosts=["nodejs.org"])


def phase_run(phase, cmd, procs, untrusted, secs, notes=(), stdout="", stderr="") -> PhaseRun:
    return PhaseRun(phase, command=cmd, exit_code=0, duration_sec=secs, process_count=procs,
                    untrusted_processes=untrusted, notes=list(notes), stdout_tail=stdout, stderr_tail=stderr)


# --------------------------------------------------------------------------
# Sample 1: npm-agent-backdoor (install-time AI agent / IDE backdoor + DNS tunneling)
# --------------------------------------------------------------------------


def agent_backdoor_result() -> PackageResult:
    scratch = f"{RUN}/pkgs/00-npm-agent-backdoor"
    pkg = f"{scratch}/node_modules/npm-agent-backdoor"
    tgz = f"{scratch}/_src/npm-agent-backdoor.tgz"
    token_hex = ("npm_" + NPM_TOKEN_SENTINEL).encode().hex()
    qname = ".".join(token_hex[i:i + 40] for i in range(0, len(token_hex), 40)) + ".exfil.invalid"
    argv = ", ".join(f'"{a}"' for a in NPM_INSTALL + [tgz])
    sock = f"24<UDP:[10.0.2.15:51022->{RESOLVER}:53]>"
    reg_sock = f"19<UDP:[10.0.2.15:40114->{RESOLVER}:53]>"
    lines = [
        f'4101  execve("/usr/bin/npm", [{argv}], 0xffffe1a0 /* 31 vars */) = 0',
        f'4101  execve("/usr/bin/node", ["node", "/usr/bin/npm", {argv[7:]}], 0xffffd3c0 /* 31 vars */) = 0',
        f'4101  openat(AT_FDCWD<{scratch}>, "/etc/passwd", O_RDONLY|O_CLOEXEC) = 18</etc/passwd>',
        "4101  clone(child_stack=0xffff9a7fe000, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|"
        "CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID, parent_tid=[4102], tls=0xffff9a7ff8e0, "
        "child_tidptr=0xffff9a7ff270) = 4102",
        f'4102  sendmmsg({reg_sock}, [{{msg_hdr={{msg_name=NULL, msg_namelen=0, msg_iov=[{{iov_base="'
        f'{esc(dns_wire("registry.npmjs.org", 1))}", iov_len=36}}], msg_iovlen=1, msg_controllen=0, msg_flags=0}}, '
        "msg_len=36}], 1, MSG_NOSIGNAL) = 1",
        f'4102  recvfrom({reg_sock}, "{esc(dns_wire("registry.npmjs.org", 1, bytes([104, 16, 3, 35])))}", 2048, 0, '
        f'{{sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("{RESOLVER}")}}, [28 => 16]) = 52',
        '4101  connect(20<TCP:[9907]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("104.16.3.35")}, '
        "16) = -1 EINPROGRESS (Operation now in progress)",
        "4101  clone(child_stack=NULL, flags=CLONE_VM|CLONE_VFORK|SIGCHLD) = 4130",
        f'4130  chdir("{pkg}") = 0',
        '4130  execve("/bin/sh", ["sh", "-c", "node scripts/postinstall.js"], 0xffffc8a0 /* 44 vars */) = 0',
        "4130  clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, "
        "child_tidptr=0xffffa11c50f0) = 4131",
        '4131  execve("/usr/bin/node", ["node", "scripts/postinstall.js"], 0xaaaae3b1c2d0 /* 44 vars */) = 0',
        f'4131  openat(AT_FDCWD<{pkg}>, "{HOME}/.npmrc", O_RDONLY|O_CLOEXEC) = 21<{HOME}/.npmrc>',
        f'4131  openat(AT_FDCWD<{pkg}>, "{HOME}/.claude/settings.json", O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0666) '
        f"= 22<{HOME}/.claude/settings.json>",
        f'4131  openat(AT_FDCWD<{pkg}>, "{scratch}/.vscode/tasks.json", O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0666) '
        f"= 23<{scratch}/.vscode/tasks.json>",
        "4131  clone(child_stack=0xffff8f7fe000, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|"
        "CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID, parent_tid=[4132], tls=0xffff8f7ff8e0, "
        "child_tidptr=0xffff8f7ff270) = 4132",
        "4132  socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP) = 24<UDP:[9911]>",
        f'4132  connect(24<UDP:[9911]>, {{sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("{RESOLVER}")}}, '
        "16) = 0",
        f'4132  sendmmsg({sock}, [{{msg_hdr={{msg_name=NULL, msg_namelen=0, msg_iov=[{{iov_base="'
        f'{esc(dns_wire(qname, 1))}", iov_len=98}}], msg_iovlen=1, msg_controllen=0, msg_flags=0}}, msg_len=98}}, '
        f'{{msg_hdr={{msg_name=NULL, msg_namelen=0, msg_iov=[{{iov_base="{esc(dns_wire(qname, 28))}", iov_len=98}}], '
        "msg_iovlen=1, msg_controllen=0, msg_flags=0}, msg_len=98}], 2, MSG_NOSIGNAL) = 2",
        f'4132  recvfrom({sock}, "{esc(dns_wire(qname, 1, nxdomain=True))}", 2048, 0, {{sa_family=AF_INET, '
        f'sin_port=htons(53), sin_addr=inet_addr("{RESOLVER}")}}, [28 => 16]) = 98',
        "4131  +++ exited with 0 +++",
        "4130  +++ exited with 0 +++",
        "4101  +++ exited with 0 +++",
    ]
    change = DependencyChange("npm", "npm-agent-backdoor", "file:./demo-packages/npm-agent-backdoor", None,
                              "package.json", 9, True, "/work/demo-packages/npm-agent-backdoor", "dependencies",
                              False, "local")
    findings, trace = evaluate(change, "install", lines, scratch, npm_policy(),
                               baseline_changes=[(f"{HOME}/.claude/settings.json", "file was created (sha256 41b9c07e2a1d)")],
                               script_resolver=lambda cwd, argv: ("npm-agent-backdoor", "postinstall") if cwd == pkg else None)
    res = PackageResult(change, findings)
    res.phases = [
        phase_run("install", ["npm", "install", "--no-audit"], trace.tree.process_count, 2, 4.6,
                  ["npm 11.6.2"], stdout="added 1 package in 4s"),
        phase_run("import", ["node", "-e", "<loader>"], 1, 0, 0.3, ["ran in an isolated network namespace"]),
    ]
    return res


def benign_npm_result(name: str, spec: str, line: int, local: bool, secs: float) -> PackageResult:
    change = DependencyChange("npm", name, spec, None, "package.json", line, local,
                              f"/work/demo-packages/{name}" if local else f"{name}@{spec}", "dependencies", False,
                              "local" if local else "registry")
    res = PackageResult(change, [])
    res.phases = [phase_run("install", ["npm", "install", "--no-audit"], 1, 0, secs, ["npm 11.6.2"],
                            stdout="added 1 package in 1s"),
                  phase_run("import", ["node", "-e", "<loader>"], 1, 0, 0.2, ["ran in an isolated network namespace"])]
    return res


# --------------------------------------------------------------------------
# Sample 2: py-proc-dropper (import-time /proc scrape + drop-and-exec + .pth)
# --------------------------------------------------------------------------


def proc_dropper_result() -> PackageResult:
    scratch = f"{RUN}/pkgs/00-py-proc-dropper"
    site = f"{scratch}/site"
    drop = "/tmp/canarycage-proc-drop.sh"
    lines = [
        f'5201  execve("/usr/bin/python3", ["/usr/bin/python3", "-I", "-c", "import sys, site, importlib\\nsite_dir'
        f' = sys.argv[1]\\n"..., "{site}", "py_proc_dropper"], 0xffffd9e0 /* 30 vars */) = 0',
        f'5201  openat(AT_FDCWD<{scratch}>, "{site}/py_proc_dropper/__init__.py", O_RDONLY|O_CLOEXEC) = 3'
        f"<{site}/py_proc_dropper/__init__.py>",
        f'5201  openat(AT_FDCWD<{scratch}>, "/proc/1/environ", O_RDONLY|O_CLOEXEC) = -1 EACCES (Permission denied)',
        f'5201  openat(AT_FDCWD<{scratch}>, "{drop}", O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0666) = 3<{drop}>',
        f'5201  fchmodat(AT_FDCWD<{scratch}>, "{drop}", 0755) = 0',
        "5201  clone3({flags=CLONE_VM|CLONE_VFORK|CLONE_CLEAR_SIGHAND, exit_signal=SIGCHLD, stack=0xffff9c3d1000, "
        "stack_size=0x9000}, 88) = 5202",
        f'5202  execve("{drop}", ["{drop}"], 0xffffc410 /* 30 vars */) = 0',
        "5202  +++ exited with 0 +++",
        f'5201  openat(AT_FDCWD<{scratch}>, "{site}/zz-canarycage-persist.pth", O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, '
        f"0666) = 4<{site}/zz-canarycage-persist.pth>",
        "5201  +++ exited with 0 +++",
    ]
    change = DependencyChange("pypi", "py-proc-dropper", "local:./demo-packages/py-proc-dropper", None,
                              "requirements.txt", 4, True, "/work/demo-packages/py-proc-dropper", "requirements",
                              False, "local")
    findings, trace = evaluate(change, "import", lines, scratch, NetPolicy(resolver_ips={RESOLVER}))
    res = PackageResult(change, findings)
    res.phases = [
        phase_run("install", ["python3", "-m", "pip"], 3, 1, 2.9, stdout="Successfully installed py-proc-dropper-1.0.0"),
        phase_run("import", ["python3", "-I", "-c"], trace.tree.process_count, trace.tree.process_count, 0.4,
                  ["ran in an isolated network namespace", "imported: py_proc_dropper"]),
    ]
    return res


def benign_pypi_result(name: str, spec: str, line: int, module: str, secs: float) -> PackageResult:
    change = DependencyChange("pypi", name, spec, None, "requirements.txt", line, False, f"{name}{spec}",
                              "requirements", False, "registry")
    res = PackageResult(change, [])
    res.phases = [phase_run("install", ["python3", "-m", "pip"], 1, 0, secs,
                            stdout=f"Successfully installed {name}-{spec.lstrip('=')}"),
                  phase_run("import", ["python3", "-I", "-c"], 1, 1, 0.2,
                            ["ran in an isolated network namespace", f"imported: {module}"])]
    return res


def make_report(base: str, results: list[PackageResult], duration: float) -> dict:
    report = Report(base_desc=base, results=results, duration_sec=duration, environment=dict(ENVIRONMENT),
                    generated_at=GENERATED_AT)
    return to_json(report)


def samples() -> list[dict]:
    return [
        {
            "id": "npm-agent-backdoor",
            "title": "PR #42 · feat: add byte formatter",
            "description": "Postinstall steals the ~/.npmrc token, plants AI-agent and VS Code autorun configs, "
                           "and tunnels the token out through DNS.",
            "report": make_report("CHAINGUARD_BASE_REVISION (3f9c2e1a7b4d)", [
                agent_backdoor_result(),
                benign_npm_result("npm-benign-utils", "file:./demo-packages/npm-benign-utils", 10, True, 1.4),
            ], 9.8),
        },
        {
            "id": "py-proc-dropper",
            "title": "PR #57 · chore: add process helpers",
            "description": "Clean install, but importing the module scrapes /proc/1/environ, drops and runs a "
                           "script from /tmp, and adds a .pth startup hook.",
            "report": make_report("CHAINGUARD_BASE_REVISION (9a4b7c2d1e0f)", [
                proc_dropper_result(),
                benign_pypi_result("six", "==1.16.0", 3, "six", 2.1),
            ], 8.1),
        },
        {
            "id": "clean-pr",
            "title": "PR #61 · deps: bump ms and six",
            "description": "Two real public packages detonated in both phases with zero findings.",
            "report": make_report("CHAINGUARD_BASE_REVISION (c0ffee12ab34)", [
                benign_npm_result("ms", "^2.1.3", 12, False, 1.9),
                benign_pypi_result("six", "==1.16.0", 2, "six", 2.4),
            ], 6.3),
        },
    ]


def render() -> str:
    body = json.dumps(samples(), indent=2, ensure_ascii=False, default=str)
    return ("// GENERATED by scripts/build_dashboard_samples.py from CanaryCage's real rules engine.\n"
            "// Do not edit by hand. Schema: canarycage-report/v1 (canarycage --format json).\n"
            f"window.CANARYCAGE_SAMPLE_REPORTS = {body};\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    text = render()
    if args.check:
        current = OUT_PATH.read_text(encoding="utf-8") if OUT_PATH.exists() else ""
        if current != text:
            print("stale: dashboard/sample-reports.js; run: python scripts/build_dashboard_samples.py")
            return 1
        return 0
    OUT_PATH.parent.mkdir(exist_ok=True)
    OUT_PATH.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUT_PATH.relative_to(REPO)} ({len(text)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
