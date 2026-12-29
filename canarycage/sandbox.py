"""Stage 2: two-phase syscall detonation harness (Linux only at runtime).

Phase A runs `npm install` / `pip install --target` under strace so lifecycle
scripts and PEP 517 build hooks execute. Phase B imports the package under
strace inside a fresh network namespace (when available).

Command and environment builders are pure functions so they can be unit
tested on any OS.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from . import canary as canary_mod
from .config import KNOWN_BUILD_HOSTS, REGISTRY_HOSTS, Config
from .netdecode import extract_network
from .reporter import PackageResult, PhaseRun
from .rules import NetPolicy, PhaseInput, evaluate_phase, written_paths
from .strace_parser import parse_trace_file

STRACE_SYSCALLS = (
    "execve", "execveat", "open", "openat", "openat2", "creat", "chdir", "fchdir",
    "unlink", "unlinkat", "rename", "renameat", "renameat2",
    "chmod", "fchmod", "fchmodat", "fchmodat2", "memfd_create",
    "connect", "socket", "sendto", "sendmsg", "sendmmsg", "recvfrom", "recvmsg",
    "write", "writev", "clone", "clone3", "fork", "vfork",
)
CERT_VARS = ("SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "PIP_CERT", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS")
PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "ALL_PROXY", "all_proxy")
MAX_WRITTEN_FILE_BYTES = 1024 * 1024
MAX_WRITTEN_TOTAL = 32 * 1024 * 1024
RUN_MARKER_VAR = "CANARYCAGE_RUN"

NODE_LOADER = r"""
const path = require('path');
const { createRequire } = require('module');
const argv = process.argv;
const base = argv[argv.length - 2], name = argv[argv.length - 1];
const req = createRequire(path.join(base, 'package.json'));
const retry = new Set(['ERR_REQUIRE_ESM', 'ERR_REQUIRE_ASYNC_MODULE', 'ERR_PACKAGE_PATH_NOT_EXPORTED',
  'MODULE_NOT_FOUND', 'ERR_UNKNOWN_FILE_EXTENSION', 'ERR_UNSUPPORTED_DIR_IMPORT']);
(async () => {
  try { req(name); return; } catch (e) {
    if (!retry.has(e && e.code)) { console.error('[canarycage-loader] require threw: ' + (e && e.message)); return; }
  }
  try { await import(name); } catch (e2) { console.error('[canarycage-loader] import failed: ' + (e2 && e2.message)); }
})();
"""

PY_LOADER = (
    "import sys, site, importlib\n"
    "site_dir = sys.argv[1]\n"
    "sys.path.insert(0, site_dir)\n"
    "site.addsitedir(site_dir)\n"
    "for mod in sys.argv[2:]:\n"
    "    try:\n"
    "        importlib.import_module(mod)\n"
    "    except BaseException as exc:\n"
    "        print(f'[canarycage-loader] import {mod} failed: {type(exc).__name__}: {exc}', file=sys.stderr)\n"
)


# --------------------------------------------------------------------------
# Capability probing
# --------------------------------------------------------------------------


@dataclass
class StraceCaps:
    path: str
    version: str = ""
    seccomp_bpf: bool = False
    kill_on_exit: bool = False
    user_ok: bool = False


def _quiet_run(cmd: list[str], timeout: int = 20, **kw) -> int:
    try:
        return subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=timeout, **kw).returncode
    except (OSError, subprocess.SubprocessError):
        return 127


def probe_strace(strace: str, user: str | None = None) -> StraceCaps:
    caps = StraceCaps(strace)
    try:
        out = subprocess.run([strace, "-V"], capture_output=True, timeout=10).stdout.decode("utf-8", "replace")
        caps.version = out.splitlines()[0].strip() if out else ""
    except (OSError, subprocess.SubprocessError):
        pass
    true_bin = shutil.which("true") or "/bin/true"
    base = [strace, "-f", "-qq", "-o", os.devnull, "-e", "trace=execve"]
    caps.seccomp_bpf = _quiet_run(base + ["--seccomp-bpf", "--", true_bin]) == 0
    caps.kill_on_exit = _quiet_run(base + ["--kill-on-exit", "--", true_bin]) == 0
    if user:
        caps.user_ok = _quiet_run(base + ["-u", user, "--", true_bin]) == 0
    return caps


def netns_supported() -> bool:
    code = "import os; os.unshare(os.CLONE_NEWNET)"
    return _quiet_run([sys.executable, "-I", "-c", code]) == 0


def build_strace_cmd(caps: StraceCaps, trace_path: str, command: list[str], user: str | None = None) -> list[str]:
    cmd = [caps.path, "-f", "-yy", "-x", "-q", "-s", "2048",
           "-e", "trace=" + ",".join("?" + s for s in STRACE_SYSCALLS), "-o", trace_path]
    if caps.seccomp_bpf:
        cmd.append("--seccomp-bpf")
    if caps.kill_on_exit:
        cmd.append("--kill-on-exit")
    if user and caps.user_ok:
        cmd += ["-u", user]
    return cmd + ["--", *command]


# --------------------------------------------------------------------------
# Environment facts
# --------------------------------------------------------------------------


def read_resolv_conf(path: str = "/etc/resolv.conf") -> tuple[list[str], list[str]]:
    servers, search = [], []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    servers.append(parts[1])
                elif parts and parts[0] in {"search", "domain"}:
                    search.extend(parts[1:])
    except OSError:
        pass
    return servers, search


def resolve_hosts(hosts) -> set[str]:
    ips: set[str] = set()
    for h in hosts:
        if h.startswith("*."):
            continue
        try:
            for info in socket.getaddrinfo(h, 443, proto=socket.IPPROTO_TCP):
                ips.add(info[4][0])
        except OSError:
            pass
    return ips


def proxy_ips(env: dict[str, str]) -> set[str]:
    hosts = set()
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
        val = env.get(var, "")
        m = re.match(r"^(?:[a-z0-9+]+://)?(?:[^@/]*@)?\[?([^\]/:]+)\]?", val)
        if val and m:
            hosts.add(m.group(1))
    ips = set()
    for h in hosts:
        try:
            for info in socket.getaddrinfo(h, None):
                ips.add(info[4][0])
        except OSError:
            pass
    return ips


def build_env(det_home: str, canary_env: dict[str, str], ecosystem: str, scratch: str, clean_npmrc: str,
              clean_pipconf: str, run_id: str, user: str, parent_env: dict[str, str] | None = None) -> dict[str, str]:
    parent = os.environ if parent_env is None else parent_env
    env = {
        "PATH": parent.get("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"),
        "HOME": det_home, "USER": user, "LOGNAME": user,
        "LANG": "C.UTF-8", "TERM": "dumb", "CI": "true", RUN_MARKER_VAR: run_id,
    }
    for k in CERT_VARS + PROXY_VARS:
        if k in parent:
            env[k] = parent[k]
    env.update(canary_env)
    if ecosystem == "npm":
        env.update({
            "NPM_CONFIG_USERCONFIG": clean_npmrc,
            "npm_config_cache": os.path.join(scratch, ".npm-cache"),
            "npm_config_update_notifier": "false",
            "npm_config_fund": "false",
            "npm_config_audit": "false",
            # Global/user npmrc (e.g. a distro default) must not disable scripts.
            "npm_config_ignore_scripts": "false",
            "npm_config_install_links": "true",
            "npm_config_foreground_scripts": "true",
            "npm_config_strict_allow_scripts": "false",
            "npm_config_dangerously_allow_all_scripts": "true",  # npm >= 12 (RFC 0054); ignored by older npm
        })
    else:
        env.update({
            "PIP_CONFIG_FILE": clean_pipconf,
            "PIP_NO_INPUT": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PIP_ROOT_USER_ACTION": "ignore",
        })
    return env


# --------------------------------------------------------------------------
# Local package preparation
# --------------------------------------------------------------------------

_NPM_PACK_EXCLUDE = {"node_modules", ".git", ".hg", ".svn"}


def safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._") or "pkg"


def pack_npm_dir(src: str, dest_dir: str) -> tuple[str, str | None]:
    """Pack a local npm package directory into `<dest>/<name>.tgz` (package/ prefix).

    Returns (tarball path, package name from package.json).
    """
    name = None
    try:
        with open(os.path.join(src, "package.json"), encoding="utf-8-sig") as fh:
            name = json.load(fh).get("name")
    except (OSError, ValueError, AttributeError):
        pass
    os.makedirs(dest_dir, exist_ok=True)
    out = os.path.join(dest_dir, safe_name(name or os.path.basename(src)) + ".tgz")

    def _filter(ti: tarfile.TarInfo) -> tarfile.TarInfo | None:
        if any(p in _NPM_PACK_EXCLUDE for p in ti.name.split("/")[1:]):
            return None
        if ti.issym() or ti.islnk():
            return None
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = ""
        return ti

    with tarfile.open(out, "w:gz") as tf:
        tf.add(src, arcname="package", filter=_filter)
    return out, name if isinstance(name, str) else None


def copy_local_python(src: str, dest_dir: str) -> str:
    """Copy a local Python project/wheel/sdist into the scratch dir."""
    os.makedirs(dest_dir, exist_ok=True)
    target = os.path.join(dest_dir, os.path.basename(src.rstrip("/\\")) or "project")
    if os.path.isdir(src):
        shutil.copytree(src, target, symlinks=False, ignore=shutil.ignore_patterns(
            ".git", "__pycache__", "*.egg-info", "build", "dist", ".venv", "venv", "node_modules", ".tox"))
    else:
        shutil.copy2(src, target)
    return target


def split_extras(target: str) -> tuple[str, str]:
    m = re.match(r"^(.*?)(\[[^\]]*\])$", target)
    return (m.group(1), m.group(2)) if m else (target, "")


def npm_install_cmd(npm: str, target: str, npm_major: int | None = None) -> list[str]:
    """npm install that runs every dependency lifecycle script.

    `--install-links` packs file: directories instead of symlinking them (we also
    pack them ourselves). npm >= 12 skips dependency install scripts by default
    (RFC 0054 allowScripts), and `--ignore-scripts=false` does not override that,
    so the documented escape hatch `--dangerously-allow-all-scripts` is added.
    """
    cmd = [npm, "install", "--no-audit", "--no-fund", "--ignore-scripts=false", "--install-links",
           "--foreground-scripts", "--loglevel=error", "--no-update-notifier"]
    if npm_major is not None and npm_major >= 12:
        cmd.append("--dangerously-allow-all-scripts")
    return cmd + [target]


def parse_major(version: str) -> int | None:
    m = re.match(r"^\s*v?(\d+)\.", version or "")
    return int(m.group(1)) if m else None


def npm_version(npm: str, env: dict[str, str] | None = None) -> str:
    try:
        out = subprocess.run([npm, "--version"], capture_output=True, timeout=60, stdin=subprocess.DEVNULL, env=env)
        return out.stdout.decode("utf-8", "replace").strip().splitlines()[-1] if out.stdout.strip() else ""
    except (OSError, subprocess.SubprocessError, IndexError):
        return ""


INSTALL_SCRIPT_EVENTS = ("preinstall", "install", "postinstall")


def declared_install_scripts(scratch: str, limit: int = 20) -> list[str]:
    """Installed packages that declare install-time scripts (or an implicit node-gyp build)."""
    found: list[str] = []

    def package_dirs(nm: str):
        try:
            entries = sorted(os.listdir(nm))
        except OSError:
            return
        for e in entries:
            if e.startswith("."):
                continue
            path = os.path.join(nm, e)
            if e.startswith("@"):
                try:
                    yield from (os.path.join(path, s) for s in sorted(os.listdir(path)))
                except OSError:
                    continue
            else:
                yield path

    def scan(nm: str, depth: int) -> None:
        for pkg in package_dirs(nm):
            if len(found) >= limit or os.path.islink(pkg):
                continue
            try:
                with open(os.path.join(pkg, "package.json"), encoding="utf-8-sig") as fh:
                    data = json.load(fh)
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
            events = [e for e in INSTALL_SCRIPT_EVENTS if isinstance(scripts.get(e), str) and scripts[e].strip()]
            if not events and os.path.isfile(os.path.join(pkg, "binding.gyp")) and data.get("gypfile") is not False:
                events = ["install (implicit node-gyp)"]
            if events:
                name = data.get("name") if isinstance(data.get("name"), str) else os.path.basename(pkg)
                found.append(f"{name} ({', '.join(events)})")
            if depth < 8:
                scan(os.path.join(pkg, "node_modules"), depth + 1)

    scan(os.path.join(scratch, "node_modules"), 0)
    return found


def pip_install_cmd(python: str, site_dir: str, target: str) -> list[str]:
    return [python, "-m", "pip", "install", "--no-cache-dir", "--no-input", "--disable-pip-version-check",
            "--no-warn-script-location", "--progress-bar=off", "--target", site_dir, target]


def node_import_cmd(node: str, scratch: str, pkg: str) -> list[str]:
    return [node, "-e", NODE_LOADER, "--", scratch, pkg]


def python_import_cmd(python: str, site_dir: str, modules: list[str]) -> list[str]:
    return [python, "-I", "-c", PY_LOADER, site_dir, *modules]


def discover_python_modules(site_dir: str, dist_name: str | None) -> list[str]:
    """Top-level import names for the installed distribution."""
    norm = re.sub(r"[-_.]+", "_", (dist_name or "")).lower()
    try:
        entries = os.listdir(site_dir)
    except OSError:
        return []
    dist_infos = [e for e in entries if e.endswith((".dist-info", ".egg-info"))]
    chosen = [d for d in dist_infos if re.sub(r"[-_.]+", "_", d.split("-")[0]).lower() == norm] if norm else []
    if not chosen and len(dist_infos) == 1:
        chosen = dist_infos
    mods: list[str] = []
    for d in chosen:
        top = os.path.join(site_dir, d, "top_level.txt")
        try:
            with open(top, encoding="utf-8", errors="replace") as fh:
                mods.extend(l.strip() for l in fh if l.strip() and "/" not in l)
        except OSError:
            pass
        if mods:
            continue
        try:
            with open(os.path.join(site_dir, d, "RECORD"), encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    path = line.split(",", 1)[0]
                    first = path.split("/", 1)[0]
                    if first.endswith((".dist-info", ".data")) or first in {"..", "__pycache__", "bin"}:
                        continue
                    if "/" in path and path.endswith("/__init__.py") and path.count("/") == 1:
                        mods.append(first)
                    elif "/" not in path and path.endswith(".py"):
                        mods.append(path[:-3])
        except OSError:
            pass
    if not mods and norm:
        mods = [norm]
    public = [m for m in dict.fromkeys(mods) if m.isidentifier() and not m.startswith("_")]
    return (public or [m for m in dict.fromkeys(mods) if m.isidentifier()])[:5]


def make_script_resolver(scratch: str) -> Callable[[str, list[str]], tuple[str, str] | None]:
    """Map a lifecycle `sh -c CMD` (cwd node_modules/<pkg>) to (pkg name, script event)."""
    scratch_real = os.path.realpath(scratch)

    def resolve(cwd: str, argv: list[str]) -> tuple[str, str] | None:
        real = os.path.realpath(cwd)
        if not real.startswith(scratch_real + os.sep):
            return None
        try:
            with open(os.path.join(real, "package.json"), encoding="utf-8-sig") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return None
        name = data.get("name") if isinstance(data.get("name"), str) else ""
        cmd = argv[argv.index("-c") + 1] if "-c" in argv and argv.index("-c") + 1 < len(argv) else ""
        scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
        for ev in ("preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare"):
            if isinstance(scripts.get(ev), str) and scripts[ev].strip() == cmd.strip():
                return name, ev
        if cmd.strip() == "node-gyp rebuild" and os.path.exists(os.path.join(real, "binding.gyp")):
            return name, "install"
        return name, ""

    return resolve


# --------------------------------------------------------------------------
# Runtime
# --------------------------------------------------------------------------


@dataclass
class Runtime:
    run_id: str
    run_dir: str
    traces_dir: str
    pkgs_dir: str
    repo_root: str
    canary: canary_mod.CanaryContext
    caps: StraceCaps
    user: str
    uid: int | None
    gid: int | None
    netns: bool
    resolver_ips: set[str]
    search_domains: list[str]
    proxy_ips: set[str]
    preresolved: dict[str, set[str]]
    hostname: str
    tools: dict[str, str | None]
    notes: list[str] = field(default_factory=list)
    npm_version: str = ""

    @property
    def run_as(self) -> str | None:
        return self.user if self.uid is not None and self.caps.user_ok else None


def create_runtime(repo_root: str, cfg: Config, ephemeral: bool, ecosystems: set[str]) -> Runtime:
    run_id = secrets.token_hex(4)
    base_tmp = "/var/tmp" if os.path.isdir("/var/tmp") else tempfile.gettempdir()
    run_dir = os.path.join(base_tmp, f"canarycage-{run_id}")
    traces_dir = os.path.join(run_dir, "traces")
    pkgs_dir = os.path.join(run_dir, "pkgs")
    os.makedirs(traces_dir, mode=0o700)
    os.makedirs(pkgs_dir, mode=0o755)
    os.chmod(run_dir, 0o711)
    notes: list[str] = []
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    uid = gid = None
    user = os.environ.get("USER", "root")
    det_home = os.path.join(run_dir, "home")
    if is_root and ephemeral:
        try:
            det_home = "/home/" + canary_mod.DETONATION_USER
            uid, gid = canary_mod.ensure_detonation_user(home=det_home)
            user = canary_mod.DETONATION_USER
            os.makedirs(det_home, mode=0o700, exist_ok=True)
        except OSError as exc:
            notes.append(f"could not create detonation user ({exc}); detonating as root")
            det_home = os.path.join(run_dir, "home")
            uid = gid = None
    extra = ["/root"] if is_root and ephemeral and det_home != "/root" else []
    ctx = canary_mod.plant_canaries(det_home, os.path.join(run_dir, "cfg"), extra_homes=extra,
                                    watch_system=is_root and ephemeral, run_id=run_id,
                                    repo_root=repo_root, site_dirs=system_site_dirs(), dedicated_home=True)
    if ctx.refreshed:
        notes.append(f"refreshed {len(ctx.refreshed)} stale decoy file(s) from an earlier run")
    if uid is not None:
        canary_mod.chown_tree(det_home, uid, gid)
    ctx.uid, ctx.gid, ctx.user = uid, gid, user
    caps = probe_strace(shutil.which("strace") or "strace", user if uid is not None else None)
    if uid is not None and not caps.user_ok:
        notes.append("strace -u is unavailable; detonating as root with a scratch HOME")
    servers, search = read_resolv_conf()
    hosts: dict[str, set[str]] = {}
    for eco in ecosystems:
        hosts[eco] = resolve_hosts(list(REGISTRY_HOSTS[eco]) + cfg.allowed_hosts)
    tools = {t: shutil.which(t) for t in ("node", "npm", "python3", "strace")}
    tools["python3"] = sys.executable or tools["python3"]
    rt = Runtime(run_id, run_dir, traces_dir, pkgs_dir, repo_root, ctx, caps, user, uid, gid,
                 netns_supported() if hasattr(os, "unshare") else False, set(servers), search,
                 proxy_ips(dict(os.environ)), hosts, socket.gethostname(), tools, notes)
    if "npm" in ecosystems and tools.get("npm"):
        rt.npm_version = npm_version(tools["npm"], {**os.environ, "npm_config_update_notifier": "false"})
    return rt


def _preexec(netns: bool, nproc: int | None) -> Callable[[], None] | None:
    if not netns and nproc is None:
        return None

    def fn() -> None:
        if nproc is not None:
            try:
                import resource
                resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc))
            except (ImportError, ValueError, OSError):
                pass
        if netns:
            try:
                os.unshare(os.CLONE_NEWNET)
                _loopback_up()
            except (AttributeError, OSError):
                pass

    return fn


def _loopback_up() -> None:
    try:
        import fcntl
        import struct
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            ifr = struct.pack("16sH14s", b"lo", 0x1 | 0x8 | 0x40, b"\x00" * 14)
            fcntl.ioctl(s.fileno(), 0x8914, ifr)  # SIOCSIFFLAGS
    except (ImportError, OSError):
        pass


def run_traced(cmd: list[str], env: dict[str, str], cwd: str, timeout: int, out_path: str, err_path: str,
               preexec: Callable[[], None] | None) -> tuple[int | None, bool, float]:
    start = time.monotonic()
    timed_out = False
    with open(out_path, "wb") as so, open(err_path, "wb") as se:
        proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=so, stderr=se,
                                start_new_session=True, preexec_fn=preexec)
        try:
            rc: int | None = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                rc = proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                rc = None
    return rc, timed_out, time.monotonic() - start


def kill_leftovers(run_id: str, uid: int | None) -> int:
    """SIGKILL processes that carry our run marker or belong to the detonation user."""
    killed = 0
    marker = f"{RUN_MARKER_VAR}={run_id}".encode()
    me = os.getpid()
    try:
        pids = [int(p) for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return 0
    for pid in pids:
        if pid == me:
            continue
        hit = False
        try:
            if uid is not None:
                with open(f"/proc/{pid}/status", "rb") as fh:
                    for line in fh:
                        if line.startswith(b"Uid:"):
                            hit = int(line.split()[1]) == uid
                            break
            if not hit:
                with open(f"/proc/{pid}/environ", "rb") as fh:
                    hit = marker in fh.read()
        except (OSError, ValueError):
            continue
        if hit:
            try:
                os.kill(pid, signal.SIGKILL)
                killed += 1
            except OSError:
                pass
    return killed


def _read_capped(path: str, limit: int) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(limit)
    except OSError:
        return b""


def _collect_written(paths: list[str]) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    total = 0
    for p in paths[:300]:
        if total >= MAX_WRITTEN_TOTAL:
            break
        try:
            if not os.path.isfile(p) or os.path.islink(p):
                continue
        except OSError:
            continue
        data = _read_capped(p, MAX_WRITTEN_FILE_BYTES)
        total += len(data)
        out[p] = data
    return out


# --------------------------------------------------------------------------
# Detonation
# --------------------------------------------------------------------------


def _policy(rt: Runtime, cfg: Config, ecosystem: str, phase: str) -> NetPolicy:
    if phase == "import":
        return NetPolicy(resolver_ips=set(rt.resolver_ips), hostname=rt.hostname)
    return NetPolicy(
        allowed_hosts=list(REGISTRY_HOSTS[ecosystem]) + list(cfg.allowed_hosts),
        allowed_ips=set(rt.preresolved.get(ecosystem, set())),
        resolver_ips=set(rt.resolver_ips), proxy_ips=set(rt.proxy_ips),
        search_domains=list(rt.search_domains), known_build_hosts=list(KNOWN_BUILD_HOSTS), hostname=rt.hostname,
    )


def _run_phase(rt: Runtime, cfg: Config, change: Any, phase: str, idx: int, scratch: str, command: list[str],
               env: dict[str, str], timeout: int, netns: bool, result: PackageResult,
               resolver: Callable | None) -> PhaseRun:
    tag = f"{idx:02d}-{safe_name(change.name)}-{phase}"
    trace = os.path.join(rt.traces_dir, tag + ".strace")
    out_path = os.path.join(rt.traces_dir, tag + ".stdout")
    err_path = os.path.join(rt.traces_dir, tag + ".stderr")
    cmd = build_strace_cmd(rt.caps, trace, command, rt.run_as)
    nproc = max(64, cfg.max_processes * 4) if rt.run_as else None
    baseline = rt.canary
    rc, timed_out, dur = run_traced(cmd, env, scratch, timeout, out_path, err_path, _preexec(netns, nproc))
    ph = PhaseRun(phase, command=[os.path.basename(command[0])] + command[1:3], exit_code=rc, timed_out=timed_out,
                  duration_sec=dur)
    killed = kill_leftovers(rt.run_id, rt.uid if rt.run_as else None)
    if killed:
        ph.notes.append(f"killed {killed} leftover background process(es)")
    changes = baseline.integrity_changes()
    if changes:
        baseline.restore_changes(changes)
    if not os.path.exists(trace):
        ph.notes.append("strace produced no trace log")
        result.notes.append(f"{phase}: strace failed to start (exit {rc}); see stderr")
        return ph
    parsed = parse_trace_file(trace, phase, scratch)
    ph.process_count = parsed.tree.process_count
    ph.untrusted_processes = sum(1 for n in parsed.tree.nodes.values()
                                 if n.in_untrusted_code and n.pid != parsed.tree.root_pid)
    ph.trace_lines = parsed.line_count
    ph.network = network_summary(parsed)
    if parsed.incomplete and not timed_out:
        ph.notes.append("trace log ended mid-line (possible tampering or crash)")
    if phase == "import" and netns:
        ph.notes.append("ran in an isolated network namespace")
    stdout = _read_capped(out_path, 4 * 1024 * 1024)
    stderr = _read_capped(err_path, 4 * 1024 * 1024)
    ph.stdout_tail = _tail(stdout)
    ph.stderr_tail = _tail(stderr)
    if rc not in (0, None) and not timed_out:
        tail = stderr.decode("utf-8", "replace").strip().splitlines()[-3:]
        ph.notes.append(f"{phase} command exited with {rc}" + (": " + " | ".join(t[:160] for t in tail) if tail else ""))
    inp = PhaseInput(
        phase=phase, trace=parsed, canary=rt.canary, policy=_policy(rt, cfg, change.ecosystem, phase),
        scratch_dir=scratch, repo_root=rt.repo_root, stdout=stdout, stderr=stderr,
        written_files=_collect_written(written_paths(parsed)), timed_out=timed_out, timeout_sec=timeout,
        max_processes=cfg.max_processes, baseline_changes=changes, script_resolver=resolver,
        protected_paths=[rt.traces_dir, os.path.join(rt.run_dir, "cfg"), os.path.join(rt.repo_root, ".chainguard"),
                         *_bundle_paths()],
        site_dirs=[os.path.join(scratch, "site").replace("\\", "/")],
        installed_pth=installed_pth_files(os.path.join(scratch, "site")) if phase == "install" else {},
    )
    result.findings.extend(evaluate_phase(inp, change))
    return ph


def installed_pth_files(site_dir: str, limit: int = 50) -> dict[str, bytes]:
    """`.pth` files at the top of a `pip install --target` directory (fresh per package)."""
    out: dict[str, bytes] = {}
    try:
        names = sorted(os.listdir(site_dir))
    except OSError:
        return out
    for n in names:
        p = os.path.join(site_dir, n)
        if n.endswith(".pth") and os.path.isfile(p) and not os.path.islink(p):
            out[p.replace("\\", "/")] = _read_capped(p, 64 * 1024)
        if len(out) >= limit:
            break
    return out


def system_site_dirs() -> list[str]:
    """Interpreter site-packages directories, watched for new `.pth` startup hooks."""
    import site
    import sysconfig

    dirs: list[str] = []
    for d in [sysconfig.get_paths().get("purelib"), sysconfig.get_paths().get("platlib"), *getattr(site, "getsitepackages", lambda: [])()]:
        if d and os.path.isdir(d) and d not in dirs:
            dirs.append(d)
    return dirs


def network_summary(parsed, limit: int = 20) -> list[str]:
    """One line per decoded connect/sendto and DNS query, for selftest diagnostics."""
    facts = extract_network(parsed.events)
    lines = []
    for c in facts.connections:
        names = ",".join(sorted(facts.names_for(c.ip, c.port))) or "-"
        lines.append(f"{c.kind} pid={c.ev.tgid} untrusted={c.ev.tainted} {c.proto} {c.ip}:{c.port} "
                     f"names={names} result={c.ev.errno or 'ok'}")
    for q in facts.dns_queries:
        server = f"{q.server[0]}:{q.server[1]}" if q.server else "?"
        lines.append(f"dns-query pid={q.ev.tgid} untrusted={q.ev.tainted} {q.name[:120]} type={q.qtype} via {server}")
    dns_payloads = sum(1 for p in facts.payloads if p.dns)
    lines.append(f"{len(facts.payloads)} socket payloads, {dns_payloads} decoded as DNS")
    return [_tail(line.encode(), 1, 240) for line in lines[:limit]]


def _tail(data: bytes, lines: int = 12, width: int = 240) -> str:
    """Last few lines of captured output, with canary sentinels masked."""
    text = data.decode("utf-8", "replace").strip()
    text = re.sub(re.escape(canary_mod.SENTINEL_PREFIX) + r"[0-9a-f]+", "CCAGE_CANARY_<masked>", text)
    return "\n".join(line[:width] for line in text.splitlines()[-lines:])


def _bundle_paths() -> list[str]:
    """The zipapp CanaryCage is running from, if any (e.g. /tmp/canarycage.pyz)."""
    archive = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return [archive] if archive.endswith(".pyz") else []


def _prepare_scratch(rt: Runtime, idx: int, change: Any) -> str:
    scratch = os.path.join(rt.pkgs_dir, f"{idx:02d}-{safe_name(change.name)}")
    os.makedirs(scratch, exist_ok=True)
    return scratch


def _chown(rt: Runtime, path: str) -> None:
    if rt.run_as and rt.uid is not None:
        canary_mod.chown_tree(path, rt.uid, rt.gid or rt.uid)


def _verify_scripts_ran(ph: PhaseRun, scratch: str, result: PackageResult) -> None:
    """Fail closed if packages declare install scripts but npm never ran any package code.

    Otherwise a package manager that silently skips scripts (npm >= 12 allowScripts,
    a global ignore-scripts=true, a symlinked file: dependency) would make a
    malicious install look clean.
    """
    if ph.timed_out or ph.exit_code is None:
        return
    declared = declared_install_scripts(scratch)
    if declared and ph.untrusted_processes == 0:
        msg = (f"install scripts are declared by {', '.join(declared[:5])} but npm executed none of them "
               f"({ph.process_count} process(es) traced), so the install phase was not actually detonated")
        result.scanner_errors.append(msg)
        ph.notes.append("lifecycle scripts declared but not executed")


def detonate(rt: Runtime, cfg: Config, change: Any, idx: int) -> PackageResult:
    result = PackageResult(change)
    scratch = _prepare_scratch(rt, idx, change)
    env = build_env(rt.canary.det_home, rt.canary.env, change.ecosystem, scratch, rt.canary.clean_npmrc,
                    rt.canary.clean_pipconf, rt.run_id, rt.user if rt.run_as else os.environ.get("USER", "root"))
    try:
        if change.ecosystem == "npm":
            _detonate_npm(rt, cfg, change, idx, scratch, env, result)
        else:
            _detonate_pypi(rt, cfg, change, idx, scratch, env, result)
    except OSError as exc:
        result.notes.append(f"sandbox error: {exc}")
    return result


def _detonate_npm(rt: Runtime, cfg: Config, change: Any, idx: int, scratch: str, env: dict, result: PackageResult) -> None:
    node, npm = rt.tools.get("node"), rt.tools.get("npm")
    if not node or not npm:
        result.notes.append("node/npm not found on PATH; add nodejs-22 and npm to environment.packages")
        result.phases.append(PhaseRun("install", skipped="node/npm missing"))
        return
    with open(os.path.join(scratch, "package.json"), "w", encoding="utf-8") as fh:
        json.dump({"name": "canarycage-sandbox", "version": "0.0.0", "private": True, "license": "UNLICENSED"}, fh)
    installed_name = change.name
    target = change.resolved_install_target
    if change.is_local:
        src = target
        if os.path.isdir(src):
            target, pkg_name = pack_npm_dir(src, os.path.join(scratch, "_src"))
            installed_name = pkg_name or change.name
        elif os.path.isfile(src):
            os.makedirs(os.path.join(scratch, "_src"), exist_ok=True)
            target = shutil.copy2(src, os.path.join(scratch, "_src", os.path.basename(src)))
        else:
            result.notes.append(f"local path not found: {src}")
            result.phases.append(PhaseRun("install", skipped="local path missing"))
            return
    _chown(rt, scratch)
    resolver = make_script_resolver(scratch)
    ph = _run_phase(rt, cfg, change, "install", idx, scratch,
                    npm_install_cmd(npm, target, parse_major(rt.npm_version)), env,
                    cfg.install_timeout_sec, False, result, resolver)
    result.phases.append(ph)
    if rt.npm_version:
        ph.notes.append(f"npm {rt.npm_version}")
    _verify_scripts_ran(ph, scratch, result)
    if not cfg.enable_import_phase:
        result.phases.append(PhaseRun("import", skipped="enable_import_phase is false"))
        return
    if change.kind == "registry":
        installed_name = change.name  # aliases (name@npm:other) install under the alias name
    pkg_dir = os.path.join(scratch, "node_modules", *installed_name.split("/"))
    if not os.path.isdir(pkg_dir):
        result.phases.append(PhaseRun("import", skipped="package was not installed"))
        return
    ph = _run_phase(rt, cfg, change, "import", idx, scratch, node_import_cmd(node, scratch, installed_name), env,
                    cfg.import_timeout_sec, rt.netns, result, None)
    result.phases.append(ph)


def _detonate_pypi(rt: Runtime, cfg: Config, change: Any, idx: int, scratch: str, env: dict, result: PackageResult) -> None:
    python = rt.tools.get("python3")
    if not python:
        result.notes.append("python3 not found")
        result.phases.append(PhaseRun("install", skipped="python3 missing"))
        return
    site_dir = os.path.join(scratch, "site")
    os.makedirs(site_dir, exist_ok=True)
    target = change.resolved_install_target
    if change.is_local:
        path, extras = split_extras(target)
        if not os.path.exists(path):
            result.notes.append(f"local path not found: {path}")
            result.phases.append(PhaseRun("install", skipped="local path missing"))
            return
        target = copy_local_python(path, os.path.join(scratch, "_src")) + extras
    _chown(rt, scratch)
    ph = _run_phase(rt, cfg, change, "install", idx, scratch, pip_install_cmd(python, site_dir, target), env,
                    cfg.install_timeout_sec, False, result, None)
    result.phases.append(ph)
    if not cfg.enable_import_phase:
        result.phases.append(PhaseRun("import", skipped="enable_import_phase is false"))
        return
    mods = discover_python_modules(site_dir, change.name)
    if not mods:
        result.phases.append(PhaseRun("import", skipped="no importable modules found"))
        return
    ph = _run_phase(rt, cfg, change, "import", idx, scratch, python_import_cmd(python, site_dir, mods), env,
                    cfg.import_timeout_sec, rt.netns, result, None)
    ph.notes.append("imported: " + ", ".join(mods))
    result.phases.append(ph)


TEMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")


def remove_user_temp_files(uid: int | None, dirs=TEMP_DIRS, skip: tuple[str, ...] = ()) -> int:
    """Delete top-level temp entries owned by the detonation user (dropped payloads, scratch)."""
    if uid is None or not hasattr(os, "getuid"):
        return 0
    removed = 0
    for d in dirs:
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for n in names:
            p = os.path.join(d, n)
            if any(p == s or p.startswith(s.rstrip("/") + "/") for s in skip):
                continue
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if st.st_uid != uid:
                continue
            try:
                if os.path.isdir(p) and not os.path.islink(p):
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    os.remove(p)
                removed += 1
            except OSError:
                pass
    return removed


def cleanup(rt: Runtime, keep: bool = False) -> None:
    """Teardown so a later run in the same VM starts from a clean slate."""
    kill_leftovers(rt.run_id, rt.uid if rt.run_as else None)
    changes = rt.canary.integrity_changes()
    if changes:
        rt.canary.restore_changes(changes)
    if not keep:
        shutil.rmtree(os.path.join(rt.run_dir, "pkgs"), ignore_errors=True)
        rt.canary.remove_decoys()
        remove_user_temp_files(rt.uid if rt.run_as else None, skip=(rt.run_dir,))


__all__ = ["Runtime", "create_runtime", "detonate", "cleanup", "build_strace_cmd", "build_env"]
