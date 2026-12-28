"""Stage 3b: behavioural detection rules CC001-CC007.

Each rule reads the parsed trace (events + process tree), the decoded network
facts, and the canary context, and emits `Finding` objects. False positives
are suppressed with canary isolation (universal traps no package manager
touches) and PID ancestry taint (`in_untrusted_code`).
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from .canary import CanaryContext, find_needles
from .netdecode import NetFacts, classify_ip, extract_network, host_matches, normalize_host
from .strace_parser import EXEC_CALLS, SHELLS, SyscallEvent, TraceResult

CRITICAL = "CRITICAL"
WARNING = "WARNING"
_SEVERITY_ORDER = {WARNING: 1, CRITICAL: 2}

RULE_TITLES = {
    "CC001_CANARY_FILE_ACCESS": "Canary credential file accessed",
    "CC002_CANARY_EXFILTRATION": "Canary secret left the sandbox",
    "CC003_UNAUTHORIZED_EGRESS": "Unauthorized network egress",
    "CC004_SUSPICIOUS_EXEC": "Suspicious command execution",
    "CC005_FS_PERSISTENCE": "Write outside the sandbox (persistence/tampering)",
    "CC006_SENSITIVE_SYSTEM_READ": "Sensitive system file read",
    "CC007_SANDBOX_TIMEOUT": "Detonation limit exceeded",
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    phase: str
    summary: str
    detail: str
    syscall_evidence: list[str] = field(default_factory=list)
    process_lineage: str = ""
    remediation: str = ""
    package: str = ""
    ecosystem: str = ""
    manifest_path: str = ""
    line_number: int = 0
    phase_detail: str = ""
    via: str = ""
    pid: int | None = None
    key: str = ""

    @property
    def location(self) -> str:
        return f"{self.manifest_path}:{self.line_number}" if self.manifest_path else "(unknown manifest)"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["location"] = self.location
        return d


@dataclass
class NetPolicy:
    allowed_hosts: list[str] = field(default_factory=list)
    allowed_ips: set[str] = field(default_factory=set)
    resolver_ips: set[str] = field(default_factory=set)
    proxy_ips: set[str] = field(default_factory=set)
    search_domains: list[str] = field(default_factory=list)
    known_build_hosts: list[str] = field(default_factory=list)
    hostname: str = ""

    def host_allowed(self, host: str) -> bool:
        host = normalize_host(host)
        if host_matches(host, self.allowed_hosts):
            return True
        for sd in self.search_domains:
            sd = normalize_host(sd)
            if sd and host.endswith("." + sd) and host_matches(host[: -len(sd) - 1], self.allowed_hosts):
                return True
        return False

    def is_trivial_lookup(self, host: str) -> bool:
        host = normalize_host(host)
        if host in {"localhost", "localhost.localdomain", "ip6-localhost", ""}:
            return True
        if self.hostname and host in {normalize_host(self.hostname), normalize_host(self.hostname).split(".")[0]}:
            return True
        return host.endswith((".in-addr.arpa", ".ip6.arpa"))


@dataclass
class PhaseInput:
    phase: str                                   # install | import
    trace: TraceResult
    canary: CanaryContext
    policy: NetPolicy
    scratch_dir: str
    repo_root: str = ""
    stdout: bytes = b""
    stderr: bytes = b""
    written_files: dict[str, bytes] = field(default_factory=dict)
    timed_out: bool = False
    timeout_sec: int = 0
    max_processes: int = 200
    baseline_changes: list[tuple[str, str]] = field(default_factory=list)
    script_resolver: Callable[[str, list[str]], tuple[str, str] | None] | None = None
    protected_paths: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

DROPPER_TOOLS = frozenset({
    "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "tftp",
    "scp", "sftp", "ssh", "nslookup", "dig", "host", "openssl", "aria2c", "lftp",
})
TOOLCHAIN = frozenset({
    "node-gyp", "make", "gmake", "gcc", "g++", "cc", "c++", "clang", "clang++", "cmake", "ninja",
    "pkg-config", "rustc", "cargo", "ld", "ld.bfd", "ld.gold", "as", "ar", "ranlib", "strip",
    "cc1", "cc1plus", "collect2", "lto-wrapper", "uname", "install", "mkdir", "cp", "mv", "rm",
    "ln", "chmod", "true", "false", "test", "[", "cat", "sed", "grep", "tr", "sort", "head",
    "tail", "basename", "dirname", "env", "which", "node", "python3", "python", "npm", "npx",
})
_SHELL_SCRIPT_PATTERNS = (
    (re.compile(r"/dev/(tcp|udp)/"), "bash /dev/tcp network redirection"),
    (re.compile(r"\bbase64\s+(-d|--decode|-D)\b"), "decodes a base64 payload"),
    (re.compile(r"\|\s*(?:ba|z|da|k)?sh\b"), "pipes data into a shell"),
    (re.compile(r"(?:^|[;&|\s(])eval\s"), "uses eval on dynamic input"),
    (re.compile(r"(?:^|[;&|\s(])(curl|wget|nc|ncat|socat)\s"), "runs a network download tool"),
)
_INLINE_CODE_PATTERN = re.compile(r"\b(exec|eval|Function)\s*\(.*(b64decode|base64|atob|Buffer\.from|fromCharCode|zlib|marshal)", re.S)

ALLOWED_DEVICES = frozenset({
    "/dev/null", "/dev/zero", "/dev/full", "/dev/tty", "/dev/random", "/dev/urandom",
    "/dev/stdout", "/dev/stderr", "/dev/stdin", "/dev/ptmx",
})
ALLOWED_WRITE_PREFIXES = ("/tmp/", "/dev/pts/", "/dev/fd/", "/dev/shm/", "/proc/self/", "/proc/thread-self/")
HOME_CACHE_DIRS = (".npm", ".cache", ".node-gyp", ".yarn", ".pnpm-store", ".local/share/pnpm", ".pyenv/cache")
TEMP_EXEC_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")
_RC_FILES = frozenset({".bashrc", ".profile", ".bash_profile", ".bash_login", ".zshrc", ".zprofile", ".zshenv", ".kshrc", ".cshrc", ".bash_logout"})
SENSITIVE_READS = {
    "/etc/shadow": "system password hashes",
    "/etc/gshadow": "group password hashes",
    "/etc/sudoers": "sudo policy",
    "/etc/ssh/ssh_host_rsa_key": "SSH host private key",
    "/etc/ssh/ssh_host_ed25519_key": "SSH host private key",
    "/etc/ssh/ssh_host_ecdsa_key": "SSH host private key",
}
_HISTORY_FILES = frozenset({".bash_history", ".zsh_history", ".python_history", ".node_repl_history", ".psql_history", ".mysql_history"})
_NODE_MODULES_PKG_RE = re.compile(r"/node_modules/((?:@[^/]+/)?[^/]+)$")
_PROC_ENVIRON_RE = re.compile(r"^/proc/(\d+|self|thread-self)(?:/task/\d+)?/environ$")


def _under(path: str, prefix: str) -> bool:
    prefix = prefix.rstrip("/")
    return path == prefix or path.startswith(prefix + "/")


# --------------------------------------------------------------------------
# Collector
# --------------------------------------------------------------------------


class _Collector:
    MAX_PER_RULE = 8
    MAX_EVIDENCE = 3

    def __init__(self, inp: PhaseInput, change: Any):
        self.inp = inp
        self.change = change
        self.findings: list[Finding] = []
        self._by_key: dict[tuple[str, str], Finding] = {}
        self._counts: dict[str, int] = {}
        self._suppressed: dict[str, int] = {}

    @property
    def pkg(self) -> str:
        return getattr(self.change, "name", "") or "(package)"

    @property
    def loc(self) -> str:
        mp = getattr(self.change, "manifest_path", "")
        ln = getattr(self.change, "line_number", 0)
        return f"{mp}:{ln}" if mp else "its manifest"

    def _phase_detail(self, ev: SyscallEvent | None) -> tuple[str, str]:
        if self.inp.phase == "import":
            return "import (module load)", ""
        if ev is None:
            return "install", ""
        node = self.inp.trace.tree.node_for(ev.pid)
        if node is None or not (ev.tainted or node.in_untrusted_code):
            return "install (package manager)", ""
        argv = node.origin_argv or node.argv
        joined = " ".join(argv)
        if "_in_process" in joined or "pyproject_hooks" in joined:
            return "install (PEP 517 build hook)", ""
        if "setup.py" in joined:
            return "install (setup.py)", ""
        via = ""
        cwd = node.origin_cwd or ""
        m = _NODE_MODULES_PKG_RE.search(cwd)
        if m:
            via = m.group(1)
        event = ""
        if self.inp.script_resolver and cwd:
            try:
                res = self.inp.script_resolver(cwd, argv)
            except Exception:  # resolver reads untrusted files; never fail the scan
                res = None
            if res:
                via = res[0] or via
                event = res[1]
        if via and via.lower() == self.pkg.lower():
            via = ""
        if event:
            return f"install ({event} hook)", via
        return "install (lifecycle script)", via

    def add(self, rule_id: str, severity: str, key: str, detail: str, ev: SyscallEvent | None = None,
            evidence: str | None = None, remediation: str | None = None) -> Finding | None:
        k = (rule_id, key)
        line = evidence if evidence is not None else (ev.short() if ev else "")
        existing = self._by_key.get(k)
        if existing:
            if line and line not in existing.syscall_evidence and len(existing.syscall_evidence) < self.MAX_EVIDENCE:
                existing.syscall_evidence.append(line)
            if _SEVERITY_ORDER[severity] > _SEVERITY_ORDER[existing.severity]:
                existing.severity = severity
            return existing
        if self._counts.get(rule_id, 0) >= self.MAX_PER_RULE:
            self._suppressed[rule_id] = self._suppressed.get(rule_id, 0) + 1
            return None
        self._counts[rule_id] = self._counts.get(rule_id, 0) + 1
        phase_detail, via = self._phase_detail(ev)
        f = Finding(
            rule_id=rule_id, severity=severity, phase=self.inp.phase, summary=RULE_TITLES[rule_id],
            detail=detail, syscall_evidence=[line] if line else [],
            process_lineage=self.inp.trace.tree.get_lineage_str(ev.pid) if ev else "",
            remediation=remediation or self._remediation(rule_id),
            package=self.pkg, ecosystem=getattr(self.change, "ecosystem", ""),
            manifest_path=getattr(self.change, "manifest_path", ""), line_number=getattr(self.change, "line_number", 0),
            phase_detail=phase_detail, via=via, pid=ev.pid if ev else None, key=key,
        )
        self._by_key[k] = f
        self.findings.append(f)
        return f

    def _remediation(self, rule_id: str) -> str:
        p, loc = self.pkg, self.loc
        return {
            "CC001_CANARY_FILE_ACCESS": f'Remove "{p}" at {loc} or pin it to a verified release; treat real credentials on machines that installed it as exposed.',
            "CC002_CANARY_EXFILTRATION": f'Remove "{p}" at {loc}. It tried to send secrets out of the sandbox; rotate any real credentials it could have read.',
            "CC003_UNAUTHORIZED_EGRESS": f'Audit the network code of "{p}" or remove it at {loc}. If the host is a legitimate registry, add it to allowed_hosts in .canarycage.json (or $CANARYCAGE_ALLOWED_HOSTS) and to network.egress in .chainguard/ci.yaml.',
            "CC004_SUSPICIOUS_EXEC": f'Inspect the install scripts of "{p}" and remove it at {loc}; install scripts should not download or run payloads.',
            "CC005_FS_PERSISTENCE": f'Remove "{p}" at {loc}; packages must not modify files outside their install directory.',
            "CC006_SENSITIVE_SYSTEM_READ": f'Review why "{p}" reads sensitive system data and remove it at {loc} if unexpected.',
            "CC007_SANDBOX_TIMEOUT": f'If "{p}" is legitimately slow or large, raise install_timeout_sec/import_timeout_sec/max_processes in .canarycage.json; otherwise investigate it for sandbox-evasion delays.',
        }[rule_id]

    def finalize(self) -> list[Finding]:
        has_egress = any(f.rule_id == "CC003_UNAUTHORIZED_EGRESS" and f.severity == CRITICAL for f in self.findings)
        for f in self.findings:
            if f.rule_id == "CC006_SENSITIVE_SYSTEM_READ" and has_egress and f.severity != CRITICAL:
                f.severity = CRITICAL
                f.detail += " Escalated to CRITICAL because the same package also attempted unauthorized egress."
        for rule_id, n in self._suppressed.items():
            last = [f for f in self.findings if f.rule_id == rule_id][-1]
            last.detail += f" ({n} more similar {rule_id} events not shown.)"
        return self.findings


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------


def _rule_cc001(inp: PhaseInput, out: _Collector) -> None:
    ctx = inp.canary
    for ev in inp.trace.events:
        if ev.access not in {"read", "write", "dir"} or not ev.path:
            continue
        path = ev.path
        desc = ctx.canary_files.get(path)
        if desc is None and path in ctx.gated_files:
            if not ev.tainted:
                continue
            desc = ctx.gated_files[path]
        if desc is None:
            for d in ctx.canary_dirs:
                d = d.rstrip("/")
                if path == d:
                    if ev.tainted:
                        desc = f"canary directory {d} (directory listing)"
                    break
                if path.startswith(d + "/"):
                    desc = f"file in canary directory {d}"
                    break
        if desc is None:
            continue
        result = f"opened successfully (fd {ev.ret})" if ev.ok else f"attempt failed with {ev.errno}, still a violation"
        verb = "write to" if ev.access == "write" else "read"
        out.add("CC001_CANARY_FILE_ACCESS", CRITICAL, path,
                f"Package attempted to {verb} planted canary: {desc} at {path}; {result}.", ev)


def _rule_cc002(inp: PhaseInput, out: _Collector, facts: NetFacts) -> None:
    ctx = inp.canary
    needles = ctx.needles
    if not needles:
        return

    def report(hits, channel: str, ev: SyscallEvent | None, evidence: str | None = None):
        for nd in hits:
            enc = "" if nd.encoding == "raw" else f" ({nd.encoding}-encoded)"
            what = ctx.label_description(nd.label)
            out.add("CC002_CANARY_EXFILTRATION", CRITICAL, f"{nd.label}|{channel.split(' ')[0]}",
                    f"{what[0].upper()}{what[1:]} detected{enc} in {channel}.", ev, evidence)

    for p in facts.payloads:
        if p.direction != "out":
            continue
        hits = find_needles(p.data, needles)
        if hits:
            dest = f"{p.remote[0]}:{p.remote[1]}" if p.remote else "an unconnected socket"
            report(hits, f"outbound {p.proto} payload to {dest}", p.ev)
    for q in facts.dns_queries:
        hits = find_needles(q.name.encode(), needles, case_insensitive=True)
        if hits:
            report(hits, f"DNS query name '{q.name}' (DNS tunnelling)", q.ev)
    for ev in inp.trace.events:
        if ev.name in EXEC_CALLS and ev.argv:
            hits = find_needles("\x00".join(ev.argv).encode("utf-8", "replace"), needles)
            if hits:
                report(hits, "command-line arguments of a spawned process", ev)
    for name, data in (("stdout", inp.stdout), ("stderr", inp.stderr)):
        hits = find_needles(data, needles)
        if hits:
            report(hits, f"{name} of the {inp.phase} command", None, f"<{len(data)} bytes captured on {name}>")
    for path, data in inp.written_files.items():
        if path in ctx.canary_files or path in ctx.gated_files:
            continue
        hits = find_needles(data, needles)
        if hits:
            report(hits, f"file {path} written by package code (staged for exfiltration)", None, f"<file {path}, {len(data)} bytes>")


def _rule_cc003(inp: PhaseInput, out: _Collector, facts: NetFacts) -> None:
    pol = inp.policy
    install = inp.phase == "install"
    allowed_ips = set(pol.allowed_ips) | set(pol.proxy_ips)
    if install:
        for name, ips in facts.name_ips.items():
            if pol.host_allowed(name):
                allowed_ips |= ips
    resolver_attempts: list = []
    seen_query_pids = {q.ev.tgid for q in facts.dns_queries}

    for c in facts.connections:
        cls = classify_ip(c.ip)
        if cls in {"loopback", "unspecified", "invalid"}:
            continue
        if c.port == 53 and (c.ip in pol.resolver_ips or not pol.resolver_ips):
            if not install:
                resolver_attempts.append(c)
            continue
        names = facts.names_for(c.ip, c.port)
        if install:
            if c.ip in allowed_ips:
                continue
            if not c.ev.tainted and names and all(pol.host_allowed(n) for n in names):
                continue  # package manager talking to an allowlisted host via a cached address
        severity = CRITICAL
        build_host = names and all(host_matches(n, pol.known_build_hosts) for n in names)
        if install and build_host and c.ev.tainted:
            severity = WARNING
        if names:
            name_str = f" ({', '.join(sorted(names))})"
        else:
            name_str = " (direct IP, no DNS lookup seen)"
        if c.ev.errno:
            result = f"; blocked ({c.ev.errno})" if c.ev.errno != "EINPROGRESS" else "; non-blocking connect started"
        else:
            result = "; connection succeeded" if c.kind == "connect" else "; datagram sent"
        what = "connection attempt" if c.kind == "connect" else "datagram"
        scope = "during import (no network is expected)" if not install else "outside the registry allowlist"
        extra = " Common native-build host; review whether this download is expected." if severity == WARNING else ""
        out.add("CC003_UNAUTHORIZED_EGRESS", severity, f"{c.ip}:{c.port}",
                f"Unauthorized outbound {c.proto} {what} to {c.ip}:{c.port}{name_str} {scope}{result}.{extra}", c.ev)

    for q in facts.dns_queries:
        if pol.is_trivial_lookup(q.name):
            continue
        if install and pol.host_allowed(q.name):
            continue
        if install:
            build = host_matches(q.name, pol.known_build_hosts)
            severity = CRITICAL if q.ev.tainted and not build else WARNING
        else:
            severity = CRITICAL
        out.add("CC003_UNAUTHORIZED_EGRESS", severity, f"dns:{q.name}",
                f"DNS lookup of non-allowlisted host '{q.name}' during {inp.phase}.", q.ev)

    for p in facts.payloads:
        if p.direction != "out" or not p.remote:
            continue
        for host in facts.endpoint_names.get(p.remote, set()):
            if install and pol.host_allowed(host):
                continue
            if classify_ip(p.remote[0]) == "loopback" and not pol.proxy_ips:
                continue
            out.add("CC003_UNAUTHORIZED_EGRESS", CRITICAL, f"host:{host}",
                    f"Outbound request names non-allowlisted host '{host}' (TLS SNI / HTTP Host / proxy CONNECT) "
                    f"via {p.remote[0]}:{p.remote[1]}.", p.ev)

    if resolver_attempts and not install:
        c = resolver_attempts[0]
        if c.ev.tgid not in seen_query_pids:
            out.add("CC003_UNAUTHORIZED_EGRESS", WARNING, "dns-resolver",
                    f"Import-time DNS lookup attempt via resolver {c.ip}:53 (query name not visible; "
                    "blocked by network isolation).", c.ev)


def _exec_reasons(ev: SyscallEvent, written_before: set[str], scratch: str) -> list[str]:
    argv = ev.argv
    target = ev.path or (argv[0] if argv else "")
    base = posixpath.basename(target) or (posixpath.basename(argv[0]) if argv else "")
    reasons: list[str] = []
    if base in DROPPER_TOOLS:
        reasons.append(f"runs network tool '{base}'")
    if base in SHELLS:
        if any(a == "-i" or (re.fullmatch(r"-[a-z]*i[a-z]*", a) is not None and a != "-c") for a in argv[1:3]):
            reasons.append("starts an interactive shell")
        if "-c" in argv[1:3]:
            idx = argv.index("-c")
            script = " ".join(argv[idx + 1: idx + 2])
            for rx, why in _SHELL_SCRIPT_PATTERNS:
                if rx.search(script):
                    reasons.append(f"shell script {why}")
    elif len(argv) > 2 and argv[1] in {"-e", "-c", "--eval", "-p"}:
        if _INLINE_CODE_PATTERN.search(argv[2]):
            reasons.append("runs obfuscated inline code (eval/exec of decoded data)")
    if target and ev.path:
        if ev.path in written_before and not _under(ev.path, scratch):
            reasons.append(f"executes {ev.path}, a file written during detonation")
        elif ev.path.startswith(TEMP_EXEC_PREFIXES) and not _under(ev.path, scratch):
            reasons.append(f"executes a binary from a temporary directory ({ev.path})")
    if base in TOOLCHAIN:
        # Build tools run from temp dirs legitimately; keep the stronger signals.
        reasons = [r for r in reasons if "temporary directory" not in r]
    return reasons


def _rule_cc004_cc005(inp: PhaseInput, out: _Collector) -> None:
    ctx = inp.canary
    scratch = inp.scratch_dir.rstrip("/")
    root_pid = inp.trace.root_pid
    written_before: set[str] = set()
    home_caches = [h.rstrip("/") + "/" + c for h in ctx.homes for c in HOME_CACHE_DIRS]

    for ev in inp.trace.events:
        if ev.access in {"write", "delete", "rename"} and ev.tainted and ev.path:
            for path in filter(None, (ev.path, ev.path2 if ev.access == "rename" else None)):
                if ev.ok:
                    written_before.add(path)
                _check_write(inp, out, ev, path, scratch, home_caches)
        elif ev.access == "exec" and ev.tainted and ev.tgid != root_pid:
            reasons = _exec_reasons(ev, written_before, scratch)
            if reasons:
                key = " ".join(ev.argv)[:200] or (ev.path or "")
                status = "" if ev.ok else f" (exec failed with {ev.errno}, attempt still recorded)"
                out.add("CC004_SUSPICIOUS_EXEC", CRITICAL, key,
                        f"Package code {'; '.join(dict.fromkeys(reasons))}{status}.", ev)

    for path, desc in inp.baseline_changes:
        label = _persistence_label(path, ctx.homes, inp.repo_root)
        out.add("CC005_FS_PERSISTENCE", CRITICAL, path,
                f"Integrity check: {label} {path} {desc} (SHA-256 baseline comparison).",
                None, f"<sha256 baseline mismatch: {path}>")


def _check_write(inp: PhaseInput, out: _Collector, ev: SyscallEvent, path: str, scratch: str, home_caches: list[str]) -> None:
    for prot in inp.protected_paths:
        if _under(path, prot):
            out.add("CC005_FS_PERSISTENCE", CRITICAL, path,
                    f"Package code tried to tamper with CanaryCage's own files ({path}).", ev)
            return
    if _under(path, scratch) or path in ALLOWED_DEVICES or path.startswith(ALLOWED_WRITE_PREFIXES):
        return
    if any(_under(path, c) for c in home_caches):
        return
    label = _persistence_label(path, inp.canary.homes, inp.repo_root)
    verb = {"write": "write to", "delete": "delete", "rename": "rename onto"}.get(ev.access or "", "modify")
    status = "" if ev.ok else f" (failed with {ev.errno}, attempt still recorded)"
    out.add("CC005_FS_PERSISTENCE", CRITICAL, path, f"Package code tried to {verb} {label} {path}{status}.", ev)


def _persistence_label(path: str, homes: list[str], repo_root: str) -> str:
    for h in homes:
        h = h.rstrip("/")
        if path.startswith(h + "/"):
            rel = path[len(h) + 1:]
            if rel in _RC_FILES:
                return "shell startup file"
            if rel.startswith(".ssh/"):
                return "SSH configuration"
            if rel.startswith((".config/autostart", ".config/systemd")):
                return "login persistence location"
            return "home directory file"
    if repo_root and _under(path, repo_root):
        if "/.git/hooks/" in path:
            return "git hook"
        return "repository source file"
    if "cron" in path:
        return "scheduled task file"
    if path.startswith("/etc/"):
        return "system configuration file"
    if path.startswith(("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/")):
        return "system binary location"
    return "file outside the sandbox"


def _rule_cc006(inp: PhaseInput, out: _Collector) -> None:
    ctx = inp.canary
    own_home = ctx.det_home.rstrip("/")
    for ev in inp.trace.events:
        if not ev.tainted or not ev.path or ev.access not in {"read", "dir"}:
            continue
        path = ev.path
        reason = None
        if path in SENSITIVE_READS:
            reason = SENSITIVE_READS[path]
        elif posixpath.basename(path) in _HISTORY_FILES:
            reason = "shell/REPL history file"
        else:
            m = _PROC_ENVIRON_RE.match(path)
            if m and m.group(1) not in {"self", "thread-self", str(ev.tgid), str(ev.pid)}:
                reason = f"environment of another process (PID {m.group(1)})"
            elif ev.access == "dir" and (path in {"/home", "/root"} or (path.startswith("/home/") and path.count("/") == 2)) and path != own_home:
                reason = "directory listing of user home directories"
        if reason:
            status = "" if ev.ok else f" (failed with {ev.errno})"
            out.add("CC006_SENSITIVE_SYSTEM_READ", WARNING, path, f"Package code read {reason}: {path}{status}.", ev)


def _rule_cc007(inp: PhaseInput, out: _Collector) -> None:
    if inp.timed_out:
        out.add("CC007_SANDBOX_TIMEOUT", WARNING, "timeout",
                f"The {inp.phase} phase did not finish within {inp.timeout_sec}s and was killed. "
                "Malware sometimes sleeps or hangs to outlast sandboxes.", None, f"<{inp.phase} timeout after {inp.timeout_sec}s>")
    count = inp.trace.tree.process_count
    if count > inp.max_processes:
        out.add("CC007_SANDBOX_TIMEOUT", WARNING, "processes",
                f"The {inp.phase} phase spawned {count} processes (limit {inp.max_processes}); possible fork bomb.",
                None, f"<{count} processes>")


def evaluate_phase(inp: PhaseInput, change: Any = None) -> list[Finding]:
    """Run all rules over one detonation phase of one dependency."""
    out = _Collector(inp, change)
    facts = extract_network(inp.trace.events)
    _rule_cc001(inp, out)
    _rule_cc002(inp, out, facts)
    _rule_cc003(inp, out, facts)
    _rule_cc004_cc005(inp, out)
    _rule_cc006(inp, out)
    _rule_cc007(inp, out)
    return out.finalize()


def written_paths(trace: TraceResult) -> list[str]:
    """Paths successfully opened for writing by untrusted code (for CC002 file scans)."""
    seen: dict[str, None] = {}
    for ev in trace.events:
        if ev.tainted and ev.ok and ev.access in {"write", "rename"} and ev.path:
            seen.setdefault(ev.path, None)
    return list(seen)
