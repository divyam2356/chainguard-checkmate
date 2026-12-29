"""Stage 3a: parse `strace -f -yy -x` logs into events and a process tree.

Pass 1 (TraceParser.feed) rejoins `<unfinished ...>` / `<... resumed>` lines,
parses each syscall and records clone/fork results. Pass 2 (ProcessTree)
replays events in order to assign parents, threads, working directories,
absolute paths and the untrusted-code taint.

All path handling uses `posixpath` so the parser behaves the same on Windows
(unit tests) and Linux (real traces).
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Iterable

# --------------------------------------------------------------------------
# Low-level tokenizer for strace argument syntax
# --------------------------------------------------------------------------

_SIMPLE_ESCAPES = {
    "n": 0x0A, "t": 0x09, "r": 0x0D, "v": 0x0B, "f": 0x0C,
    "a": 0x07, "b": 0x08, "e": 0x1B, "\\": 0x5C, '"': 0x22, "'": 0x27, "?": 0x3F,
}


def _skip_string(s: str, i: int) -> int:
    """`s[i]` is a double quote; return the index after the string and any `...`."""
    n = len(s)
    j = i + 1
    while j < n:
        c = s[j]
        if c == "\\":
            j += 2
            continue
        if c == '"':
            j += 1
            break
        j += 1
    if s.startswith("...", j):
        j += 3
    return j


def _skip_annotation(s: str, i: int) -> int:
    """`s[i]` is '<'; return the index after the matching '>'.

    Socket annotations contain '->' inside brackets, e.g. `<TCP:[a:1->b:2]>`,
    so a '>' only closes the annotation outside square brackets. Device files
    nest a second annotation, e.g. `</dev/null<char 1:3>>`; strace escapes
    literal '<' and '>' in paths, so any unescaped '<' opens a nested level.
    """
    n = len(s)
    depth = 0
    angle = 0
    j = i + 1
    while j < n:
        c = s[j]
        if c == "\\":
            j += 2
            continue
        if c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
        elif depth <= 0 and c == "<":
            angle += 1
        elif c == ">" and depth <= 0:
            if angle == 0:
                return j + 1
            angle -= 1
        j += 1
    return n


def _scan(s: str, start: int, stop_at_close: bool) -> tuple[list[str], int]:
    """Split `s[start:]` on top-level commas.

    If `stop_at_close`, stop at the ')' that closes the call and return its index.
    """
    parts: list[str] = []
    depth = 0
    i = start
    seg_start = start
    n = len(s)
    while i < n:
        c = s[i]
        if c == '"':
            i = _skip_string(s, i)
            continue
        if c == "<":
            i = _skip_annotation(s, i)
            continue
        if c == "/" and s.startswith("/*", i):
            end = s.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                if stop_at_close and c == ")":
                    tok = s[seg_start:i].strip()
                    if tok or parts:
                        parts.append(tok)
                    return parts, i
            else:
                depth -= 1
        elif c == "," and depth == 0:
            parts.append(s[seg_start:i].strip())
            seg_start = i + 1
        i += 1
    tok = s[seg_start:].strip()
    if tok or parts:
        parts.append(tok)
    return parts, -1


def split_args(args_raw: str) -> list[str]:
    """Split a raw argument string on top-level commas."""
    parts, _ = _scan(args_raw, 0, stop_at_close=False)
    return parts


_CALL_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*|\?\?\?)\(")


def scan_call(body: str) -> tuple[str, list[str], str] | None:
    """Parse `name(args...) rest` into (name, args, rest-after-paren)."""
    m = _CALL_RE.match(body)
    if not m:
        return None
    args, close = _scan(body, m.end(), stop_at_close=True)
    if close < 0:
        return None
    return m.group(1), args, body[close + 1:]


def decode_c_string(tok: str) -> tuple[bytes, bool] | None:
    """Decode a strace string literal (`"..."` or `"..."...`) into bytes.

    Returns (data, truncated) or None if `tok` is not a string literal.
    """
    tok = tok.strip()
    if tok.startswith("@"):
        tok = tok[1:]  # abstract unix socket names
    if not tok.startswith('"'):
        return None
    end = _skip_string(tok, 0)
    truncated = tok[:end].endswith('"...')
    body_end = end - 4 if truncated else end - 1
    body = tok[1:body_end]
    out = bytearray()
    i = 0
    n = len(body)
    while i < n:
        c = body[i]
        if c != "\\" or i + 1 >= n:
            out.extend(c.encode("utf-8", "surrogateescape"))
            i += 1
            continue
        nxt = body[i + 1]
        if nxt == "x" and i + 4 <= n:
            hexpart = body[i + 2:i + 4]
            try:
                out.append(int(hexpart, 16))
                i += 4
                continue
            except ValueError:
                pass
        if nxt in "01234567":
            j = i + 1
            while j < n and j < i + 4 and body[j] in "01234567":
                j += 1
            out.append(int(body[i + 1:j], 8) & 0xFF)
            i = j
            continue
        if nxt in _SIMPLE_ESCAPES:
            out.append(_SIMPLE_ESCAPES[nxt])
            i += 2
            continue
        out.extend(nxt.encode("utf-8", "surrogateescape"))
        i += 2
    return bytes(out), truncated


def decode_str(tok: str) -> str | None:
    """Decode a string literal to text (UTF-8 with replacement)."""
    res = decode_c_string(tok)
    if res is None:
        return None
    return res[0].decode("utf-8", "replace")


_STRING_LIT_RE = re.compile(r'"(?:[^"\\]|\\.)*"(?:\.\.\.)?')


def string_literals(text: str) -> list[bytes]:
    """Return every string literal found anywhere in `text`, decoded."""
    out = []
    for m in _STRING_LIT_RE.finditer(text):
        res = decode_c_string(m.group(0))
        if res is not None:
            out.append(res[0])
    return out


def parse_string_array(tok: str) -> list[str]:
    """Decode `["a", "b", ...]` (execve argv) into a list of strings."""
    return [b.decode("utf-8", "replace") for b in string_literals(tok)]


_FD_RE = re.compile(r"^(-?\d+|AT_FDCWD)(?:<(.*)>)?$", re.S)


def parse_fd(tok: str) -> tuple[str | None, str | None]:
    """Split `3</path>` / `AT_FDCWD</cwd>` / `5<TCP:[...]>` into (fd, annotation)."""
    tok = tok.strip()
    m = _FD_RE.match(tok)
    if not m:
        return None, None
    return m.group(1), m.group(2)


_DEVICE_SUFFIX_RE = re.compile(r"<(char|block) \d+:\d+>$")


def device_kind(text: str | None) -> str | None:
    """`char` / `block` if an fd annotation names a device (`/dev/null<char 1:3>`)."""
    m = _DEVICE_SUFFIX_RE.search(text or "")
    return m.group(1) if m else None


def unescape_annotation(text: str | None) -> str | None:
    """Decode an fd annotation to a plain path (escapes resolved, `<char X:Y>` suffix removed)."""
    if text is None:
        return None
    text = _DEVICE_SUFFIX_RE.sub("", text)
    if "\\" not in text:
        return text
    res = decode_c_string('"' + text.replace('"', '\\"') + '"')
    return res[0].decode("utf-8", "replace") if res else text


# --------------------------------------------------------------------------
# Events
# --------------------------------------------------------------------------

@dataclass
class SyscallEvent:
    seq: int
    pid: int
    name: str
    args: list[str]
    retval: str
    ret: int | None
    errno: str | None
    ret_annotation: str | None
    raw: str
    # Filled in by ProcessTree (pass 2):
    tgid: int = 0
    tainted: bool = False
    path: str | None = None          # absolute path for file syscalls / exec target
    path2: str | None = None         # source path for renames
    access: str | None = None        # read | write | dir | delete | rename | exec
    flags: str = ""
    argv: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.errno is None

    def short(self, limit: int = 300) -> str:
        text = self.raw.strip()
        return text if len(text) <= limit else text[: limit - 3] + "..."


_PID_RE = re.compile(r"^(\d+)(?:<[^>]*>)?\s+(.*)$")
_RESUMED_RE = re.compile(r"^<\.\.\. (?:[A-Za-z0-9_?]+ )?resumed>(.*)$")
_RET_RE = re.compile(r"^\s*=\s*(-?\d+|0x[0-9a-fA-F]+|\?)(.*)$", re.S)
_ERRNO_RE = re.compile(r"^\s*([A-Z][A-Z0-9_]+)\b")
_EXIT_RE = re.compile(r"^\+\+\+ (?:exited with (\d+)|killed by (SIG\w+))")

UNFINISHED = "<unfinished ...>"

# Calls on these names carry payloads; drop them early unless the fd is a socket.
_IO_CALLS = frozenset({"write", "writev", "read", "readv", "recvfrom", "recvmsg", "pwrite64", "pread64"})
_SOCKET_ANN_PREFIXES = ("TCP", "UDP", "socket:", "UNIX", "PING", "RAW", "NETLINK", "SCTP")

CLONE_CALLS = frozenset({"clone", "clone3", "fork", "vfork"})
EXEC_CALLS = frozenset({"execve", "execveat"})
OPEN_CALLS = frozenset({"open", "openat", "openat2", "creat"})
CHMOD_CALLS = frozenset({"chmod", "fchmod", "fchmodat", "fchmodat2"})
WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")


def mode_bits(flags: str) -> int | None:
    """Numeric mode from a chmod argument such as `0755` (strace prints octal)."""
    tok = flags.strip().split("|")[0].strip()
    try:
        return int(tok, 8) if tok.startswith("0") else int(tok, 0)
    except ValueError:
        return None


def _io_on_socket(body: str) -> bool:
    """Cheap pre-check for read/write lines: is the first arg a socket fd?"""
    p = body.find("(")
    lt = body.find("<", p)
    comma = body.find(",", p)
    if lt < 0 or (0 <= comma < lt):
        return False
    return body.startswith(_SOCKET_ANN_PREFIXES, lt + 1)


def _parse_ret(rest: str) -> tuple[str, int | None, str | None, str | None]:
    m = _RET_RE.match(rest)
    if not m:
        return rest.strip(), None, None, None
    raw_val, tail = m.group(1), m.group(2)
    annotation = None
    if tail.startswith("<"):
        end = _skip_annotation(tail, 0)
        annotation = unescape_annotation(tail[1:end - 1])
        tail = tail[end:]
    ret: int | None
    if raw_val == "?":
        ret = None
    elif raw_val.startswith("0x"):
        ret = int(raw_val, 16)
    else:
        ret = int(raw_val)
    errno = None
    em = _ERRNO_RE.match(tail)
    if em and (ret is None or ret < 0):
        errno = em.group(1)
    return rest.strip(), ret, errno, annotation


class TraceParser:
    """Streaming pass 1 over strace output lines."""

    def __init__(self) -> None:
        self.pending: dict[int, str] = {}
        self.events: list[SyscallEvent] = []
        self.clone_map: dict[int, tuple[int, bool]] = {}
        self.exits: dict[int, str] = {}
        self.first_pid: int | None = None
        self.line_count = 0
        self.unparsed = 0
        self._seq = 0
        self.last_line_complete = True

    def feed(self, line: str) -> None:
        self.line_count += 1
        self.last_line_complete = line.endswith("\n")
        line = line.rstrip("\r\n")
        if not line.strip():
            return
        m = _PID_RE.match(line)
        if m:
            pid, body = int(m.group(1)), m.group(2)
        else:
            pid, body = (self.first_pid or 0), line
        if self.first_pid is None:
            self.first_pid = pid
        if body.startswith("+++"):
            em = _EXIT_RE.match(body)
            if em:
                self.exits[pid] = em.group(1) if em.group(1) is not None else em.group(2)
            return
        if body.startswith("---"):
            return
        if body.endswith(UNFINISHED):
            self.pending[pid] = body[: -len(UNFINISHED)].rstrip()
            return
        rm = _RESUMED_RE.match(body)
        if rm:
            prefix = self.pending.pop(pid, None)
            if prefix is None:
                self.unparsed += 1
                return
            suffix = rm.group(1)
            sep = "" if prefix.endswith(("(", ",", " ")) or suffix.startswith((")", ",")) else " "
            body = prefix + sep + suffix
        self._parse_body(pid, body)

    def _parse_body(self, pid: int, body: str) -> None:
        paren = body.find("(")
        if paren <= 0:
            self.unparsed += 1
            return
        name = body[:paren]
        if name in _IO_CALLS and not _io_on_socket(body):
            return
        parsed = scan_call(body)
        if parsed is None:
            self.unparsed += 1
            return
        name, args, rest = parsed
        retval, ret, errno, annotation = _parse_ret(rest)
        self._seq += 1
        ev = SyscallEvent(self._seq, pid, name, args, retval, ret, errno, annotation, f"{pid}  {body}")
        self.events.append(ev)
        if name in CLONE_CALLS and ret is not None and ret > 0:
            is_thread = "CLONE_THREAD" in "".join(args)
            self.clone_map.setdefault(ret, (pid, is_thread))

    @property
    def incomplete(self) -> bool:
        """True if the trace appears cut off (e.g. strace killed mid-write)."""
        return not self.last_line_complete and self.line_count > 0


# --------------------------------------------------------------------------
# Process tree and taint (pass 2)
# --------------------------------------------------------------------------

SHELLS = frozenset({"sh", "bash", "dash", "ash", "zsh", "ksh", "busybox"})
NODE_NAMES = frozenset({"node", "nodejs"})


@dataclass
class ProcessNode:
    pid: int
    ppid: int | None
    comm: str = "?"
    argv: list[str] = field(default_factory=list)
    exe: str = ""
    cwd: str = "/"
    is_pkg_manager: bool = False
    in_untrusted_code: bool = False
    taint_origin: int | None = None      # pid where untrusted code started
    origin_cwd: str | None = None
    origin_argv: list[str] = field(default_factory=list)
    children: list[int] = field(default_factory=list)


def _basename(path: str) -> str:
    return posixpath.basename(path.rstrip("/")) if path else ""


def is_package_manager(comm: str, argv: list[str]) -> bool:
    """Recognise npm/npx/pip processes (including pip's build-isolation runner)."""
    if comm in {"npm", "npx", "pip", "pip3"} or comm.startswith("pip3."):
        return True
    args = argv[1:4]
    if comm in NODE_NAMES:
        return any(_basename(a) in {"npm", "npx", "npm-cli.js", "npx-cli.js"} for a in args[:1])
    if comm.startswith("python"):
        for i, a in enumerate(args):
            if a == "-m" and i + 1 < len(args) and args[i + 1] in {"pip", "pip3"}:
                return True
            if a.startswith("-") and a.endswith("m") and len(a) <= 4 and i + 1 < len(args) and args[i + 1] == "pip":
                return True  # e.g. "-im pip"
            base = _basename(a)
            if base in {"__pip-runner__.py", "pip"} or a.endswith("/pip/__main__.py"):
                return True
    return False


def process_label(node: ProcessNode) -> str:
    comm, a = node.comm, node.argv
    if comm in NODE_NAMES and len(a) > 1:
        b = _basename(a[1])
        if b in {"npm", "npm-cli.js"}:
            return "npm"
        if b in {"npx", "npx-cli.js"}:
            return "npx"
        if a[1] in {"-e", "--eval", "-p"}:
            return "node -e"
        return f"node {b}"
    if comm.startswith("python") and len(a) > 1:
        if is_package_manager(comm, a):
            return "pip"
        if a[1] == "-c" or (a[1].startswith("-") and "c" in a[1] and len(a[1]) <= 4):
            return f"{comm} -c"
        if "-m" in a[1:3]:
            idx = a.index("-m")
            if idx + 1 < len(a):
                return f"{comm} -m {a[idx + 1]}"
        b = _basename(a[1]) if not a[1].startswith("-") else (_basename(a[2]) if len(a) > 2 else a[1])
        return f"{comm} {b}"
    if comm in SHELLS and "-c" in a[1:3]:
        return f"{comm} -c"
    return comm


class ProcessTree:
    """Replay events to build process ancestry and taint."""

    def __init__(self, phase: str, root_cwd: str, clone_map: dict[int, tuple[int, bool]]):
        self.phase = phase
        self.root_cwd = root_cwd
        self.clone_map = clone_map
        self.nodes: dict[int, ProcessNode] = {}
        self.tgid: dict[int, int] = {}
        self.root_pid: int | None = None

    # -- node management -------------------------------------------------
    def ensure(self, pid: int, _depth: int = 0) -> ProcessNode:
        if pid in self.tgid:
            return self.nodes[self.tgid[pid]]
        info = self.clone_map.get(pid)
        if info and _depth < 64 and info[0] != pid:
            ppid, is_thread = info
            parent = self.ensure(ppid, _depth + 1)
            if is_thread:
                self.tgid[pid] = parent.pid
                return parent
            node = ProcessNode(
                pid=pid, ppid=parent.pid, comm=parent.comm, argv=list(parent.argv), exe=parent.exe,
                cwd=parent.cwd, is_pkg_manager=parent.is_pkg_manager,
                in_untrusted_code=parent.in_untrusted_code, taint_origin=parent.taint_origin,
                origin_cwd=parent.origin_cwd, origin_argv=list(parent.origin_argv),
            )
            parent.children.append(pid)
        else:
            tainted = self.phase == "import"
            node = ProcessNode(pid=pid, ppid=None, cwd=self.root_cwd, in_untrusted_code=tainted)
            if self.root_pid is None:
                self.root_pid = pid
                node.is_pkg_manager = self.phase == "install"
            if tainted:
                node.taint_origin = pid
                node.origin_cwd = self.root_cwd
        self.nodes[pid] = node
        self.tgid[pid] = pid
        return node

    def _resolve(self, path: str, dirfd_tok: str | None, cwd: str) -> str:
        if path.startswith("/"):
            return posixpath.normpath(path)
        base = cwd
        if dirfd_tok is not None:
            fd, ann = parse_fd(dirfd_tok)
            ann = unescape_annotation(ann)
            if ann and ann.startswith("/"):
                base = ann
        return posixpath.normpath(posixpath.join(base, path))

    def _would_taint(self, node: ProcessNode, comm: str, argv: list[str]) -> bool:
        if node.in_untrusted_code:
            return True
        if self.phase != "install":
            return True
        if node.pid == self.root_pid:
            return False  # our own detonation command
        if comm == "env" or is_package_manager(comm, argv):
            return False
        return True

    # -- event handling --------------------------------------------------
    def apply(self, ev: SyscallEvent) -> None:
        node = self.ensure(ev.pid)
        ev.tgid = node.pid
        name = ev.name
        args = ev.args

        # AT_FDCWD</cwd> annotations are an authoritative cwd source.
        if args and args[0].startswith("AT_FDCWD<"):
            _, ann = parse_fd(args[0])
            ann = unescape_annotation(ann)
            if ann and ann.startswith("/"):
                node.cwd = ann

        if name in EXEC_CALLS:
            self._apply_exec(ev, node)
            return
        if name == "chdir" and args:
            p = decode_str(args[0])
            if p is not None:
                target = self._resolve(p, None, node.cwd)
                ev.path, ev.access = target, "dir"
                if ev.ok:
                    node.cwd = target
        elif name == "fchdir" and args:
            _, ann = parse_fd(args[0])
            ann = unescape_annotation(ann)
            if ev.ok and ann and ann.startswith("/"):
                node.cwd = ann
        elif name in OPEN_CALLS:
            self._apply_open(ev, node)
        elif name == "unlinkat" and len(args) >= 2:
            p = decode_str(args[1])
            if p is not None:
                ev.path = self._resolve(p, args[0], node.cwd)
                ev.access = "delete"
                ev.flags = args[2] if len(args) > 2 else ""
        elif name in {"unlink", "rmdir"} and args:
            p = decode_str(args[0])
            if p is not None:
                ev.path, ev.access = self._resolve(p, None, node.cwd), "delete"
        elif name in {"renameat", "renameat2"} and len(args) >= 4:
            src, dst = decode_str(args[1]), decode_str(args[3])
            if src is not None and dst is not None:
                ev.path2 = self._resolve(src, args[0], node.cwd)
                ev.path = self._resolve(dst, args[2], node.cwd)
                ev.access = "rename"
        elif name == "rename" and len(args) >= 2:
            src, dst = decode_str(args[0]), decode_str(args[1])
            if src is not None and dst is not None:
                ev.path2 = self._resolve(src, None, node.cwd)
                ev.path = self._resolve(dst, None, node.cwd)
                ev.access = "rename"
        elif name in CHMOD_CALLS:
            self._apply_chmod(ev, node)
        elif name == "memfd_create" and args:
            label = decode_str(args[0]) or ""
            ann = unescape_annotation(ev.ret_annotation) if ev.ok else None
            ev.path = ann if ann and ann.startswith("/memfd:") else f"/memfd:{label}"
            ev.access = "memfd"
        ev.tainted = node.in_untrusted_code

    def _apply_chmod(self, ev: SyscallEvent, node: ProcessNode) -> None:
        args = ev.args
        if ev.name == "fchmod" and len(args) >= 2:
            _, ann = parse_fd(args[0])
            ann = unescape_annotation(ann)
            if not ann or not ann.startswith("/"):
                return
            ev.path, mode_tok = posixpath.normpath(ann), args[1]
        elif ev.name == "chmod" and len(args) >= 2:
            p = decode_str(args[0])
            if p is None:
                return
            ev.path, mode_tok = self._resolve(p, None, node.cwd), args[1]
        elif ev.name in {"fchmodat", "fchmodat2"} and len(args) >= 3:
            p = decode_str(args[1])
            if p is None:
                return
            if p == "" and "AT_EMPTY_PATH" in "".join(args[3:]):
                _, ann = parse_fd(args[0])
                ann = unescape_annotation(ann)
                if not ann or not ann.startswith("/"):
                    return
                ev.path = posixpath.normpath(ann)
            else:
                ev.path = self._resolve(p, args[0], node.cwd)
            mode_tok = args[2]
        else:
            return
        ev.access = "chmod"
        ev.flags = mode_tok.strip()

    def _apply_open(self, ev: SyscallEvent, node: ProcessNode) -> None:
        args = ev.args
        if ev.name == "open":
            path_tok, flags, dirfd = (args[0] if args else ""), (args[1] if len(args) > 1 else ""), None
        elif ev.name == "creat":
            path_tok, flags, dirfd = (args[0] if args else ""), "O_CREAT|O_WRONLY|O_TRUNC", None
        elif ev.name == "openat2":
            path_tok, dirfd = (args[1] if len(args) > 1 else ""), (args[0] if args else None)
            fm = re.search(r"flags=([A-Z0-9_|x]+)", args[2] if len(args) > 2 else "")
            flags = fm.group(1) if fm else ""
        else:  # openat
            path_tok, dirfd = (args[1] if len(args) > 1 else ""), (args[0] if args else None)
            flags = args[2] if len(args) > 2 else ""
        p = decode_str(path_tok)
        if p is None:
            return
        if ev.ok and ev.ret_annotation and ev.ret_annotation.startswith("/"):
            ev.path = posixpath.normpath(ev.ret_annotation)
        else:
            ev.path = self._resolve(p, dirfd, node.cwd)
        ev.flags = flags
        if any(f in flags for f in WRITE_FLAGS):
            ev.access = "write"
        elif "O_DIRECTORY" in flags:
            ev.access = "dir"
        else:
            ev.access = "read"

    def _apply_exec(self, ev: SyscallEvent, node: ProcessNode) -> None:
        args = ev.args
        if ev.name == "execveat":
            path_tok, argv_tok, dirfd = (args[1] if len(args) > 1 else '""'), (args[2] if len(args) > 2 else "[]"), args[0] if args else None
        else:
            path_tok, argv_tok, dirfd = (args[0] if args else '""'), (args[1] if len(args) > 1 else "[]"), None
        filename = decode_str(path_tok) or ""
        argv = parse_string_array(argv_tok)
        ev.argv = argv
        if ev.name == "execveat" and filename == "" and dirfd is not None:
            # execveat(fd, "", ..., AT_EMPTY_PATH): fileless execution of an open fd (memfd, deleted file).
            _, ann = parse_fd(dirfd)
            ann = unescape_annotation(ann)
            ev.path = ann if ann else f"/proc/self/fd/{parse_fd(dirfd)[0]}"
        else:
            ev.path = self._resolve(filename, dirfd, node.cwd) if filename else None
        ev.access = "exec"
        comm = _basename(filename) or (_basename(argv[0]) if argv else "?")
        if comm == "busybox" and argv:
            comm = _basename(argv[0])  # applet name
        taint = self._would_taint(node, comm, argv)
        if ev.ok:
            if taint and not node.in_untrusted_code:
                node.in_untrusted_code = True
                node.taint_origin = node.pid
                node.origin_cwd = node.cwd
                node.origin_argv = list(argv)
            node.comm, node.argv, node.exe = comm, argv, ev.path or filename
            node.is_pkg_manager = not node.in_untrusted_code and (node.pid == self.root_pid or is_package_manager(comm, argv))
            ev.tainted = node.in_untrusted_code
        else:
            ev.tainted = taint

    # -- queries -----------------------------------------------------------
    def node_for(self, pid: int) -> ProcessNode | None:
        tg = self.tgid.get(pid)
        return self.nodes.get(tg) if tg is not None else None

    def lineage(self, pid: int, max_len: int = 6) -> list[ProcessNode]:
        chain: list[ProcessNode] = []
        node = self.node_for(pid)
        seen: set[int] = set()
        while node is not None and node.pid not in seen:
            seen.add(node.pid)
            chain.append(node)
            node = self.nodes.get(node.ppid) if node.ppid is not None else None
        chain.reverse()
        if len(chain) > max_len:
            chain = chain[:1] + chain[-(max_len - 1):]
        return chain

    def get_lineage_str(self, pid: int) -> str:
        chain = self.lineage(pid)
        parts = [f"{process_label(n)} ({n.pid})" for n in chain]
        if len(chain) >= 2 and chain[0].ppid is None:
            full = len(self.lineage(pid, max_len=10_000))
            if full > len(chain):
                parts.insert(1, "...")
        return " -> ".join(parts)

    @property
    def process_count(self) -> int:
        return len(self.nodes)


@dataclass
class TraceResult:
    events: list[SyscallEvent]
    tree: ProcessTree
    exits: dict[int, str]
    line_count: int
    unparsed: int
    incomplete: bool
    phase: str

    @property
    def root_pid(self) -> int | None:
        return self.tree.root_pid


def _finish(parser: TraceParser, phase: str, root_cwd: str) -> TraceResult:
    if phase not in {"install", "import"}:
        raise ValueError(f"unknown phase {phase!r}")
    tree = ProcessTree(phase, root_cwd, parser.clone_map)
    if parser.first_pid is not None:
        tree.ensure(parser.first_pid)
    for ev in parser.events:
        tree.apply(ev)
    return TraceResult(
        events=parser.events, tree=tree, exits=parser.exits, line_count=parser.line_count,
        unparsed=parser.unparsed, incomplete=parser.incomplete, phase=phase,
    )


def parse_trace(lines: Iterable[str], phase: str = "install", root_cwd: str = "/") -> TraceResult:
    """Parse strace output lines (with or without trailing newlines)."""
    parser = TraceParser()
    for line in lines:
        parser.feed(line if line.endswith("\n") else line + "\n")
    return _finish(parser, phase, root_cwd)


def parse_trace_file(path: str, phase: str = "install", root_cwd: str = "/") -> TraceResult:
    """Stream a trace log from disk."""
    parser = TraceParser()
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as fh:
        for line in fh:
            parser.feed(line)
    return _finish(parser, phase, root_cwd)
