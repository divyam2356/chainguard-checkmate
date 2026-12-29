"""Stage 1: canary honeypots, decoy secrets, and persistence baselines.

Every secret planted here contains a random per-run sentinel such as
`CCAGE_CANARY_9f4b1c2d3e4f5a6b`. Seeing a sentinel (raw, base64, hex or
URL-encoded) leave the sandbox proves exfiltration with no false positives.

Lifecycle: every run plants fresh sentinels. Decoys left by an earlier run
(same VM, same home) are replaced atomically, and `remove_decoys()` deletes
what was planted at teardown.

Safety: a real file is never overwritten. An existing file is replaced only
if it lives in the dedicated detonation home or already carries a CanaryCage
marker; otherwise it is still watched, but its content is left untouched.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import stat
import urllib.parse
from dataclasses import dataclass, field

SENTINEL_PREFIX = "CCAGE_CANARY_"
DETONATION_USER = "canarycage"
DETONATION_UID = 4242


def make_sentinel() -> str:
    return SENTINEL_PREFIX + secrets.token_hex(8)


# --------------------------------------------------------------------------
# Encodings / needles
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Needle:
    label: str       # e.g. "env:AWS_SECRET_ACCESS_KEY"
    encoding: str    # raw | url | hex | base64 | base64url | base32 | core-*
    data: bytes
    dns_only: bool = False   # short fragments are matched only against DNS query names


def _aligned(raw: bytes, block: int, chars: int, encode) -> list[bytes]:
    """Encoded fragments of `raw` that appear whatever its offset in a larger blob.

    Base64 packs 3 bytes into 4 characters and base32 packs 5 bytes into 8. For
    a prefix of k unknown bytes (0..block-1) the first output group mixes those
    bytes with `raw`, so it is dropped along with the trailing partial group.
    """
    out = []
    for k in range(block):
        data = b"\x00" * k + raw
        enc = encode(data).rstrip(b"=")
        first = 1 if k else 0
        frag = enc[first * chars: (len(data) // block) * chars]
        if len(frag) >= 16:
            out.append(frag)
    return out


def _aligned_base64(raw: bytes) -> list[bytes]:
    return _aligned(raw, 3, 4, base64.b64encode)


DNS_LABEL_MAX = 63
CORE_CHARS = 12  # 48 random bits: distinctive enough to match in DNS names without false positives


def encodings(value: str) -> list[tuple[str, bytes]]:
    """Every encoding of `value` CanaryCage looks for: raw, URL, hex, base64, base64url, base32."""
    raw = value.encode()
    result: list[tuple[str, bytes]] = [("raw", raw)]
    url = urllib.parse.quote(value, safe="").encode()
    if url != raw:
        result.append(("url", url))
    result.append(("hex", raw.hex().encode()))
    result.append(("hex", raw.hex().upper().encode()))
    for frag in _aligned_base64(raw):
        result.append(("base64", frag))
        urlsafe = frag.replace(b"+", b"-").replace(b"/", b"_")
        if urlsafe != frag:
            result.append(("base64url", urlsafe))
    for frag in _aligned(raw, 5, 8, base64.b32encode):
        result.append(("base32", frag))
        result.append(("base32", frag.lower()))
    seen: set[bytes] = set()
    unique = []
    for enc, data in result:
        if data not in seen:
            seen.add(data)
            unique.append((enc, data))
    return unique


def core_fragments(value: str) -> list[tuple[str, bytes]]:
    """Short DNS-only fragments of a sentinel's random part.

    A stolen token is usually longer than the sentinel (e.g. `npm_` + sentinel),
    so its hex form exceeds one 63-byte DNS label and malware often truncates it.
    The first CORE_CHARS random characters (raw and hex) still identify it.
    """
    if not value.startswith(SENTINEL_PREFIX):
        return []
    core = value[len(SENTINEL_PREFIX):][:CORE_CHARS].encode()
    return [("core", core), ("core-hex", core.hex().encode())]


def build_needles(sentinels: dict[str, str]) -> list[Needle]:
    needles = []
    for label, value in sentinels.items():
        for enc, data in encodings(value):
            needles.append(Needle(label, enc, data))
        for enc, data in core_fragments(value):
            needles.append(Needle(label, enc, data, dns_only=True))
    return needles


def find_needles(data: bytes, needles: list[Needle], case_insensitive: bool = False, dns: bool = False) -> list[Needle]:
    """Return needles present in `data`, at most one per label (full encodings preferred)."""
    if not data:
        return []
    hay = data.lower() if case_insensitive else data
    hits: dict[str, Needle] = {}
    for nd in sorted(needles, key=lambda n: n.dns_only):
        if nd.label in hits or (nd.dns_only and not dns):
            continue
        probe = nd.data.lower() if case_insensitive else nd.data
        if probe in hay:
            hits[nd.label] = nd
    return list(hits.values())


def dns_name_hits(qname: str, needles: list[Needle]) -> list[Needle]:
    """Match a DNS query name with its dots removed, so labels split across `.` still match."""
    flat = qname.replace(".", "").encode("ascii", "replace")
    return find_needles(flat, needles, case_insensitive=True, dns=True)


# --------------------------------------------------------------------------
# Decoy file formats
# --------------------------------------------------------------------------


def _wrap(text: str, width: int = 64) -> str:
    return "\n".join(text[i:i + width] for i in range(0, len(text), width))


def _fake_openssh_key(sentinel: str, key_type: str) -> str:
    # 48 bytes of header (one 64-char base64 line), then the sentinel aligned
    # at a 3-byte boundary so its base64 form sits intact on line 2.
    header = (b"openssh-key-v1\x00" + b"\x00\x00\x00\x04none" * 2 + key_type.encode())[:48].ljust(48, b"\x00")
    body = header + sentinel.encode().ljust(48, b"=") + secrets.token_bytes(240)
    blob = base64.b64encode(body).decode()
    return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{_wrap(blob, 64)}\n-----END OPENSSH PRIVATE KEY-----\n"


def _render(kind: str, s: str) -> str:
    if kind == "id_rsa":
        return _fake_openssh_key(s, "ssh-rsa")
    if kind == "id_ed25519":
        return _fake_openssh_key(s, "ssh-ed25519")
    if kind == "aws":
        return (
            "[default]\n"
            "aws_access_key_id = AKIAIOSFODNN7CANARYF\n"
            f"aws_secret_access_key = {s}\n"
            "region = us-east-1\n"
        )
    if kind == "kube":
        return (
            "apiVersion: v1\nkind: Config\ncurrent-context: prod\n"
            "clusters:\n- cluster:\n    server: https://k8s.prod.internal:6443\n  name: prod\n"
            "contexts:\n- context:\n    cluster: prod\n    user: deployer\n  name: prod\n"
            f"users:\n- name: deployer\n  user:\n    token: {s}\n"
        )
    if kind == "docker":
        auth = base64.b64encode(f"canary:{s}".encode()).decode()
        return json.dumps({"auths": {"https://index.docker.io/v1/": {"auth": auth}}}, indent=2) + "\n"
    if kind == "pgpass":
        return f"prod-db.internal:5432:app:admin:{s}\n"
    if kind == "git":
        return f"https://canary:ghp_{s}@github.com\n"
    if kind == "npmrc":
        return f"//registry.npmjs.org/:_authToken=npm_{s}\n"
    if kind == "pypirc":
        return f"[distutils]\nindex-servers = pypi\n\n[pypi]\nusername = __token__\npassword = pypi-{s}\n"
    raise ValueError(kind)


# (relative path, renderer kind, description). Universal traps: no package
# manager ever opens these, so any access from any process is a finding.
UNIVERSAL_CANARIES: tuple[tuple[str, str, str], ...] = (
    (".ssh/id_rsa", "id_rsa", "SSH private key"),
    (".ssh/id_ed25519", "id_ed25519", "SSH Ed25519 private key"),
    (".aws/credentials", "aws", "AWS credentials file"),
    (".kube/config", "kube", "Kubernetes bearer token"),
    (".docker/config.json", "docker", "Docker registry credentials"),
    (".pgpass", "pgpass", "PostgreSQL password file"),
)
CANARY_DIRS: tuple[str, ...] = (".ssh", ".aws", ".kube", ".docker")

# Gated developer-token traps: npm, pip and git may legitimately open these, so
# they only count when opened by untrusted package code (in_untrusted_code).
GATED_CANARIES: tuple[tuple[str, str, str], ...] = (
    (".npmrc", "npmrc", "npm auth token (~/.npmrc)"),
    (".pypirc", "pypirc", "PyPI upload credentials (~/.pypirc)"),
    (".git-credentials", "git", "Git credential store with a GitHub PAT (~/.git-credentials)"),
)

HOME_PERSISTENCE_TARGETS: tuple[str, ...] = (".bashrc", ".profile", ".bash_profile", ".zshrc", ".ssh/authorized_keys")
SYSTEM_PERSISTENCE_TARGETS: tuple[str, ...] = ("/etc/profile", "/etc/environment", "/etc/crontab", "/etc/hosts", "/etc/passwd")

# AI coding agent / IDE / CI persistence locations, watched with before/after snapshots.
AGENT_HOME_DIRS: tuple[str, ...] = (".claude", ".cursor", ".codex", ".gemini", ".vscode")
AGENT_HOME_FILES: tuple[str, ...] = (".claude.json", ".mcp.json")
REPO_WATCH_DIRS: tuple[str, ...] = (".claude", ".cursor", ".vscode", ".git/hooks", ".github/workflows")
REPO_WATCH_FILES: tuple[str, ...] = (".mcp.json", ".git/config")
MAX_WATCH_FILES = 2000

ENV_CANARIES: tuple[tuple[str, str, str], ...] = (
    # (variable, prefix, suffix) around the sentinel
    ("AWS_SECRET_ACCESS_KEY", "", ""),
    ("GITHUB_TOKEN", "ghp_", ""),
    ("OPENAI_API_KEY", "sk-proj-", ""),
    ("NPM_TOKEN", "npm_", ""),
    ("DATABASE_URL", "postgres://admin:", "@prod-db.internal:5432/app"),
)


# --------------------------------------------------------------------------
# Baselines
# --------------------------------------------------------------------------


@dataclass
class Baseline:
    path: str
    exists: bool
    sha256: str | None
    content: bytes | None
    mode: int | None
    mtime: float | None


def snapshot(paths) -> dict[str, Baseline]:
    out = {}
    for p in paths:
        p = str(p)
        try:
            st = os.stat(p)
            if not stat.S_ISREG(st.st_mode):
                continue
            with open(p, "rb") as fh:
                data = fh.read(4 * 1024 * 1024)
            out[p] = Baseline(p, True, hashlib.sha256(data).hexdigest(), data, stat.S_IMODE(st.st_mode), st.st_mtime)
        except FileNotFoundError:
            out[p] = Baseline(p, False, None, None, None, None)
        except OSError:
            continue
    return out


def compare(baselines: dict[str, Baseline]) -> list[tuple[str, str]]:
    """Return (path, description) for every baseline file that changed."""
    changes = []
    current = snapshot(baselines.keys())
    for path, before in baselines.items():
        after = current.get(path)
        if after is None:
            continue
        if before.exists and not after.exists:
            changes.append((path, "file was deleted"))
        elif not before.exists and after.exists:
            changes.append((path, f"file was created (sha256 {after.sha256[:12]})"))
        elif before.exists and after.sha256 != before.sha256:
            changes.append((path, f"content changed (sha256 {before.sha256[:12]} -> {after.sha256[:12]})"))
        elif before.exists and after.mode != before.mode:
            changes.append((path, f"permissions changed ({oct(before.mode or 0)} -> {oct(after.mode or 0)})"))
    return changes


def list_watched(watch: list[tuple[str, str | None]], limit: int = MAX_WATCH_FILES) -> list[str]:
    """Regular files under each watched directory.

    An entry `(dir, ".pth")` lists only matching files directly in `dir`;
    `(dir, None)` lists every file below it. Symlinks are never followed.
    """
    files: list[str] = []
    for d, suffix in watch:
        if len(files) >= limit or not os.path.isdir(d) or os.path.islink(d):
            continue
        if suffix:
            try:
                names = sorted(os.listdir(d))
            except OSError:
                continue
            files.extend(_join(d, n) for n in names if n.endswith(suffix) and os.path.isfile(_join(d, n)))
            continue
        for root, dirs, names in os.walk(d):
            dirs[:] = sorted(x for x in dirs if not os.path.islink(os.path.join(root, x)))
            rel_root = root.replace("\\", "/")
            for n in sorted(names):
                p = rel_root.rstrip("/") + "/" + n
                if os.path.isfile(p) and not os.path.islink(p):
                    files.append(p)
            if len(files) >= limit:
                break
    return files[:limit]


def restore(baselines: dict[str, Baseline], paths) -> None:
    """Put changed baseline files back so the next package starts clean."""
    for p in paths:
        b = baselines.get(p)
        if b is None:
            continue
        try:
            if not b.exists:
                if os.path.lexists(p):
                    os.remove(p)
                continue
            with open(p, "wb") as fh:
                fh.write(b.content or b"")
            if b.mode is not None:
                os.chmod(p, b.mode)
        except OSError:
            pass


# --------------------------------------------------------------------------
# Detonation user
# --------------------------------------------------------------------------


def ensure_detonation_user(
    name: str = DETONATION_USER,
    home: str = "/home/canarycage",
    passwd_path: str = "/etc/passwd",
    group_path: str = "/etc/group",
    preferred_uid: int = DETONATION_UID,
) -> tuple[int, int]:
    """Create an unprivileged account by appending to passwd/group files.

    Returns (uid, gid). Raises OSError if the files cannot be written.
    """
    with open(passwd_path, "r", encoding="utf-8") as fh:
        passwd_lines = fh.read().splitlines()
    used_uids = set()
    for line in passwd_lines:
        parts = line.split(":")
        if len(parts) >= 4:
            if parts[0] == name:
                return int(parts[2]), int(parts[3])
            if parts[2].isdigit():
                used_uids.add(int(parts[2]))
    try:
        with open(group_path, "r", encoding="utf-8") as fh:
            group_lines = fh.read().splitlines()
    except FileNotFoundError:
        group_lines = []
    used_gids = {int(p[2]) for p in (l.split(":") for l in group_lines) if len(p) >= 3 and p[2].isdigit()}
    uid = preferred_uid
    while uid in used_uids or uid in used_gids:
        uid += 1
    _append_line(group_path, f"{name}:x:{uid}:")
    _append_line(passwd_path, f"{name}:x:{uid}:{uid}:CanaryCage detonation user:{home}:/bin/sh")
    return uid, uid


def _append_line(path: str, line: str) -> None:
    needs_newline = False
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            if fh.tell() > 0:
                fh.seek(-1, os.SEEK_END)
                needs_newline = fh.read(1) != b"\n"
    except FileNotFoundError:
        pass
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(("\n" if needs_newline else "") + line + "\n")


def chown_tree(path: str, uid: int, gid: int) -> None:
    if not hasattr(os, "chown"):
        return
    for root, dirs, files in os.walk(path):
        for n in dirs + files:
            try:
                os.lchown(os.path.join(root, n), uid, gid)
            except OSError:
                pass
    try:
        os.chown(path, uid, gid)
    except OSError:
        pass


# --------------------------------------------------------------------------
# Context
# --------------------------------------------------------------------------


@dataclass
class CanaryContext:
    run_id: str
    det_home: str
    homes: list[str]
    canary_files: dict[str, str] = field(default_factory=dict)   # abs path -> description
    canary_dirs: list[str] = field(default_factory=list)
    gated_files: dict[str, str] = field(default_factory=dict)
    sentinels: dict[str, str] = field(default_factory=dict)      # label -> value
    needles: list[Needle] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    persistence_targets: list[str] = field(default_factory=list)
    baselines: dict[str, Baseline] = field(default_factory=dict)
    watch_dirs: list[tuple[str, str | None]] = field(default_factory=list)
    dir_baselines: dict[str, Baseline] = field(default_factory=dict)
    planted: list[str] = field(default_factory=list)
    skipped_existing: list[str] = field(default_factory=list)
    refreshed: list[str] = field(default_factory=list)       # stale decoys from an earlier run, overwritten
    created_files: list[str] = field(default_factory=list)   # empty rc files touched into existence
    created_dirs: list[str] = field(default_factory=list)
    dedicated_home: bool = False
    clean_npmrc: str = ""
    clean_pipconf: str = ""
    uid: int | None = None
    gid: int | None = None
    user: str | None = None

    def describe(self, path: str) -> str | None:
        if path in self.canary_files:
            return self.canary_files[path]
        if path in self.gated_files:
            return self.gated_files[path]
        for d in self.canary_dirs:
            if path == d or path.startswith(d + "/"):
                return f"file in canary directory {d}"
        return None

    def label_description(self, label: str) -> str:
        kind, _, what = label.partition(":")
        if kind == "env":
            return f"canary environment secret ({what})"
        return f"canary file secret ({what})"

    def refresh_baselines(self) -> None:
        self.baselines = snapshot(self.persistence_targets)
        self.dir_baselines = snapshot(list_watched(self.watch_dirs))

    def integrity_changes(self) -> list[tuple[str, str]]:
        """Persistence files and watched agent/IDE/hook/.pth locations that changed since the baseline."""
        changes = compare(self.baselines) + compare(self.dir_baselines)
        for path in list_watched(self.watch_dirs):
            if path in self.dir_baselines or path in self.baselines:
                continue
            snap = snapshot([path]).get(path)
            digest = snap.sha256[:12] if snap and snap.sha256 else "?"
            changes.append((path, f"file was created (sha256 {digest})"))
        return changes

    def remove_decoys(self) -> list[str]:
        """Teardown: delete everything CanaryCage planted, so back-to-back runs never share state.

        The dedicated detonation home is removed entirely (including any
        `.claude/` or `.vscode/` artifacts a package left there). In other homes
        only planted decoys, rc files we created that are still empty, and canary
        dirs we created that are now empty are removed. Real files are untouched.
        """
        removed: list[str] = []
        home = self.det_home
        if self.dedicated_home and os.path.isdir(home) and _safe_to_wipe(home):
            shutil.rmtree(home, ignore_errors=True)
            removed.append(home)
        in_wiped = lambda p: bool(removed) and p.startswith(home.rstrip("/\\") + "/")  # noqa: E731
        for p in self.planted:
            if in_wiped(p) or not os.path.lexists(p):
                continue
            if os.path.islink(p) or is_canarycage_file(p):
                try:
                    os.remove(p)
                    removed.append(p)
                except OSError:
                    pass
        for p in self.created_files:
            try:
                if not in_wiped(p) and os.path.isfile(p) and not os.path.islink(p) and os.path.getsize(p) == 0:
                    os.remove(p)
                    removed.append(p)
            except OSError:
                pass
        for d in sorted(self.created_dirs, key=len, reverse=True):
            if in_wiped(d):
                continue
            try:
                os.rmdir(d)  # only succeeds if empty
                removed.append(d)
            except OSError:
                pass
        return removed

    def restore_changes(self, changes: list[tuple[str, str]]) -> None:
        """Undo changes so the next package starts from the same baseline."""
        paths = [p for p, _ in changes]
        restore(self.baselines, [p for p in paths if p in self.baselines])
        restore(self.dir_baselines, [p for p in paths if p in self.dir_baselines])
        for p in paths:
            if p not in self.baselines and p not in self.dir_baselines:
                try:
                    if os.path.isfile(p) and not os.path.islink(p):
                        os.remove(p)
                except OSError:
                    pass


def _join(home: str, rel: str) -> str:
    # Homes are POSIX paths in production; keep '/' joins so rules match traces.
    return home.rstrip("/\\") + "/" + rel


MARKERS: tuple[bytes, ...] = (SENTINEL_PREFIX.encode(), b"# CanaryCage")
MARKER_SCAN_BYTES = 64 * 1024


def _b64_marker_fragments(marker: bytes) -> tuple[bytes, ...]:
    """Base64 of the sentinel prefix at all three byte alignments.

    SSH keys and Docker `auth` blobs hold the sentinel only in base64, so a raw
    scan alone would not recognise them as CanaryCage decoys.
    """
    frags = []
    for k in range(3):
        data = b"\x00" * k + marker
        enc = base64.b64encode(data)
        frag = enc[(4 if k else 0):(len(data) // 3) * 4]
        if len(frag) >= 8:
            frags.append(frag)
    return tuple(frags)


B64_MARKERS = _b64_marker_fragments(SENTINEL_PREFIX.encode())


def is_canarycage_file(path: str) -> bool:
    """True if `path` is a regular file holding a CanaryCage sentinel or marker (raw or base64)."""
    try:
        if os.path.islink(path) or not os.path.isfile(path):
            return False
        with open(path, "rb") as fh:
            head = fh.read(MARKER_SCAN_BYTES)
    except OSError:
        return False
    if any(m in head for m in MARKERS):
        return True
    flat = head.replace(b"\r", b"").replace(b"\n", b"")  # PEM bodies wrap base64 at 64 columns
    return any(m in flat for m in B64_MARKERS)


def _make_parent(path: str, owned: bool) -> None:
    parent = os.path.dirname(path)
    if owned and os.path.islink(parent):
        os.unlink(parent)  # a previous package swapped ~/.ssh for a symlink; never write through it
    os.makedirs(parent, mode=0o700, exist_ok=True)


def _write_decoy(path: str, content: str, owned: bool, mode: int = 0o600) -> str:
    """Plant one decoy file and return "created", "refreshed" or "kept".

    An existing file is replaced only if CanaryCage owns it: it lives in the
    dedicated detonation home (`owned`) or already carries a CanaryCage marker
    (a stale decoy from an earlier run). Real files are never touched. The new
    content goes to a temp file that `os.replace`s the old one, so a read-only
    decoy or a symlink planted by a previous package is replaced, not followed.
    """
    exists = os.path.lexists(path)
    if exists and not (owned or is_canarycage_file(path)):
        return "kept"
    _make_parent(path, owned or exists)
    tmp = f"{path}.ccage-{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        try:
            os.replace(tmp, path)
        except PermissionError:
            # Read-only target (e.g. 0o400 on Windows, where replace honours the flag) or a dir.
            if os.path.isdir(path) and not os.path.islink(path):
                raise
            os.chmod(path, stat.S_IWUSR | stat.S_IRUSR)
            os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    try:
        os.chmod(path, mode)
    except OSError:
        pass
    return "refreshed" if exists else "created"


def _safe_to_wipe(path: str) -> bool:
    """Refuse to recursively delete `/`, `/root`, `/home` or the invoking user's own home."""
    real = os.path.realpath(path)
    protected = {os.path.realpath(p) for p in ("/", "/root", "/home", os.path.expanduser("~"))}
    return real not in protected and real.count(os.sep) >= 2 and not os.path.islink(path)


def _reset_dedicated_home(home: str) -> None:
    """Start a dedicated detonation home from a clean slate (no state from an earlier run)."""
    if os.path.isdir(home) and _safe_to_wipe(home):
        shutil.rmtree(home, ignore_errors=True)
    os.makedirs(home, mode=0o700, exist_ok=True)


def _touch(path: str) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
    except FileExistsError:
        pass


def plant_canaries(
    det_home: str,
    work_dir: str,
    extra_homes: list[str] | None = None,
    watch_system: bool = False,
    run_id: str | None = None,
    repo_root: str | None = None,
    site_dirs: list[str] | None = None,
    dedicated_home: bool = False,
) -> CanaryContext:
    """Create decoys in `det_home` (and `extra_homes`) and return the context.

    `work_dir` receives the clean npmrc/pip.conf files for the package managers.
    `repo_root` and `site_dirs` (Python site-packages) add read-only watches for
    agent/IDE configs, git hooks, CI workflows and `.pth` startup hooks.

    Every run plants fresh sentinels: decoys left by an earlier run (same home,
    same VM) are overwritten. `dedicated_home=True` marks `det_home` as
    CanaryCage's own (the sandbox user's home or a scratch dir), so any file there
    is ours to replace and the whole home is removed by `remove_decoys()`.
    Elsewhere, only files carrying a CanaryCage marker are replaced.
    """
    run_id = run_id or secrets.token_hex(4)
    homes = [det_home] + [h for h in (extra_homes or []) if h != det_home]
    ctx = CanaryContext(run_id=run_id, det_home=det_home, homes=homes, dedicated_home=dedicated_home)
    if dedicated_home:
        _reset_dedicated_home(det_home)

    def plant(path: str, content: str, owned: bool) -> bool:
        try:
            status = _write_decoy(path, content, owned)
        except OSError:
            status = "failed"
        if status in {"created", "refreshed"}:
            ctx.planted.append(path)
            if status == "refreshed":
                ctx.refreshed.append(path)
            return True
        ctx.skipped_existing.append(path)
        return False

    for home in homes:
        owned = dedicated_home and home == det_home
        for d in CANARY_DIRS:
            if not os.path.lexists(_join(home, d)):
                ctx.created_dirs.append(_join(home, d))
        for rel, kind, desc in UNIVERSAL_CANARIES:
            path = _join(home, rel)
            label = f"file:~/{rel}" if home == det_home else f"file:{path}"
            sentinel = make_sentinel()
            ctx.canary_files[path] = f"{desc} ({'~/' + rel if home == det_home else path})"
            if plant(path, _render(kind, sentinel), owned):
                ctx.sentinels[label] = sentinel
        for d in CANARY_DIRS:
            ctx.canary_dirs.append(_join(home, d))
        for rel, kind, desc in GATED_CANARIES:
            path = _join(home, rel)
            label = f"file:~/{rel}" if home == det_home else f"file:{path}"
            sentinel = make_sentinel()
            ctx.gated_files[path] = desc if home == det_home else f"{desc.split(' (')[0]} ({path})"
            if plant(path, _render(kind, sentinel), owned):
                ctx.sentinels[label] = sentinel
        for rel in HOME_PERSISTENCE_TARGETS:
            path = _join(home, rel)
            try:
                if not os.path.lexists(path):
                    ctx.created_files.append(path)
                _touch(path)
            except OSError:
                pass
            ctx.persistence_targets.append(path)
        ctx.watch_dirs.extend((_join(home, d), None) for d in AGENT_HOME_DIRS)
        ctx.persistence_targets.extend(_join(home, f) for f in AGENT_HOME_FILES)
    if repo_root:
        root = repo_root.replace("\\", "/")
        ctx.watch_dirs.extend((_join(root, d), None) for d in REPO_WATCH_DIRS)
        ctx.persistence_targets.extend(_join(root, f) for f in REPO_WATCH_FILES)
    for sd in site_dirs or []:
        ctx.watch_dirs.append((sd.replace("\\", "/"), ".pth"))
    if watch_system:
        ctx.persistence_targets.extend(SYSTEM_PERSISTENCE_TARGETS)

    for var, prefix, suffix in ENV_CANARIES:
        sentinel = make_sentinel()
        ctx.sentinels[f"env:{var}"] = sentinel
        ctx.env[var] = f"{prefix}{sentinel}{suffix}"
    ctx.env["AWS_ACCESS_KEY_ID"] = "AKIAIOSFODNN7CANARYX"
    ctx.needles = build_needles(ctx.sentinels)

    os.makedirs(work_dir, exist_ok=True)
    ctx.clean_npmrc = os.path.join(work_dir, "canarycage-clean.npmrc")
    ctx.clean_pipconf = os.path.join(work_dir, "canarycage-clean.pip.conf")
    for p in (ctx.clean_npmrc, ctx.clean_pipconf):
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("")
        try:
            os.chmod(p, 0o644)
        except OSError:
            pass
    ctx.refresh_baselines()
    return ctx
