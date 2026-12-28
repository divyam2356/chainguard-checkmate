"""Stage 1: canary honeypots, decoy secrets, and persistence baselines.

Every secret planted here contains a random per-run sentinel such as
`CCAGE_CANARY_9f4b1c2d3e4f5a6b`. Seeing a sentinel (raw, base64, hex or
URL-encoded) leave the sandbox proves exfiltration with no false positives.

Safety: existing files are never overwritten. A path that already exists is
still watched, but its content is left untouched.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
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
    encoding: str    # raw | url | hex | base64 | base64url
    data: bytes


def _aligned_base64(raw: bytes) -> list[bytes]:
    """Base64 fragments of `raw` that appear whatever its offset in a larger blob.

    For prefix length k (0..2) we drop the 4-char group mixed with unknown
    leading bytes and the trailing partial group.
    """
    out = []
    for k in range(3):
        data = b"\x00" * k + raw
        enc = base64.b64encode(data)
        first = 1 if k else 0
        full = len(data) // 3
        frag = enc[first * 4: full * 4]
        if len(frag) >= 16:
            out.append(frag)
    return out


def encodings(value: str) -> list[tuple[str, bytes]]:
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
    seen: set[bytes] = set()
    unique = []
    for enc, data in result:
        if data not in seen:
            seen.add(data)
            unique.append((enc, data))
    return unique


def build_needles(sentinels: dict[str, str]) -> list[Needle]:
    needles = []
    for label, value in sentinels.items():
        for enc, data in encodings(value):
            needles.append(Needle(label, enc, data))
    return needles


def find_needles(data: bytes, needles: list[Needle], case_insensitive: bool = False) -> list[Needle]:
    """Return needles present in `data`, at most one per label."""
    if not data:
        return []
    hay = data.lower() if case_insensitive else data
    hits: dict[str, Needle] = {}
    for nd in needles:
        if nd.label in hits:
            continue
        probe = nd.data.lower() if case_insensitive else nd.data
        if probe in hay:
            hits[nd.label] = nd
    return list(hits.values())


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
    (".git-credentials", "git", "Git credential store (GitHub PAT)"),
)
CANARY_DIRS: tuple[str, ...] = (".ssh", ".aws", ".kube", ".docker")

# Gated traps: npm/pip may legitimately open these, so they only count when
# opened by untrusted package code.
GATED_CANARIES: tuple[tuple[str, str, str], ...] = (
    (".npmrc", "npmrc", "npm auth token (~/.npmrc)"),
    (".pypirc", "pypirc", "PyPI upload credentials (~/.pypirc)"),
)

HOME_PERSISTENCE_TARGETS: tuple[str, ...] = (".bashrc", ".profile", ".bash_profile", ".zshrc", ".ssh/authorized_keys")
SYSTEM_PERSISTENCE_TARGETS: tuple[str, ...] = ("/etc/profile", "/etc/environment", "/etc/crontab", "/etc/hosts", "/etc/passwd")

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
    planted: list[str] = field(default_factory=list)
    skipped_existing: list[str] = field(default_factory=list)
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


def _join(home: str, rel: str) -> str:
    # Homes are POSIX paths in production; keep '/' joins so rules match traces.
    return home.rstrip("/\\") + "/" + rel


def _write_new(path: str, content: str, mode: int = 0o600) -> bool:
    """Create `path` with `content` unless it already exists."""
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    except FileExistsError:
        return False
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    return True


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
) -> CanaryContext:
    """Create decoys in `det_home` (and `extra_homes`) and return the context.

    `work_dir` receives the clean npmrc/pip.conf files for the package managers.
    """
    run_id = run_id or secrets.token_hex(4)
    homes = [det_home] + [h for h in (extra_homes or []) if h != det_home]
    ctx = CanaryContext(run_id=run_id, det_home=det_home, homes=homes)
    for home in homes:
        for rel, kind, desc in UNIVERSAL_CANARIES:
            path = _join(home, rel)
            label = f"file:~/{rel}" if home == det_home else f"file:{path}"
            sentinel = make_sentinel()
            ctx.canary_files[path] = f"{desc} ({'~/' + rel if home == det_home else path})"
            try:
                if _write_new(path, _render(kind, sentinel)):
                    ctx.planted.append(path)
                    ctx.sentinels[label] = sentinel
                else:
                    ctx.skipped_existing.append(path)
            except OSError:
                ctx.skipped_existing.append(path)
        for d in CANARY_DIRS:
            ctx.canary_dirs.append(_join(home, d))
        for rel, kind, desc in GATED_CANARIES:
            path = _join(home, rel)
            sentinel = make_sentinel()
            ctx.gated_files[path] = desc
            try:
                if _write_new(path, _render(kind, sentinel)):
                    ctx.planted.append(path)
                    ctx.sentinels[f"file:{path}"] = sentinel
                else:
                    ctx.skipped_existing.append(path)
            except OSError:
                ctx.skipped_existing.append(path)
        for rel in HOME_PERSISTENCE_TARGETS:
            path = _join(home, rel)
            try:
                _touch(path)
            except OSError:
                pass
            ctx.persistence_targets.append(path)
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
