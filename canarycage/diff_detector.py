"""Stage 0: find dependencies added or upgraded by this PR, with file:line.

Base commit resolution order:
  --base, CHAINGUARD_BASE_REVISION, GITHUB_BASE_SHA, HEAD^1 of a merge commit,
  merge-base with origin/main|origin/master|main|master, HEAD~1.
"""

from __future__ import annotations

import os
import posixpath
import subprocess
from dataclasses import dataclass, field
from typing import Literal

from . import manifests as mf
from .config import CONFIG_FILENAME, Config

SKIP_DIR_PARTS = frozenset({"node_modules", ".git", "site-packages", ".venv", "venv", "__pycache__", ".tox", ".nox", "bower_components"})


@dataclass(frozen=True)
class DependencyChange:
    ecosystem: Literal["npm", "pypi"]
    name: str
    specifier: str
    old_specifier: str | None
    manifest_path: str
    line_number: int
    is_local: bool
    resolved_install_target: str
    section: str = ""
    transitive: bool = False
    kind: str = "registry"

    @property
    def location(self) -> str:
        return f"{self.manifest_path}:{self.line_number}"

    @property
    def change_type(self) -> str:
        return "added" if self.old_specifier is None else "upgraded"


@dataclass
class BaseRef:
    sha: str | None
    how: str


@dataclass
class DetectionResult:
    changes: list[DependencyChange] = field(default_factory=list)
    notices: list[str] = field(default_factory=list)       # informational, printed as ::notice
    warnings: list[str] = field(default_factory=list)      # printed as ::warning
    truncated: list[DependencyChange] = field(default_factory=list)
    covered: list[DependencyChange] = field(default_factory=list)
    base: BaseRef | None = None
    manifests_changed: list[str] = field(default_factory=list)
    self_modified: bool = False
    config_modified: bool = False


# --------------------------------------------------------------------------
# git helpers
# --------------------------------------------------------------------------


def run_git(args: list[str], cwd: str, timeout: int = 30) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["git", "-c", "safe.directory=*", "-c", "core.quotepath=off", *args],
            cwd=cwd, capture_output=True, timeout=timeout,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return 127, ""
    return proc.returncode, proc.stdout.decode("utf-8", "surrogateescape")


def find_repo_root(start: str) -> str:
    rc, out = run_git(["rev-parse", "--show-toplevel"], start)
    if rc == 0 and out.strip():
        return os.path.normpath(out.strip())
    return os.path.abspath(start)


def _verify(repo: str, ref: str) -> str | None:
    rc, out = run_git(["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"], repo)
    return out.strip() if rc == 0 and out.strip() else None


def resolve_base(repo: str, explicit: str | None = None, env: dict[str, str] | None = None) -> BaseRef | None:
    env = os.environ if env is None else env
    if explicit:
        sha = _verify(repo, explicit)
        return BaseRef(sha, f"--base {explicit}") if sha else None
    for var in ("CHAINGUARD_BASE_REVISION", "GITHUB_BASE_SHA"):
        val = env.get(var, "").strip()
        if val:
            sha = _verify(repo, val)
            if sha:
                return BaseRef(sha, var)
    if _verify(repo, "HEAD^2"):
        sha = _verify(repo, "HEAD^1")
        if sha:
            return BaseRef(sha, "HEAD^1 (merge commit)")
    for ref in ("origin/main", "origin/master", "main", "master"):
        if _verify(repo, ref):
            rc, out = run_git(["merge-base", "HEAD", ref], repo)
            sha = out.strip()
            head = _verify(repo, "HEAD")
            if rc == 0 and sha and sha != head:
                return BaseRef(sha, f"merge-base with {ref}")
    sha = _verify(repo, "HEAD~1")
    if sha:
        return BaseRef(sha, "HEAD~1")
    return None


def changed_files(repo: str, base_sha: str) -> list[str] | None:
    """Files added/modified/renamed between base and the working tree."""
    rc, out = run_git(["diff", "--name-only", "-z", "--no-renames", "--diff-filter=AM", base_sha, "--"], repo)
    if rc != 0:
        return None
    return [p for p in out.split("\0") if p]


def all_files(repo: str) -> list[str]:
    rc, out = run_git(["ls-files", "-z"], repo)
    if rc == 0:
        return [p for p in out.split("\0") if p]
    files = []
    for root, dirs, names in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in SKIP_DIR_PARTS]
        for n in names:
            files.append(os.path.relpath(os.path.join(root, n), repo).replace(os.sep, "/"))
    return files


def git_show(repo: str, sha: str, path: str) -> str | None:
    rc, out = run_git(["show", f"{sha}:{path}"], repo)
    return out if rc == 0 else None


# --------------------------------------------------------------------------
# Manifest selection
# --------------------------------------------------------------------------


def manifest_type(path: str) -> str | None:
    parts = path.split("/")
    if any(p in SKIP_DIR_PARTS for p in parts[:-1]) or path.startswith(".chainguard/"):
        return None
    base = parts[-1]
    if base == "package.json":
        return "package.json"
    if base == "package-lock.json":
        return "package-lock.json"
    if base == "pyproject.toml":
        return "pyproject"
    lower = base.lower()
    if lower.endswith(".txt") and ("requirements" in lower or (len(parts) > 1 and parts[-2].lower() == "requirements")):
        return "requirements"
    return None


# --------------------------------------------------------------------------
# Detection
# --------------------------------------------------------------------------


class _Readers:
    def __init__(self, repo: str, base_sha: str | None):
        self.repo = repo
        self.base_sha = base_sha

    def head(self, rel: str) -> str | None:
        try:
            with open(os.path.join(self.repo, *rel.split("/")), "r", encoding="utf-8-sig", errors="replace") as fh:
                return fh.read()
        except OSError:
            return None

    def base(self, rel: str) -> str | None:
        if not self.base_sha:
            return None
        return git_show(self.repo, self.base_sha, rel)


def _npm_changes(rel: str, rd: _Readers, res: DetectionResult) -> list[DependencyChange]:
    try:
        head = mf.parse_package_json(rd.head(rel) or "{}")
    except ValueError as exc:
        res.warnings.append(f"{rel}: cannot parse ({exc}); skipped")
        return []
    try:
        base_text = rd.base(rel)
        base = mf.parse_package_json(base_text) if base_text else {}
    except ValueError:
        base = {}
    out = []
    manifest_dir = posixpath.dirname(rel)
    for name, dep in head.items():
        old = base.get(name)
        if old and old.spec == dep.spec:
            continue
        kind = mf.classify_npm_spec(dep.spec)
        if kind == "workspace":
            continue
        if kind == "git":
            res.notices.append(f"{rel}:{dep.line}: '{name}' uses a git dependency ({dep.spec}); git hosts are not in the "
                               "egress allowlist, so CanaryCage cannot detonate it.")
            continue
        is_local = kind == "local"
        if is_local:
            local = mf.npm_local_path(dep.spec)
            target = os.path.normpath(os.path.join(rd.repo, *manifest_dir.split("/"), local)) if manifest_dir else os.path.normpath(os.path.join(rd.repo, local))
        elif kind == "url":
            target = dep.spec
        else:
            target = f"{name}@{dep.spec or '*'}"
        out.append(DependencyChange("npm", name, dep.spec, old.spec if old else None, rel, dep.line, is_local, target,
                                    dep.section, False, kind))
    return out


def _lock_changes(rel: str, rd: _Readers, res: DetectionResult, direct: list[DependencyChange]) -> tuple[list[DependencyChange], list[DependencyChange]]:
    try:
        head = mf.parse_package_lock(rd.head(rel) or "{}")
    except ValueError as exc:
        res.warnings.append(f"{rel}: cannot parse ({exc}); skipped")
        return [], []
    try:
        base_text = rd.base(rel)
        base = mf.parse_package_lock(base_text) if base_text else {}
    except ValueError:
        base = {}
    lock_dir = posixpath.dirname(rel)
    direct_here = {c.name for c in direct if posixpath.dirname(c.manifest_path) == lock_dir}
    reachable = mf.lock_reachable(head, direct_here) if direct_here else set()
    seen: set[tuple[str, str]] = set()
    out, covered = [], []
    for key, e in head.items():
        if e.link or not e.version or (e.name, e.version) in seen:
            continue
        if e.resolved.startswith(("file:", "git", "link:")):
            continue
        old = base.get(key)
        if old and old.version == e.version:
            continue
        seen.add((e.name, e.version))
        change = DependencyChange("npm", e.name, e.version, old.version if old else None, rel, e.line, False,
                                  f"{e.name}@{e.version}", "lockfile", True, "registry")
        if e.name in direct_here:
            continue
        if e.name in reachable:
            covered.append(change)
        else:
            out.append(change)
    return out, covered


def _py_reqs(rel: str, mtype: str, reader, repo: str, res: DetectionResult | None) -> dict[str, mf.PyReq]:
    text = reader(rel)
    if text is None:
        return {}
    try:
        if mtype == "requirements":
            reqs, notes = mf.parse_requirements(rel, reader, repo)
        else:
            reqs, notes = mf.parse_pyproject(text, rel, repo)
    except (ValueError, mf.tomllib.TOMLDecodeError) as exc:
        if res is not None:
            res.warnings.append(f"{rel}: cannot parse ({exc}); skipped")
        return {}
    if res is not None:
        res.notices.extend(notes)
    out: dict[str, mf.PyReq] = {}
    for r in reqs:
        out.setdefault(r.key, r)
    return out


def _py_changes(rel: str, mtype: str, rd: _Readers, res: DetectionResult) -> list[DependencyChange]:
    head = _py_reqs(rel, mtype, rd.head, rd.repo, res)
    base = _py_reqs(rel, mtype, rd.base, rd.repo, None) if rd.base_sha else {}
    out = []
    for key, r in head.items():
        old = base.get(key)
        if old and old.spec == r.spec:
            continue
        if r.kind == "vcs":
            res.notices.append(f"{r.file}:{r.line}: '{r.name or r.raw}' is a VCS dependency; VCS hosts are not in the "
                               "egress allowlist, so CanaryCage cannot detonate it.")
            continue
        name = r.name or r.raw
        out.append(DependencyChange("pypi", name, r.spec, old.spec if old else None, r.file, r.line,
                                    r.kind == "local", r.install, "requirements" if mtype == "requirements" else "pyproject",
                                    False, r.kind))
    return out


def detect_changes(repo: str, cfg: Config, base_ref: str | None = None, scan_all: bool = False,
                   env: dict[str, str] | None = None) -> DetectionResult:
    res = DetectionResult()
    if scan_all:
        res.base = BaseRef(None, "--scan-all")
        files = all_files(repo)
    else:
        base = resolve_base(repo, base_ref, env)
        res.base = base
        if base is None or base.sha is None:
            res.warnings.append("Could not determine the PR base commit (no CHAINGUARD_BASE_REVISION, merge parent or "
                                "HEAD~1). Use --base <ref> or --scan-all.")
            return res
        files = changed_files(repo, base.sha)
        if files is None:
            res.warnings.append(f"git diff against {base.sha[:12]} failed; no dependencies scanned.")
            return res
        res.self_modified = any(f.startswith(".chainguard/") for f in files)
        res.config_modified = CONFIG_FILENAME in files
    rd = _Readers(repo, None if scan_all else res.base.sha)
    typed = [(f, manifest_type(f)) for f in sorted(files)]
    typed = [(f, t) for f, t in typed if t]
    res.manifests_changed = [f for f, _ in typed]

    direct: list[DependencyChange] = []
    for rel, mtype in typed:
        if mtype == "package.json":
            direct.extend(_npm_changes(rel, rd, res))
        elif mtype in {"requirements", "pyproject"}:
            direct.extend(_py_changes(rel, mtype, rd, res))
    transitive: list[DependencyChange] = []
    if cfg.scan_lockfiles:
        for rel, mtype in typed:
            if mtype == "package-lock.json":
                t, cov = _lock_changes(rel, rd, res, direct)
                transitive.extend(t)
                res.covered.extend(cov)

    # De-duplicate (same ecosystem/name/target) and apply ignore list.
    final: list[DependencyChange] = []
    seen: set[tuple[str, str, str]] = set()
    for c in direct + transitive:
        k = (c.ecosystem, c.name.lower(), c.resolved_install_target)
        if k in seen:
            continue
        seen.add(k)
        if cfg.is_ignored(c.ecosystem, c.name):
            res.notices.append(f"{c.location}: '{c.name}' is in ignore_packages; skipped.")
            continue
        final.append(c)
    if len(final) > cfg.max_packages_per_pr:
        res.truncated = final[cfg.max_packages_per_pr:]
        final = final[: cfg.max_packages_per_pr]
    res.changes = final
    return res
