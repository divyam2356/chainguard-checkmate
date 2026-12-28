"""Manifest and lockfile parsers with exact 1-indexed line numbers.

Supports package.json, package-lock.json (v1-v3), requirements*.txt (with -r
includes), and pyproject.toml (PEP 621, PEP 735 dependency groups, Poetry).
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import tomllib
from dataclasses import dataclass, field
from typing import Callable

Reader = Callable[[str], "str | None"]  # repo-relative POSIX path -> text or None


def normalize_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _strip_bom(text: str) -> str:
    return text[1:] if text.startswith("\ufeff") else text


# --------------------------------------------------------------------------
# JSON key line scanner
# --------------------------------------------------------------------------


def json_key_lines(text: str, max_depth: int = 3) -> dict[tuple[str, ...], int]:
    """Map object-key paths to the 1-indexed line where the key appears.

    Keys nested inside arrays are skipped. Duplicate keys keep the last line,
    matching `json.loads` semantics.
    """
    res: dict[tuple[str, ...], int] = {}
    stack: list[list] = []  # [kind, key, expecting_key]
    i, n, line = 0, len(text), 1
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            raw = text[i:j + 1]
            top = stack[-1] if stack else None
            if top is not None and top[0] == "obj" and top[2]:
                try:
                    key = json.loads(raw)
                except ValueError:
                    key = raw.strip('"')
                top[1], top[2] = key, False
                if len(stack) <= max_depth and all(f[0] == "obj" for f in stack):
                    res[tuple(f[1] for f in stack)] = line
            i = j + 1
            continue
        elif c == "{":
            stack.append(["obj", None, True])
        elif c == "[":
            stack.append(["arr", None, False])
        elif c in "}]":
            if stack:
                stack.pop()
        elif c == ",":
            if stack and stack[-1][0] == "obj":
                stack[-1][2] = True
        i += 1
    return res


# --------------------------------------------------------------------------
# npm
# --------------------------------------------------------------------------

NPM_SECTIONS = ("dependencies", "optionalDependencies", "devDependencies", "peerDependencies")


@dataclass
class NpmDep:
    name: str
    spec: str
    section: str
    line: int


def parse_package_json(text: str) -> dict[str, NpmDep]:
    """Return name -> NpmDep. A name in several sections keeps the first by precedence."""
    text = _strip_bom(text)
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("package.json top level is not an object")
    lines = json_key_lines(text, 2)
    out: dict[str, NpmDep] = {}
    for section in NPM_SECTIONS:
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if name in out or not isinstance(spec, str):
                continue
            line = lines.get((section, name)) or lines.get((section,), 1)
            out[name] = NpmDep(name, spec.strip(), section, line)
    return out


_GIT_SHORTHAND_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(#.*)?$")


def classify_npm_spec(spec: str) -> str:
    """local | workspace | git | url | registry"""
    s = spec.strip()
    if s.startswith(("file:", "link:")) or s.startswith(("./", "../", "/", "~/")) or s in {".", ".."}:
        return "local"
    if s.startswith("workspace:"):
        return "workspace"
    if s.startswith(("git+", "git:", "github:", "gitlab:", "bitbucket:", "gist:")) or _GIT_SHORTHAND_RE.match(s):
        return "git"
    if s.startswith(("http://", "https://")):
        return "url"
    return "registry"


def npm_local_path(spec: str) -> str:
    s = spec.strip()
    for prefix in ("file:", "link:"):
        if s.startswith(prefix):
            s = s[len(prefix):]
    if s.startswith("//"):
        s = s[1:]
    return s


@dataclass
class LockEntry:
    key: str
    name: str
    version: str
    line: int
    resolved: str = ""
    link: bool = False
    deps: set[str] = field(default_factory=set)


def parse_package_lock(text: str) -> dict[str, LockEntry]:
    """Return install-path key (node_modules/...) -> LockEntry."""
    text = _strip_bom(text)
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("package-lock.json top level is not an object")
    out: dict[str, LockEntry] = {}
    packages = data.get("packages")
    if isinstance(packages, dict):
        lines = json_key_lines(text, 2)
        for key, entry in packages.items():
            if not key or "node_modules/" not in key or not isinstance(entry, dict):
                continue
            name = entry.get("name") if isinstance(entry.get("name"), str) else key.rsplit("node_modules/", 1)[1]
            deps: set[str] = set()
            for sec in ("dependencies", "optionalDependencies", "peerDependencies"):
                if isinstance(entry.get(sec), dict):
                    deps |= set(entry[sec])
            out[key] = LockEntry(key, name, str(entry.get("version", "")), lines.get(("packages", key), 1),
                                 str(entry.get("resolved", "")), bool(entry.get("link")), deps)
        return out
    # lockfileVersion 1: nested "dependencies"
    lines = json_key_lines(text, 40)

    def walk(deps: dict, prefix: str, path: tuple[str, ...]) -> None:
        for name, entry in deps.items():
            if not isinstance(entry, dict):
                continue
            key = f"{prefix}node_modules/{name}"
            kpath = path + ("dependencies", name)
            req = entry.get("requires") if isinstance(entry.get("requires"), dict) else {}
            out[key] = LockEntry(key, name, str(entry.get("version", "")), lines.get(kpath, 1),
                                 str(entry.get("resolved", "")), False, set(req))
            if isinstance(entry.get("dependencies"), dict):
                walk(entry["dependencies"], key + "/", kpath)

    if isinstance(data.get("dependencies"), dict):
        walk(data["dependencies"], "", ())
    return out


def lock_reachable(entries: dict[str, LockEntry], roots: set[str]) -> set[str]:
    """Names reachable from `roots` through the lockfile dependency graph (by name)."""
    graph: dict[str, set[str]] = {}
    for e in entries.values():
        graph.setdefault(e.name, set()).update(e.deps)
    seen: set[str] = set()
    todo = list(roots)
    while todo:
        n = todo.pop()
        if n in seen:
            continue
        seen.add(n)
        todo.extend(graph.get(n, ()))
    return seen


# --------------------------------------------------------------------------
# Python requirements
# --------------------------------------------------------------------------


@dataclass
class PyReq:
    name: str | None
    key: str
    spec: str
    install: str
    file: str
    line: int
    kind: str            # registry | local | url | vcs
    local_path: str | None = None
    editable: bool = False
    raw: str = ""


_REQ_RE = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*(.*)$", re.S)
_COMMENT_RE = re.compile(r"(^|\s)#.*$")
_PER_REQ_OPT_RE = re.compile(r"\s--?(?:hash|global-option|install-option|config-settings|config_settings)\b.*$")
_ARCHIVE_EXT = (".whl", ".tar.gz", ".tgz", ".zip", ".tar.bz2", ".tar.xz")


def _normalize_spec(spec: str) -> str:
    parts = [p.strip().replace(" ", "") for p in spec.split(",") if p.strip()]
    return ",".join(sorted(parts))


def parse_pep508(text: str) -> tuple[str, str, str, str | None, str] | None:
    """Return (name, extras, specifier, url, marker) or None."""
    m = _REQ_RE.match(text)
    if not m:
        return None
    name, extras, rest = m.group(1), (m.group(2) or ""), m.group(3).strip()
    url = None
    marker = ""
    if rest.startswith("@"):
        rest = rest[1:].strip()
        um = re.match(r"^(\S+)(?:\s+;\s*(.*))?$", rest)
        if not um:
            return None
        url, marker = um.group(1), (um.group(2) or "")
        return name, extras.replace(" ", ""), "", url, marker
    if ";" in rest:
        rest, marker = rest.split(";", 1)
    spec = rest.strip()
    if spec.startswith("(") and spec.endswith(")"):
        spec = spec[1:-1]
    if spec and not re.match(r"^(===|==|!=|~=|<=|>=|<|>)", spec):
        return None
    return name, extras.replace(" ", ""), spec, None, marker.strip()


def infer_local_name(abs_path: str) -> str | None:
    """Project name of a local wheel/sdist/directory, best effort."""
    base = os.path.basename(abs_path.rstrip("/\\"))
    if base.endswith(".whl"):
        return normalize_pypi(base.split("-")[0])
    for ext in _ARCHIVE_EXT[1:]:
        if base.endswith(ext):
            stem = base[: -len(ext)]
            return normalize_pypi(stem.rsplit("-", 1)[0] if "-" in stem else stem)
    if os.path.isdir(abs_path):
        pp = os.path.join(abs_path, "pyproject.toml")
        try:
            with open(pp, "rb") as fh:
                data = tomllib.load(fh)
            name = data.get("project", {}).get("name") or data.get("tool", {}).get("poetry", {}).get("name")
            if isinstance(name, str):
                return normalize_pypi(name)
        except (OSError, tomllib.TOMLDecodeError):
            pass
        for fname, rx in (("setup.cfg", r"^\s*name\s*=\s*(\S+)"), ("setup.py", r"""name\s*=\s*['"]([^'"]+)['"]""")):
            try:
                with open(os.path.join(abs_path, fname), encoding="utf-8", errors="replace") as fh:
                    m = re.search(rx, fh.read(), re.M)
                if m:
                    return normalize_pypi(m.group(1))
            except OSError:
                pass
    return normalize_pypi(base) if base and not base.startswith(".") else None


def resolve_local(path: str, manifest_dir_abs: str, repo_root_abs: str) -> str:
    """Resolve a relative local path against the manifest dir, then the repo root."""
    if path.startswith("file://"):
        path = path[7:]
    elif path.startswith("file:"):
        path = path[5:]
    if os.path.isabs(path) or path.startswith("/"):
        return os.path.normpath(path)
    cand = os.path.normpath(os.path.join(manifest_dir_abs, path))
    if os.path.exists(cand):
        return cand
    alt = os.path.normpath(os.path.join(repo_root_abs, path))
    return alt if os.path.exists(alt) else cand


def _looks_local(target: str) -> bool:
    if "://" in target and not target.startswith("file:"):
        return False
    if target.startswith(("file:", ".", "/", "~")):
        return True
    if "/" in target or "\\" in target:
        return True
    return target.lower().endswith(_ARCHIVE_EXT)


def make_pyreq(target: str, file: str, line: int, repo_root_abs: str, editable: bool = False) -> PyReq | None:
    """Classify one requirement string from a requirements file or pyproject."""
    target = target.strip()
    if not target:
        return None
    manifest_dir = os.path.join(repo_root_abs, *posixpath.dirname(file).split("/")) if posixpath.dirname(file) else repo_root_abs
    if target.startswith(("git+", "hg+", "svn+", "bzr+")):
        m = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", target)
        name = normalize_pypi(m.group(1)) if m else None
        return PyReq(name, name or target, target, target, file, line, "vcs", editable=editable, raw=target)
    pep = parse_pep508(target)
    if pep and not _looks_local(target.split(";")[0].split("@")[0].strip()):
        name, extras, spec, url, marker = pep
        norm = normalize_pypi(name)
        if url:
            if url.startswith("file:"):
                abs_path = resolve_local(url, manifest_dir, repo_root_abs)
                return PyReq(norm, norm, "local:" + url, abs_path, file, line, "local", abs_path, editable, target)
            kind = "vcs" if url.startswith(("git+", "hg+", "svn+", "bzr+")) else "url"
            return PyReq(norm, norm, url, f"{name}{extras} @ {url}", file, line, kind, editable=editable, raw=target)
        spec_norm = _normalize_spec(spec)
        extras_norm = extras.lower()
        return PyReq(norm, norm, (extras_norm + spec_norm) or "*", f"{name}{extras}{spec.replace(' ', '')}",
                     file, line, "registry", editable=editable, raw=target)
    if target.startswith(("http://", "https://")):
        base = target.split("#")[0].rsplit("/", 1)[-1]
        name = infer_local_name(base) if base.lower().endswith(_ARCHIVE_EXT) else None
        return PyReq(name, name or target, target, target, file, line, "url", editable=editable, raw=target)
    if _looks_local(target):
        path_part, extras = target, ""
        em = re.match(r"^(.*?)(\[[^\]]*\])$", target)
        if em:
            path_part, extras = em.group(1), em.group(2)
        abs_path = resolve_local(path_part, manifest_dir, repo_root_abs)
        name = infer_local_name(abs_path)
        return PyReq(name, name or ("path:" + path_part), "local:" + path_part, abs_path + extras, file, line,
                     "local", abs_path, editable, target)
    return None


def parse_requirements(path: str, reader: Reader, repo_root_abs: str, _depth: int = 0,
                       _seen: set[str] | None = None) -> tuple[list[PyReq], list[str]]:
    """Parse a requirements file and its -r includes. Returns (reqs, notices)."""
    seen = _seen if _seen is not None else set()
    if path in seen or _depth > 5:
        return [], []
    seen.add(path)
    text = reader(path)
    if text is None:
        return [], ([f"{path}: included requirements file not found"] if _depth else [])
    reqs: list[PyReq] = []
    notices: list[str] = []
    raw_lines = _strip_bom(text).splitlines()
    i = 0
    while i < len(raw_lines):
        start = i + 1
        line = raw_lines[i]
        while line.rstrip().endswith("\\") and i + 1 < len(raw_lines):
            i += 1
            line = line.rstrip()[:-1] + " " + raw_lines[i]
        i += 1
        line = _COMMENT_RE.sub("", line).strip()
        if not line:
            continue
        if line.startswith("-"):
            m = re.match(r"^(-r|--requirement|-c|--constraint|-e|--editable)(?:\s*=\s*|\s+|(?=\S))(.+)$", line)
            if not m:
                continue  # index/options lines
            opt, arg = m.group(1), m.group(2).strip()
            if opt in {"-r", "--requirement"}:
                inc = posixpath.normpath(posixpath.join(posixpath.dirname(path), arg.replace("\\", "/")))
                sub, sub_notes = parse_requirements(inc, reader, repo_root_abs, _depth + 1, seen)
                reqs.extend(sub)
                notices.extend(sub_notes)
            elif opt in {"-e", "--editable"}:
                r = make_pyreq(_PER_REQ_OPT_RE.sub("", arg), path, start, repo_root_abs, editable=True)
                if r:
                    reqs.append(r)
            continue
        line = _PER_REQ_OPT_RE.sub("", line).strip()
        r = make_pyreq(line, path, start, repo_root_abs)
        if r:
            reqs.append(r)
        else:
            notices.append(f"{path}:{start}: could not parse requirement '{line[:80]}'")
    return reqs, notices


# --------------------------------------------------------------------------
# pyproject.toml
# --------------------------------------------------------------------------

_TABLE_RE = re.compile(r"^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(?:#.*)?$")


def _table_name(raw: str) -> str:
    parts = re.findall(r'"[^"]*"|\'[^\']*\'|[^.\s]+', raw)
    return ".".join(p.strip("\"'") for p in parts)


def _toml_tables(lines: list[str]) -> list[tuple[str, int]]:
    tables = [("", 0)]
    in_multiline = False
    for idx, line in enumerate(lines):
        if line.count('"""') % 2 == 1 or line.count("'''") % 2 == 1:
            in_multiline = not in_multiline
        if in_multiline:
            continue
        m = _TABLE_RE.match(line)
        if m:
            tables.append((_table_name(m.group(1)), idx))
    return tables


def _table_range(lines: list[str], table: str) -> tuple[int, int] | None:
    tables = _toml_tables(lines)
    for i, (name, start) in enumerate(tables):
        if name == table:
            end = tables[i + 1][1] if i + 1 < len(tables) else len(lines)
            return (start + 1 if name else 0), end
    return None


def _key_regex(key: str) -> re.Pattern:
    return re.compile(r'^\s*(?:"' + re.escape(key) + r'"|\'' + re.escape(key) + r"'|" + re.escape(key) + r")\s*=", re.I)


def locate_toml_key(lines: list[str], table: str, key: str, normalize: Callable[[str], str] | None = None) -> int | None:
    """1-indexed line of `key = ...` in `[table]`, or of a `[table.key]` header."""
    rng = _table_range(lines, table)
    if rng:
        start, end = rng
        if normalize is None:
            rx = _key_regex(key)
            for i in range(start, end):
                if rx.match(lines[i]):
                    return i + 1
        else:
            target = normalize(key)
            for i in range(start, end):
                m = re.match(r'^\s*(?:"([^"]+)"|\'([^\']+)\'|([A-Za-z0-9_.-]+))\s*=', lines[i])
                if m and normalize(m.group(1) or m.group(2) or m.group(3)) == target:
                    return i + 1
    for name, idx in _toml_tables(lines):
        if name.lower() == f"{table}.{key}".lower() or (normalize and name.startswith(table + ".") and normalize(name[len(table) + 1:]) == normalize(key)):
            return idx + 1
    return None


def locate_toml_array_item(lines: list[str], table: str, array_key: str, value: str) -> int | None:
    rng = _table_range(lines, table)
    if not rng:
        return None
    start, end = rng
    rx = _key_regex(array_key)
    for i in range(start, end):
        if rx.match(lines[i]):
            for j in range(i, end):
                if f'"{value}"' in lines[j] or f"'{value}'" in lines[j]:
                    return j + 1
            return i + 1
    return None


def poetry_to_pep440(constraint: str) -> str:
    """Convert a Poetry version constraint to a pip specifier."""
    c = constraint.strip()
    if "||" in c:
        c = c.split("||")[0].strip()
    if c in {"", "*"}:
        return ""
    out = []
    for part in re.split(r"\s*,\s*|\s+(?=[<>=!~^])", c):
        part = part.strip()
        if not part:
            continue
        if part.startswith("^"):
            v = part[1:].strip()
            nums = [int(x) if x.isdigit() else 0 for x in v.split(".")]
            idx = next((i for i, x in enumerate(nums) if x != 0), len(nums) - 1)
            upper = nums[: idx + 1]
            upper[-1] += 1
            upper += [0] * (len(nums) - len(upper))
            out.append(f">={v},<{'.'.join(map(str, upper))}")
        elif part.startswith("~") and not part.startswith("~="):
            v = part[1:].strip()
            nums = [int(x) if x.isdigit() else 0 for x in v.split(".")]
            if len(nums) >= 2:
                upper = [nums[0], nums[1] + 1] + [0] * (len(nums) - 2)
            else:
                upper = [nums[0] + 1]
            out.append(f">={v},<{'.'.join(map(str, upper))}")
        elif re.match(r"^[0-9]", part):
            out.append(f"=={part}")
        else:
            out.append(part.replace(" ", ""))
    return ",".join(out)


def parse_pyproject(text: str, file: str, repo_root_abs: str) -> tuple[list[PyReq], list[str]]:
    text = _strip_bom(text)
    data = tomllib.loads(text)
    lines = text.splitlines()
    reqs: list[PyReq] = []
    notices: list[str] = []

    def add_pep508(item: str, table: str, array_key: str) -> None:
        line = locate_toml_array_item(lines, table, array_key, item) or 1
        r = make_pyreq(item, file, line, repo_root_abs)
        if r:
            reqs.append(r)
        else:
            notices.append(f"{file}:{line}: could not parse dependency '{item[:80]}'")

    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    for item in project.get("dependencies", []) or []:
        if isinstance(item, str):
            add_pep508(item, "project", "dependencies")
    opt = project.get("optional-dependencies")
    if isinstance(opt, dict):
        for group, items in opt.items():
            for item in items if isinstance(items, list) else []:
                if isinstance(item, str):
                    add_pep508(item, "project.optional-dependencies", group)
    groups = data.get("dependency-groups")
    if isinstance(groups, dict):
        for group, items in groups.items():
            for item in items if isinstance(items, list) else []:
                if isinstance(item, str):
                    add_pep508(item, "dependency-groups", group)

    poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool"), dict) else {}
    if isinstance(poetry, dict):
        tables: list[tuple[str, dict]] = []
        if isinstance(poetry.get("dependencies"), dict):
            tables.append(("tool.poetry.dependencies", poetry["dependencies"]))
        if isinstance(poetry.get("dev-dependencies"), dict):
            tables.append(("tool.poetry.dev-dependencies", poetry["dev-dependencies"]))
        for gname, g in (poetry.get("group") or {}).items():
            if isinstance(g, dict) and isinstance(g.get("dependencies"), dict):
                tables.append((f"tool.poetry.group.{gname}.dependencies", g["dependencies"]))
        for table, deps in tables:
            for name, value in deps.items():
                if name.lower() == "python":
                    continue
                line = locate_toml_key(lines, table, name, normalize_pypi) or 1
                r = _poetry_req(name, value, file, line, repo_root_abs)
                if r:
                    reqs.append(r)
                else:
                    notices.append(f"{file}:{line}: unsupported Poetry dependency '{name}'")
    return reqs, notices


def _poetry_req(name: str, value, file: str, line: int, repo_root_abs: str) -> PyReq | None:
    if isinstance(value, list) and value:
        value = value[0]
    if isinstance(value, str):
        return make_pyreq(f"{name}{poetry_to_pep440(value)}", file, line, repo_root_abs)
    if not isinstance(value, dict):
        return None
    extras = value.get("extras")
    ext = f"[{','.join(extras)}]" if isinstance(extras, list) and extras else ""
    if "path" in value:
        manifest_dir = os.path.join(repo_root_abs, *posixpath.dirname(file).split("/")) if posixpath.dirname(file) else repo_root_abs
        abs_path = resolve_local(str(value["path"]), manifest_dir, repo_root_abs)
        norm = normalize_pypi(name)
        return PyReq(norm, norm, "local:" + str(value["path"]), abs_path + ext, file, line, "local", abs_path,
                     bool(value.get("develop")), f"{name} = {value}")
    if "git" in value:
        ref = value.get("rev") or value.get("tag") or value.get("branch")
        url = f"git+{value['git']}" + (f"@{ref}" if ref else "")
        norm = normalize_pypi(name)
        return PyReq(norm, norm, url, f"{name} @ {url}", file, line, "vcs", raw=f"{name} = {value}")
    if "url" in value:
        return make_pyreq(f"{name}{ext} @ {value['url']}", file, line, repo_root_abs)
    return make_pyreq(f"{name}{ext}{poetry_to_pep440(str(value.get('version', '*')))}", file, line, repo_root_abs)
