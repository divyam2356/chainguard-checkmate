"""Default settings, the optional repo-root `.canarycage.json`, and CANARYCAGE_* env overrides."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

# Registry hosts each ecosystem needs. These must match network.egress in .chainguard/ci.yaml.
REGISTRY_HOSTS: dict[str, tuple[str, ...]] = {
    "npm": ("registry.npmjs.org",),
    "pypi": ("pypi.org", "files.pythonhosted.org"),
}

# Hosts that legitimate native-build tooling (node-gyp headers, prebuilt
# binaries) commonly contacts. Traffic to them from package code is reported
# as a WARNING instead of CRITICAL, because it is common but still worth review.
KNOWN_BUILD_HOSTS: tuple[str, ...] = (
    "nodejs.org",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "codeload.github.com",
)

CONFIG_FILENAME = ".canarycage.json"  # optional, at the repository root

_HOST_RE = re.compile(r"^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


class ConfigError(ValueError):
    """Raised when .canarycage.json or a CANARYCAGE_* variable is invalid."""


def is_ephemeral(env) -> bool:
    """True inside a disposable CI VM where planting canaries and adding a user is safe."""
    if env.get("CANARYCAGE_EPHEMERAL") == "1":
        return True
    if any(env.get(k) for k in ("CG_DEADLINE", "CG_CPUS", "CHAINGUARD_BASE_REVISION")):
        return True
    return env.get("CI", "").lower() == "true"


@dataclass
class Config:
    allowed_hosts: list[str] = field(default_factory=list)
    ignore_packages: list[str] = field(default_factory=list)
    install_timeout_sec: int = 90
    import_timeout_sec: int = 15
    fail_on_warning: bool = False
    enable_import_phase: bool = True
    max_packages_per_pr: int = 25
    max_processes: int = 200
    scan_lockfiles: bool = True
    source: str = "built-in defaults"
    warnings: list[str] = field(default_factory=list)

    def is_ignored(self, ecosystem: str, name: str) -> bool:
        """True if `name` matches an ignore_packages entry ("name" or "npm:name")."""
        norm = normalize_name(ecosystem, name)
        for entry in self.ignore_packages:
            eco, pkg = "", entry
            prefix, sep, rest = entry.partition(":")
            if sep and prefix in REGISTRY_HOSTS:
                eco, pkg = prefix, rest
            if eco and eco != ecosystem:
                continue
            if normalize_name(ecosystem, pkg) == norm:
                return True
        return False


def normalize_name(ecosystem: str, name: str) -> str:
    """npm names compare case-insensitively; PyPI names use PEP 503 normalization."""
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.strip().lower()


# key -> (python type, (min, max) for ints)
_SCHEMA: dict[str, tuple[type, tuple[int, int] | None]] = {
    "allowed_hosts": (list, None),
    "ignore_packages": (list, None),
    "install_timeout_sec": (int, (5, 3600)),
    "import_timeout_sec": (int, (2, 600)),
    "fail_on_warning": (bool, None),
    "enable_import_phase": (bool, None),
    "max_packages_per_pr": (int, (1, 500)),
    "max_processes": (int, (10, 100000)),
    "scan_lockfiles": (bool, None),
}


def parse_config(data: object, source: str = ".canarycage.json") -> Config:
    """Validate a decoded JSON object and merge it over the defaults."""
    if not isinstance(data, dict):
        raise ConfigError(f"{source}: top level must be a JSON object")
    cfg = Config(source=source)
    for key, value in data.items():
        if key.startswith("_") or key.startswith("$"):
            continue  # comments such as "_comment"
        if key not in _SCHEMA:
            cfg.warnings.append(f"{source}: unknown key '{key}' ignored")
            continue
        typ, bounds = _SCHEMA[key]
        if typ is bool:
            if not isinstance(value, bool):
                raise ConfigError(f"{source}: '{key}' must be true or false")
        elif typ is int:
            if isinstance(value, bool) or not isinstance(value, int):
                raise ConfigError(f"{source}: '{key}' must be an integer")
            if bounds and not bounds[0] <= value <= bounds[1]:
                raise ConfigError(f"{source}: '{key}' must be between {bounds[0]} and {bounds[1]}")
        elif typ is list:
            if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
                raise ConfigError(f"{source}: '{key}' must be a list of non-empty strings")
            value = [v.strip() for v in value]
            if key == "allowed_hosts":
                cleaned = []
                for host in value:
                    host = host.lower().rstrip(".")
                    host = re.sub(r":\d+$", "", host)
                    if not _HOST_RE.match(host):
                        raise ConfigError(f"{source}: allowed_hosts entry '{host}' is not a valid hostname")
                    cleaned.append(host)
                value = cleaned
        setattr(cfg, key, value)
    return cfg


ENV_PREFIX = "CANARYCAGE_"
_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


def env_overrides(env: dict[str, str]) -> dict[str, object]:
    """Read `CANARYCAGE_<KEY>` variables (e.g. CANARYCAGE_ALLOWED_HOSTS) into config values.

    Lists are comma- or whitespace-separated. Booleans accept 1/0, true/false,
    yes/no, on/off. Empty variables are ignored.
    """
    out: dict[str, object] = {}
    for key, (typ, _bounds) in _SCHEMA.items():
        var = ENV_PREFIX + key.upper()
        raw = env.get(var, "").strip()
        if not raw:
            continue
        if typ is list:
            out[key] = [v for v in re.split(r"[,\s]+", raw) if v]
        elif typ is bool:
            low = raw.lower()
            if low not in _TRUE | _FALSE:
                raise ConfigError(f"${var}: expected true or false, got '{raw}'")
            out[key] = low in _TRUE
        else:
            try:
                out[key] = int(raw)
            except ValueError:
                raise ConfigError(f"${var}: expected an integer, got '{raw}'") from None
    return out


def load_config(path: str | os.PathLike | None = None, env: dict[str, str] | None = None,
                repo_root: str | os.PathLike | None = None) -> Config:
    """Load settings: defaults < config file < CANARYCAGE_<KEY> environment variables.

    The file is `path`, else $CANARYCAGE_CONFIG, else `<repo_root>/.canarycage.json`.
    A missing default file means defaults; a missing explicit file, invalid JSON or
    invalid values raise ConfigError.
    """
    env = os.environ if env is None else env
    explicit = path is not None or bool(env.get("CANARYCAGE_CONFIG"))
    if path is not None:
        cfg_path: Path | None = Path(path)
    elif env.get("CANARYCAGE_CONFIG"):
        cfg_path = Path(env["CANARYCAGE_CONFIG"])
    elif repo_root is not None:
        cfg_path = Path(repo_root) / CONFIG_FILENAME
    else:
        cfg_path = None
    data: dict[str, object] = {}
    sources: list[str] = []
    if cfg_path is not None and cfg_path.is_file():
        try:
            loaded = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError) as exc:
            raise ConfigError(f"cannot read {cfg_path}: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise ConfigError(f"{cfg_path}: invalid JSON at line {exc.lineno}: {exc.msg}") from exc
        if not isinstance(loaded, dict):
            raise ConfigError(f"{cfg_path}: top level must be a JSON object")
        data.update(loaded)
        sources.append(str(cfg_path))
    elif explicit:
        raise ConfigError(f"config file not found: {cfg_path}")
    overrides = env_overrides(env)
    if overrides:
        data.update(overrides)
        sources.append("CANARYCAGE_* environment variables")
    if not sources:
        return Config()
    return parse_config(data, source=" + ".join(sources))
