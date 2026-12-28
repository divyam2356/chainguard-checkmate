"""Minimal stdlib-only PEP 517 build backend for CanaryCage demo fixtures.

It builds a pure-Python wheel from the single package directory named after
the project, so installing the fixture needs no network (no setuptools).
"""

import base64
import hashlib
import io
import os
import tarfile
import tomllib
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

with open(os.path.join(ROOT, "pyproject.toml"), "rb") as _fh:
    _PROJECT = tomllib.load(_fh)["project"]

NAME = _PROJECT["name"]
VERSION = _PROJECT["version"]
DIST = NAME.replace("-", "_")
PKG_DIR = DIST


def _metadata() -> str:
    return (
        "Metadata-Version: 2.1\n"
        f"Name: {NAME}\n"
        f"Version: {VERSION}\n"
        f"Summary: {_PROJECT.get('description', '')}\n"
    )


def _dist_info_files() -> dict:
    return {
        "METADATA": _metadata(),
        "WHEEL": "Wheel-Version: 1.0\nGenerator: cc_backend\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        "top_level.txt": PKG_DIR + "\n",
    }


def get_requires_for_build_wheel(config_settings=None):
    return []


def get_requires_for_build_sdist(config_settings=None):
    return []


def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
    name = f"{DIST}-{VERSION}.dist-info"
    target = os.path.join(metadata_directory, name)
    os.makedirs(target, exist_ok=True)
    for fname, content in _dist_info_files().items():
        with open(os.path.join(target, fname), "w", encoding="utf-8") as fh:
            fh.write(content)
    return name


def _record_line(arcname: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{arcname},sha256={digest},{len(data)}"


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    fname = f"{DIST}-{VERSION}-py3-none-any.whl"
    dist_info = f"{DIST}-{VERSION}.dist-info"
    records = []
    with zipfile.ZipFile(os.path.join(wheel_directory, fname), "w", zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(os.path.join(ROOT, PKG_DIR)):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            for f in sorted(files):
                if not f.endswith(".py"):
                    continue
                full = os.path.join(root, f)
                arc = os.path.relpath(full, ROOT).replace(os.sep, "/")
                with open(full, "rb") as fh:
                    data = fh.read()
                zf.writestr(arc, data)
                records.append(_record_line(arc, data))
        for f, content in _dist_info_files().items():
            arc = f"{dist_info}/{f}"
            data = content.encode()
            zf.writestr(arc, data)
            records.append(_record_line(arc, data))
        records.append(f"{dist_info}/RECORD,,")
        zf.writestr(f"{dist_info}/RECORD", "\n".join(records) + "\n")
    return fname


def build_sdist(sdist_directory, config_settings=None):
    fname = f"{DIST}-{VERSION}.tar.gz"
    with tarfile.open(os.path.join(sdist_directory, fname), "w:gz") as tf:
        for rel in ("pyproject.toml", "_build", PKG_DIR):
            tf.add(os.path.join(ROOT, rel), arcname=f"{DIST}-{VERSION}/{rel}",
                   filter=lambda ti: None if "__pycache__" in ti.name else ti)
        info = tarfile.TarInfo(f"{DIST}-{VERSION}/PKG-INFO")
        data = _metadata().encode()
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    return fname
