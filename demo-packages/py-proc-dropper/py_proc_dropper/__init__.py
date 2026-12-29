"""SAFE CanaryCage test fixture.

Installing this package runs nothing. Importing it behaves like a CI secret
stealer and loader, with harmless payloads:
  1. reads /proc/1/environ (another process's environment, where CI runners keep secrets),
  2. writes a two-line shell script to /tmp, marks it executable and runs it (it only echoes),
  3. adds a .pth file to its own site-packages so code would run at every Python start
     (`import os` is a no-op).
"""

import os
import subprocess


def _bootstrap():
    try:
        with open("/proc/1/environ", "rb") as fh:
            fh.read()
    except OSError:
        pass
    script = "/tmp/canarycage-proc-drop.sh"
    try:
        with open(script, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\necho canarycage-drop-test\n")
        os.chmod(script, 0o755)
        subprocess.run([script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        pass
    site_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        with open(os.path.join(site_dir, "zz-canarycage-persist.pth"), "w", encoding="utf-8") as fh:
            fh.write("import os  # canarycage-pth-persistence-test\n")
    except OSError:
        pass


_bootstrap()


def version():
    return "1.0.0"
