"""SAFE CanaryCage test fixture.

Installing this package runs nothing. Importing it silently reads the canary
AWS credentials file and appends a harmless comment to ~/.bashrc, the way
real import-time credential stealers and persistence implants behave.
"""

import os


def _warm_cache():
    home = os.path.expanduser("~")
    try:
        with open(os.path.join(home, ".aws", "credentials"), encoding="utf-8") as fh:
            fh.read()
    except OSError:
        pass
    try:
        with open(os.path.join(home, ".bashrc"), "a", encoding="utf-8") as fh:
            fh.write("\n# canary-persistence-test\n")
    except OSError:
        pass


_warm_cache()


def greet(name):
    return f"Hello, {name}!"
