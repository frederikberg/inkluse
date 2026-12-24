#!/usr/bin/env python3
"""Refuses an app bundle that carries debug code, or a build date that is not a number.

    check_app.py <Inkluse.app>

Debug builds hold the debug bridge, the fixture launch and the fake engine (all `#if DEBUG`); a
release build must hold none of them. Every Mach-O file in the bundle is searched for a string
only that code contains, so a guard that stops holding fails here, not on a phone. The build date
(`InkluseBuildDate`) is what the "test build ends soon" notification counts from; a release lane
that forgets to set it leaves the placeholder or nothing.

Exits 0 when the bundle is clean, 1 with one line per finding otherwise. `check_app_selftest.py`
shows that it can fail.
"""

from __future__ import annotations

import plistlib
import re
import sys
from pathlib import Path

#: Strings only debug code holds: the fixture launch flag, a debug bridge route and its queue,
#: the fake engine's type name, the invented sign-in's token.
MARKERS = (b"-InkluseFixture", b"/fixture/keys", b"inkluse.debug-bridge", b"FakeEngine", b"fixture-token")

MACH_O = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce")


def mach_o_files(app: Path) -> list[Path]:
    """Every Mach-O file in the bundle: the executable, a debug build's dylib, frameworks."""
    found = []
    for path in sorted(app.rglob("*")):
        if path.is_file() and not path.is_symlink():
            with path.open("rb") as f:
                if f.read(4) in MACH_O:
                    found.append(path)
    return found


def check(app: Path) -> list[str]:
    """What is wrong with the bundle at `app`, one line each; empty when nothing is."""
    problems = []
    info_path = app / "Info.plist"
    if not info_path.is_file():
        return [f"{app} has no Info.plist"]
    info = plistlib.loads(info_path.read_bytes())

    built = info.get("InkluseBuildDate")
    if not (isinstance(built, str) and re.fullmatch(r"[0-9]+", built)):
        problems.append(f"InkluseBuildDate is {built!r}, not a number of seconds")

    executable = info.get("CFBundleExecutable")
    binaries = mach_o_files(app)
    if not executable or app / executable not in binaries:
        problems.append(f"the executable {executable!r} is not a Mach-O file in the bundle")
    for binary in binaries:
        data = binary.read_bytes()
        for marker in MARKERS:
            if marker in data:
                problems.append(f"{binary.relative_to(app)} holds debug code ({marker.decode()})")
    return problems


def main() -> int:
    """Checks the bundle named on the command line."""
    if len(sys.argv) != 2:
        print(__doc__.strip().splitlines()[2].strip())
        return 2
    app = Path(sys.argv[1])
    problems = check(app)
    for problem in problems:
        print(f"::error::{problem}")
    if not problems:
        print(f"{app.name}: no debug code, build date set")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
