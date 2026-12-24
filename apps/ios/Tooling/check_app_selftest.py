#!/usr/bin/env python3
"""Shows that check_app.py passes a clean bundle and refuses each kind of bundle it must refuse:
one per debug marker, a build date left as its placeholder, and none at all.

    check_app_selftest.py
"""

from __future__ import annotations

import plistlib
import subprocess
import sys
import tempfile
from pathlib import Path

from check_app import MARKERS

HERE = Path(__file__).resolve().parent

MACH_O_64 = b"\xcf\xfa\xed\xfe"


def bundle(root: Path, name: str, build_date: str | None, planted: bytes = b"") -> Path:
    """A bundle shaped like the app's, with `planted` in a framework deep inside it."""
    app = root / name / "Inkluse.app"
    app.mkdir(parents=True)
    info = {"CFBundleExecutable": "Inkluse"}
    if build_date is not None:
        info["InkluseBuildDate"] = build_date
    (app / "Info.plist").write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
    filler = b"\0" * 70_000
    (app / "Inkluse").write_bytes(MACH_O_64 + filler + b"inkluse-read-key-1" + filler)
    if planted:
        # Deep in a framework, past the first pipe buffer, where an early-exit search misses it.
        framework = app / "Frameworks" / "Kit.framework"
        framework.mkdir(parents=True)
        (framework / "Kit").write_bytes(MACH_O_64 + filler * 3 + planted + filler)
    return app


def refuses(app: Path) -> tuple[int, str]:
    """The check's exit code and output for `app`, run as the release lane runs it."""
    run = subprocess.run(
        [sys.executable, str(HERE / "check_app.py"), str(app)], capture_output=True, text=True, check=False
    )
    return run.returncode, run.stdout + run.stderr


def main() -> int:
    """Runs every case; fails if the check passes one it must refuse, or refuses the clean one."""
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        code, out = refuses(bundle(root, "clean", "1766400000"))
        if code != 0:
            failures.append(f"a clean bundle is refused: {out.strip()}")
        cases = [(f"marker {m.decode()}", bundle(root, f"m{i}", "1766400000", m)) for i, m in enumerate(MARKERS)]
        cases += [
            ("build date placeholder", bundle(root, "placeholder", "$(INKLUSE_BUILD_DATE)")),
            ("no build date", bundle(root, "missing", None)),
        ]
        for name, app in cases:
            code, out = refuses(app)
            if code != 1:
                failures.append(f"{name}: the check passed (exit {code}): {out.strip()}")
    for failure in failures:
        print(f"::error::{failure}")
    if not failures:
        print(f"check_app.py passes a clean bundle and refuses all {len(MARKERS) + 2} others")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
