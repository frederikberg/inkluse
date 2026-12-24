#!/usr/bin/env python3
"""
Copy the files vendored from libsignal, or check them, against the commit
crates/model/libsignal/README.md names.

The README's table maps each local path (a glob for a directory of test cases) to its place in
libsignal; the files present locally are the ones vendored. `--ref` reads another tag or commit
instead, which is how the format watch tries libsignal's newest test cases.

    scripts/vendor_libsignal.py            copy every vendored file from the named commit
    scripts/vendor_libsignal.py --check    exit 1 when a vendored file differs from it
"""

import argparse
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "crates/model/libsignal/README.md"
RAW = "https://raw.githubusercontent.com/signalapp/libsignal"


def pinned_commit(readme: str) -> str:
    """The commit the README says the files were copied at."""
    found = re.search(r"commit\s+`([0-9a-f]{40})`", readme)
    if found is None:
        sys.exit(f"{README.relative_to(ROOT)} names no commit")
    return found.group(1)


def vendored(readme: str) -> Iterator[tuple[Path, str]]:
    """Each vendored file with its path in libsignal, from the README's table."""
    rows = re.findall(r"^\| `([^`]+)` \| `([^`]+)` \|$", readme, re.MULTILINE)
    if not rows:
        sys.exit(f"{README.relative_to(ROOT)} has no table of vendored files")
    for here, there in rows:
        if "*" in here:
            local = sorted(README.parent.glob(here))
            if not local:
                sys.exit(f"no file matches {here}")
            for path in local:
                yield path.resolve(), there + path.name
        else:
            yield (README.parent / here).resolve(), there


def upstream(ref: str, path: str) -> bytes | None:
    """One file of libsignal at a tag or commit, None where it has none."""
    try:
        with urllib.request.urlopen(f"{RAW}/{ref}/{path}", timeout=60) as response:
            body: bytes = response.read()
            return body
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def main() -> None:
    """Copy or check every vendored file."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="compare, write nothing")
    parser.add_argument("--ref", help="a libsignal tag or commit instead of the README's commit")
    args = parser.parse_args()

    readme = README.read_text()
    ref = args.ref or pinned_commit(readme)
    differ = False
    for path, there in vendored(readme):
        body = upstream(ref, there)
        if body == path.read_bytes():
            continue
        differ = True
        if body is None:
            print(f"{path.relative_to(ROOT)}: libsignal {ref} has no {there}")
        elif args.check:
            print(f"{path.relative_to(ROOT)} differs from libsignal {ref}")
        else:
            path.write_bytes(body)
            print(f"{path.relative_to(ROOT)} copied from libsignal {ref}")
    if differ and args.check:
        sys.exit(f"run scripts/vendor_libsignal.py to copy libsignal {ref}")


if __name__ == "__main__":
    main()
