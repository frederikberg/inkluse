#!/usr/bin/env python3
"""
Compares two directories of vector files (spec/vectors) field by field.

Every value is addressed by its file and path, e.g.
`scenario.json:records.3.rh`. A difference is a value that changed, a path only
the old side has (removed) or only the new side has (added). Each `--allow`
glob (fnmatch, matched against the address) names differences that are
expected; any other difference makes the exit status 1.

    scripts/compare_vectors.py OLD_DIR NEW_DIR --allow 'keys.json:description' ...

Prints, per file, `identical` or every difference with whether it is allowed.
"""

import argparse
import fnmatch
import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any


def leaves(value: Any, path: str) -> Iterator[tuple[str, Any]]:
    """Every scalar under `value`, with its dotted path."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from leaves(v, f"{path}.{k}" if path else str(k))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from leaves(v, f"{path}.{i}" if path else str(i))
    else:
        yield path, value


def compare(old: Any, new: Any) -> list[tuple[str, str]]:
    """(kind, path) for every difference: changed, removed or added."""
    a, b = dict(leaves(old, "")), dict(leaves(new, ""))
    out = [("changed", p) for p in a.keys() & b.keys() if a[p] != b[p]]
    out += [("removed", p) for p in a.keys() - b.keys()]
    out += [("added", p) for p in b.keys() - a.keys()]
    return sorted(out, key=lambda d: d[1])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("--allow", action="append", default=[], metavar="GLOB")
    args = parser.parse_args()

    unexpected = 0
    names = sorted({p.name for d in (args.old, args.new) for p in d.glob("*.json")})
    for name in names:
        sides = [d / name for d in (args.old, args.new)]
        if not all(p.exists() for p in sides):
            where = "new" if sides[1].exists() else "old"
            expected = any(fnmatch.fnmatchcase(f"{name}:", g) for g in args.allow)
            unexpected += not expected
            print(f"{name}: only in {where}{'' if expected else '  UNEXPECTED'}")
            continue
        diffs = compare(*(json.loads(p.read_text()) for p in sides))
        if not diffs:
            print(f"{name}: identical")
            continue
        allowed: dict[str, int] = {}
        for kind, path in diffs:
            address = f"{name}:{path}"
            if any(fnmatch.fnmatchcase(address, g) for g in args.allow):
                key = f"{kind} {path.split('.')[0]}"
                allowed[key] = allowed.get(key, 0) + 1
            else:
                unexpected += 1
                print(f"  UNEXPECTED {kind} {address}")
        for key, n in sorted(allowed.items()):
            print(f"  allowed: {key} ({n} values)")
        print(f"{name}: {len(diffs)} differences, {sum(allowed.values())} allowed")
    print(
        "verdict:", "every difference is allowed" if not unexpected else f"{unexpected} unexpected"
    )
    return 1 if unexpected else 0


if __name__ == "__main__":
    sys.exit(main())
