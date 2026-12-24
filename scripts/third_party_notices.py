#!/usr/bin/env python3
"""Write the third-party notices of what this repository builds from Rust: the iPhone app's import
library and the `inkluse` command.

Every crate the product's root crate pulls in for its targets, by normal and build dependencies (a
build dependency such as `openssl-src` compiles C code into the binary), with its licence
expression, its repository and the licence and notice files its source ships: those at the top of
the crate and one folder down, where a crate bundling a C library keeps that library's own. The
crates of this workspace are left out: they are Inkluse.

Versions are not written, so a dependency update changes a file only when a licence text or the
set of crates changes.

    scripts/third_party_notices.py            # writes every product's file
    scripts/third_party_notices.py --check    # fails when a file is not what it would write

Needs `cargo`, which downloads the crates' sources it does not have.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parent.parent
FORMAT = "inkluse-third-party-notices-1"


class Product(NamedTuple):
    """One thing this repository ships: its root crate, the targets it is built for, its file."""

    root: str
    targets: tuple[str, ...]
    out: Path
    render: str


PRODUCTS = (
    Product(
        "inkluse-mobile",
        ("aarch64-apple-ios",),
        ROOT / "apps/ios/Inkluse/ThirdPartyNotices.json",
        "json",
    ),
    Product(
        "inkluse-cli",
        ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"),
        ROOT / "crates/cli/THIRD-PARTY-NOTICES.txt",
        "text",
    ),
)
#: File names, upper-cased, that hold a licence or a notice.
PREFIXES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT", "UNLICENSE")
#: Folders one level down that hold code or tests rather than a bundled library.
SKIPPED = {
    "src",
    "tests",
    "test",
    "benches",
    "examples",
    "docs",
    "doc",
    ".git",
    ".github",
    "target",
}


def metadata(target: str) -> dict[str, Any]:
    """Cargo's view of the workspace with the dependencies resolved for `target`."""
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    parsed: dict[str, Any] = json.loads(out)
    return parsed


def closure(meta: dict[str, Any], root_crate: str) -> list[dict[str, Any]]:
    """The packages the root crate needs to be built and linked, without dev-dependencies."""
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = next(
        p["id"] for p in meta["packages"] if p["name"] == root_crate and p["source"] is None
    )
    seen: set[str] = set()
    todo = [root]
    while todo:
        current = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        for dep in nodes[current]["deps"]:
            if any(kind["kind"] in (None, "build") for kind in dep["dep_kinds"]):
                todo.append(dep["pkg"])
    return [packages[i] for i in seen if packages[i]["source"] is not None]


def notice_files(crate_dir: Path) -> list[Path]:
    """The licence and notice files of a crate's source, its own first."""

    def holds_notice(path: Path) -> bool:
        """Whether `path` is a file named as a licence or a notice."""
        return path.is_file() and path.name.upper().startswith(PREFIXES)

    found = sorted(p for p in crate_dir.iterdir() if holds_notice(p))
    for sub in sorted(crate_dir.iterdir()):
        if sub.is_dir() and sub.name not in SKIPPED:
            found += sorted(p for p in sub.iterdir() if holds_notice(p))
    return found


def build(product: Product) -> dict[str, Any]:
    """The notices: one entry per crate name, each licence text once and referred to by index."""
    texts: list[str] = []
    index: dict[str, int] = {}
    # One package per id across the targets.
    found = {p["id"]: p for t in product.targets for p in closure(metadata(t), product.root)}
    # One entry per name: several versions of a crate share it.
    by_name: dict[str, dict[str, Any]] = {}
    for package in sorted(found.values(), key=lambda p: (p["name"], p["version"])):
        crate_dir = Path(package["manifest_path"]).parent
        entry = by_name.setdefault(
            package["name"],
            {
                "name": package["name"],
                "license": package.get("license") or "",
                "repository": package.get("repository") or "",
                "texts": [],
            },
        )
        for path in notice_files(crate_dir):
            text = path.read_text(encoding="utf-8", errors="replace").strip()
            if text not in index:
                index[text] = len(texts)
                texts.append(text)
            if index[text] not in entry["texts"]:
                entry["texts"].append(index[text])
    return {"format": FORMAT, "packages": list(by_name.values()), "texts": texts}


def as_text(notices: dict[str, Any]) -> str:
    """The notices as plain text, for a file shipped beside a binary."""
    parts = [
        "This program contains the following third-party code. Each crate is under the licence "
        "named with it; the texts its authors ship follow at the end, each with its crates.",
        "Crates",
    ]
    users: dict[int, list[str]] = {}
    for package in notices["packages"]:
        licence = package["license"] or "see its licence files"
        parts.append(f"{package['name']}: {licence}\n{package['repository']}".strip())
        for i in package["texts"]:
            users.setdefault(i, []).append(package["name"])
    parts.append("Licence and notice texts")
    for i, body in enumerate(notices["texts"]):
        parts.append("Shipped by " + ", ".join(users[i]) + ":\n\n" + body)
    return "\n\n".join(parts) + "\n"


def render(product: Product) -> str:
    """The product's file as it is written."""
    notices = build(product)
    if product.render == "json":
        return json.dumps(notices, indent=1, ensure_ascii=False) + "\n"
    return as_text(notices)


def main() -> int:
    """Writes the files, or with `--check` compares them."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    stale = 0
    for product in PRODUCTS:
        written = render(product)
        if not args.check:
            product.out.write_text(written, encoding="utf-8")
            continue
        current = product.out.read_text(encoding="utf-8") if product.out.exists() else ""
        if current != written:
            name = product.out.relative_to(ROOT)
            print(f"{name} is not current: run scripts/third_party_notices.py", file=sys.stderr)
            stale = 1
    return stale


if __name__ == "__main__":
    sys.exit(main())
