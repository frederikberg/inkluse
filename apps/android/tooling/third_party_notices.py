#!/usr/bin/env python3
"""
Writes the third-party notices the Android app shows under *Licence and source*:
`app/src/main/assets/third-party-notices.txt`.

Two parts, each sorted by name:

- The Rust crates the import library (`crates/mobile`) depends on for the phone's targets, from
  `cargo metadata`, with the licence files each crate ships, every distinct text once. Procedural
  macros and what only they need run at build time and are left out; the rest is a superset of what
  the library links.
- The Java and Kotlin libraries of the app's release build, from the app's `thirdPartyLibraries`
  task: its resolved `releaseRuntimeClasspath`, with the licence each published POM names (or its
  parent's).

Run from apps/android after a change to either dependency set, and commit the result; with `--check`
it fails when the committed file differs from what it would write.

    tooling/third_party_notices.py [--check]
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ANDROID = Path(__file__).resolve().parents[1]
ROOT = ANDROID.parents[1]
OUT = ANDROID / "app/src/main/assets/third-party-notices.txt"
TARGETS = ("aarch64-linux-android", "x86_64-linux-android")
LIBRARY = "inkluse-mobile"
CONFIGURATION = "releaseRuntimeClasspath"
LICENCE_FILE = re.compile(r"^(LICEN[CS]E|COPYING|NOTICE|UNLICENSE)", re.IGNORECASE)


def rust_crates() -> list[dict[str, Any]]:
    """The crates the library needs at run time on the phone, each once by name and version."""
    found: dict[str, dict[str, Any]] = {}
    for target in TARGETS:
        meta = json.loads(
            subprocess.run(
                ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target],
                cwd=ROOT,
                capture_output=True,
                check=True,
                text=True,
            ).stdout
        )
        packages = {p["id"]: p for p in meta["packages"]}
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
        members = set(meta["workspace_members"])
        root = next(i for i, p in packages.items() if p["name"] == LIBRARY)
        seen: set[str] = set()
        todo = [root]
        while todo:
            current = todo.pop()
            if current in seen:
                continue
            seen.add(current)
            for dep in nodes[current]["deps"]:
                package = packages[dep["pkg"]]
                runtime = any(kind["kind"] is None for kind in dep["dep_kinds"])
                macro = any("proc-macro" in t["kind"] for t in package["targets"])
                if runtime and not macro:
                    todo.append(dep["pkg"])
        for i in seen - members:
            package = packages[i]
            found[f"{package['name']} {package['version']}"] = package
    return [found[k] for k in sorted(found)]


def licence_texts(package: dict[str, Any]) -> list[str]:
    """The licence and notice files a crate ships, as text."""
    folder = Path(package["manifest_path"]).parent
    return [
        f.read_text(errors="replace").strip()
        for f in sorted(folder.iterdir())
        if f.is_file() and LICENCE_FILE.match(f.name)
    ]


def gradle_libraries() -> list[tuple[str, str, str]]:
    """Each library the release build packages: coordinates, the licence its POM names, its address."""
    listing = subprocess.run(
        ["./gradlew", "--console=plain", "-q", ":app:thirdPartyLibraries"],
        cwd=ANDROID,
        capture_output=True,
        check=True,
        text=True,
    ).stdout
    found = []
    for line in listing.splitlines():
        parts = line.split("\t")
        if len(parts) == 3:
            found.append((parts[0], parts[1], parts[2]))
    return found


def notices() -> str:
    """The whole file."""
    out = [
        (
            "Inkluse for Android contains the following third-party code. Each part is under the licence "
            "named with it; the texts its authors ship follow at the end."
        ),
        "Rust crates of the import library",
    ]
    texts: dict[str, tuple[str, list[str]]] = {}
    for package in rust_crates():
        name = f"{package['name']} {package['version']}"
        source = package.get("repository") or package.get("homepage") or ""
        out.append(f"{name}: {package.get('license') or 'see its licence files'}\n{source}".strip())
        for text in licence_texts(package):
            digest = hashlib.sha256(text.encode()).hexdigest()
            texts.setdefault(digest, (text, []))[1].append(name)
    out.append("Java and Kotlin libraries of the app")
    for coordinates, licence, url in gradle_libraries():
        out.append(f"{coordinates}: {licence}\n{url}".strip())
    out.append("Licence and notice texts")
    for text, users in sorted(texts.values(), key=lambda t: t[1][0]):
        out.append("Shipped by " + ", ".join(users) + ":")
        out.append(text)
    return "\n\n".join(out) + "\n"


def main() -> int:
    """Writes the notices, or with --check compares them with the committed file."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    text = notices()
    if args.check:
        if not OUT.is_file() or OUT.read_text() != text:
            print(f"{OUT.relative_to(ROOT)} is not what tooling/third_party_notices.py writes; run it.", file=sys.stderr)
            return 1
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
