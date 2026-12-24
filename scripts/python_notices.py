#!/usr/bin/env python3
"""Print the third-party notices of the Python environment it runs in.

Every installed distribution with its version, its licence (the `License-Expression` it declares,
else its licence classifiers, else a one-line `License` field) and the licence and notice files
its metadata lists, every distinct text once; then the interpreter's own licence. The vault
image runs it with the environment it ships, so the file it writes names exactly what the image
installed.

    python scripts/python_notices.py > THIRD-PARTY-NOTICES.txt

Fails, writing nothing, when a distribution declares no licence and ships no licence file.
"""

from __future__ import annotations

import sys
import sysconfig
from importlib.metadata import Distribution, distributions
from pathlib import Path

#: File names, upper-cased, that hold a licence or a notice.
PREFIXES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT", "AUTHORS", "UNLICENSE")


def licence(dist: Distribution) -> str:
    """What the distribution declares as its licence, or an empty string."""
    meta = dist.metadata
    if expression := meta.get("License-Expression"):
        return str(expression)
    classifiers = [
        c.removeprefix("License :: ").removeprefix("OSI Approved :: ")
        for c in meta.get_all("Classifier") or []
        if c.startswith("License :: ")
    ]
    if classifiers:
        return " / ".join(classifiers)
    declared = (meta.get("License") or "").strip()
    return declared if declared and "\n" not in declared else ""


def notice_texts(dist: Distribution) -> list[str]:
    """The licence and notice files the distribution's metadata lists, as text."""
    found = []
    for file in dist.files or []:
        in_metadata = any(part.endswith(".dist-info") for part in file.parts)
        if in_metadata and file.name.upper().startswith(PREFIXES):
            found.append(Path(str(dist.locate_file(file))).read_text(errors="replace").strip())
    return found


def main() -> int:
    """Prints the notices, or names what has none and fails."""
    parts = [
        "This image contains the following third-party Python packages. Each is under the licence "
        "named with it; the texts their authors ship follow, each with the packages shipping it. "
        "The system packages of the base image carry theirs under /usr/share/doc.",
        "Packages",
    ]
    users: dict[str, list[str]] = {}
    missing = []
    for dist in sorted(distributions(), key=lambda d: d.metadata["Name"].lower()):
        name = f"{dist.metadata['Name']} {dist.version}"
        declared, texts = licence(dist), notice_texts(dist)
        if not declared and not texts:
            missing.append(name)
        url = dist.metadata.get("Home-page") or ""
        for entry in dist.metadata.get_all("Project-URL") or []:
            label, _, address = entry.partition(",")
            if label.strip().lower() in ("source", "repository", "source code", "homepage"):
                url = address.strip()
                break
        parts.append(f"{name}: {declared or 'see its licence files'}\n{url}".strip())
        for text in texts:
            users.setdefault(text, []).append(name)
    if missing:
        print("no licence declared or shipped: " + ", ".join(missing), file=sys.stderr)
        return 1
    parts.append("Licence and notice texts")
    for text, shipped_by in users.items():
        parts.append("Shipped by " + ", ".join(shipped_by) + ":\n\n" + text)
    interpreter = Path(sysconfig.get_path("stdlib")) / "LICENSE.txt"
    if interpreter.is_file():
        parts.append(f"Python {sys.version.split()[0]}:\n\n" + interpreter.read_text().strip())
    print("\n\n".join(parts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
