#!/usr/bin/env python3
"""
Generate the Python protobuf modules for the vault from spec/proto.

The modules are committed under server/src/inkluse/v1/ so the vault installs
without a protobuf compiler; this script keeps them equal to the .proto files.

Usage (in an environment with the server's dev dependencies):
    python scripts/generate_python_proto.py           # rewrite the modules
    python scripts/generate_python_proto.py --check   # exit 1 if they are stale
"""

from __future__ import annotations

import argparse
import filecmp
import sys
import tempfile
from pathlib import Path

from grpc_tools import protoc

ROOT = Path(__file__).resolve().parent.parent
PROTO_ROOT = ROOT / "spec" / "proto"
OUT = ROOT / "server" / "src"
PACKAGE = Path("inkluse") / "v1"


def generate(out: Path) -> None:
    """
    Compile every .proto file of the package into out.

    Args:
        out: Directory that receives inkluse/v1/*_pb2.py and *_pb2.pyi

    Raises:
        SystemExit: If the compiler reports an error
    """
    files = sorted(str(p.relative_to(PROTO_ROOT)) for p in (PROTO_ROOT / PACKAGE).glob("*.proto"))
    args = ["protoc", f"-I{PROTO_ROOT}", f"--python_out={out}", f"--pyi_out={out}", *files]
    if protoc.main(args) != 0:
        raise SystemExit("protoc failed")


def stale(generated: Path, committed: Path) -> list[str]:
    """
    Name the generated files that differ from, or are missing in, the committed tree.

    Args:
        generated: Freshly generated package directory
        committed: Committed package directory

    Returns:
        File names that are stale, missing or extra
    """
    def generated_names(directory: Path) -> set[str]:
        """Names of generated modules in a directory, ignoring caches."""
        if not directory.exists():
            return set()
        return {p.name for p in directory.iterdir() if p.suffix in (".py", ".pyi")}

    names = generated_names(generated) | generated_names(committed)
    return sorted(
        n for n in names
        if not (generated / n).exists()
        or not (committed / n).exists()
        or not filecmp.cmp(generated / n, committed / n, shallow=False)
    )


def main() -> int:
    """Write or check the generated modules."""
    parser = argparse.ArgumentParser(description="Generate Python protobuf modules")
    parser.add_argument("--check", action="store_true", help="fail if the modules are stale")
    args = parser.parse_args()
    if not args.check:
        generate(OUT)
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        generate(Path(tmp))
        diffs = stale(Path(tmp) / PACKAGE, OUT / PACKAGE)
    if diffs:
        print(f"stale generated protobuf modules: {', '.join(diffs)}", file=sys.stderr)
        print("regenerate with: python scripts/generate_python_proto.py", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
