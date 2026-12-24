#!/usr/bin/env python3
"""Pictures of `inkluse` in a terminal, on invented data, for the docs.

    python3 scripts/screenshots/terminal.py [--out docs/images]

Builds `inkluse` and the `fixture-vault` example (debug), lets the example
write one night of a synthetic Signal backup folder (invented contacts and
messages, no Signal account) that Signal backed up an hour ago, so the
clocks read fresh, and runs the command line against it on a
computer of its own in a temporary directory: the importer's setup, an
import into a folder vault, then the read and status commands. Each shot is
written as an SVG of a terminal window. Paths of the temporary directory are
shown as `~`.

Needs Rust and what the workspace needs to build (a C compiler, make, perl).
"""

import argparse
import html
import json
import os
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]

# What each picture shows: its file, and the commands as a reader would type
# them. `{phone}` is Signal's backup folder.
SHOTS = [
    (
        "terminal-import.svg",
        [
            ["import", "{phone}"],
        ],
    ),
    (
        "terminal-read.svg",
        [
            ["chats"],
            ["search", "message", "--limit", "5"],
            ["stats", "--by", "chat"],
        ],
    ),
    (
        "terminal-status.svg",
        [
            ["status"],
        ],
    ),
]

# Commands run after a shot, unseen: the sync that brings the import into the
# reader's view.
AFTER = {"terminal-import.svg": [["sync"]]}

FONT = 14
CHAR = FONT * 0.6
LINE = FONT * 1.45
PAD = 18
BAR = 30


def run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
    """Runs a command that must succeed."""
    return subprocess.run(cmd, check=True, text=True, **kw)


def build() -> Path:
    """Builds both programs and returns the target directory."""
    run(["cargo", "build", "--locked", "-p", "inkluse-cli"], cwd=ROOT)
    run(
        ["cargo", "build", "--locked", "-p", "inkluse-mobile", "--example", "fixture-vault"],
        cwd=ROOT,
    )
    meta = run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"], cwd=ROOT, capture_output=True
    )
    return Path(json.loads(meta.stdout)["target_directory"]) / "debug"


def signal_folder(target: Path, work: Path) -> tuple[Path, str]:
    """One night of a synthetic Signal folder, backed up an hour ago: path, recovery key."""
    # Night 1 is backed up a day after the history's start, so the clocks read fresh.
    epoch_ms = int(time.time() * 1000) - (24 + 1) * 3_600_000
    example = subprocess.Popen(
        [
            str(target / "examples" / "fixture-vault"),
            str(work / "fixture"),
            "--epoch-ms",
            str(epoch_ms),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert example.stdin and example.stdout
    first = json.loads(example.stdout.readline())
    example.stdin.write("night 1\n")
    example.stdin.flush()
    example.stdout.readline()
    example.stdin.close()
    if example.wait() != 0:
        sys.exit("fixture-vault failed")
    return Path(first["phone"]), first["recovery_key"]


def private(path: Path, text: str) -> None:
    """Writes a file readable by its owner only."""
    path.write_text(text)
    path.chmod(0o600)


Inkluse = Callable[..., tuple[int, str]]


def computer(target: Path, work: Path, recovery_key: str) -> Inkluse:
    """A computer enrolled as the importer of a new archive in a folder vault."""
    keys = work / "keys"
    keys.mkdir()
    private(keys / "recovery-key", recovery_key)
    config = work / "config.toml"
    config.write_text(
        f'vault = "{work / "vault"}"\n'
        f'state_dir = "{work / "state"}"\n'
        f'local_copy = "{work / "local-copy.db"}"\n'
        f'read_key_from = "file:{keys / "read-key"}"\n'
        f'archive_key_from = "file:{keys / "archive-key"}"\n'
        f'signal_key_from = "file:{keys / "signal-key"}"\n'
    )
    env = {**os.environ, "HOME": str(work), "NO_COLOR": "1"}
    env.pop("XDG_CONFIG_HOME", None)

    def inkluse(args: list[str], check: bool = True) -> tuple[int, str]:
        """Runs `inkluse` on this computer: exit code and everything it printed."""
        done = subprocess.run(
            [str(target / "inkluse"), "--config", str(config), *args],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        if check and done.returncode != 0:
            sys.exit(f"inkluse {' '.join(args)} exited {done.returncode}:\n{done.stdout}")
        return done.returncode, done.stdout

    inkluse(
        [
            "signal-key",
            "derive",
            "--from",
            f"file:{keys / 'recovery-key'}",
            "--to",
            f"file:{keys / 'signal-key'}",
        ]
    )
    inkluse(["init", "--importer", "--archive-key-to", f"file:{keys / 'archive-key'}"])
    inkluse(["read-key", "--to", f"file:{keys / 'read-key'}"])
    return inkluse


def terminal_svg(blocks: list[tuple[str, str]]) -> str:
    """A terminal window showing each command after a prompt, then its output."""
    lines: list[tuple[str, str]] = []
    for command, output in blocks:
        if lines:
            lines.append(("out", ""))
        lines.append(("cmd", command))
        lines.extend(("out", line) for line in output.rstrip("\n").split("\n"))
    cols = max(len(text) + (2 if kind == "cmd" else 0) for kind, text in lines)
    width = round(PAD * 2 + cols * CHAR)
    height = round(BAR + PAD * 2 + len(lines) * LINE)
    rows = []
    for i, (kind, text) in enumerate(lines):
        y = BAR + PAD + (i + 0.8) * LINE
        body = html.escape(text)
        if kind == "cmd":
            body = f'<tspan fill="#7ee787">$ </tspan><tspan fill="#ffffff">{body}</tspan>'
        rows.append(f'<text x="{PAD}" y="{y:.1f}" xml:space="preserve">{body}</text>')
    dots = "".join(
        f'<circle cx="{18 + 20 * i}" cy="{BAR / 2}" r="6" fill="{c}"/>'
        for i, c in enumerate(["#ff5f57", "#febc2e", "#28c840"])
    )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img">\n'
        f'<rect width="{width}" height="{height}" rx="8" fill="#0d1117"/>\n'
        f'<rect width="{width}" height="{BAR}" rx="8" fill="#21262d"/>'
        f'<rect y="{BAR - 8}" width="{width}" height="8" fill="#21262d"/>{dots}\n'
        f'<g font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" '
        f'font-size="{FONT}" fill="#c9d1d9">\n' + "\n".join(rows) + "\n</g>\n</svg>\n"
    )


def main() -> None:
    """Builds, makes the archive and writes every shot."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--out", type=Path, default=ROOT / "docs" / "images")
    out = parser.parse_args().out
    target = build()
    with tempfile.TemporaryDirectory(prefix="inkluse-shots-") as tmp:
        work = Path(tmp)
        phone, recovery_key = signal_folder(target, work)
        inkluse = computer(target, work, recovery_key)
        for name, commands in SHOTS:
            blocks: list[tuple[str, str]] = []
            for args in commands:
                args = [a.replace("{phone}", str(phone)) for a in args]
                _, output = inkluse(args, check=False)
                shown = " ".join(["inkluse", *args]).replace(str(phone), "~/SignalBackups")
                blocks.append((shown, output.replace(str(work), "~")))
            (out / name).write_text(terminal_svg(blocks))
            print(f"wrote {out / name}")
            for args in AFTER.get(name, []):
                inkluse(args)


if __name__ == "__main__":
    main()
