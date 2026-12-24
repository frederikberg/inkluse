"""
The end-to-end proof on invented data, with no Signal account anywhere.

    python proof.py --image <vault image> --e2e <inkluse-e2e> --inkluse <inkluse> --out <dir>

One invented person's Signal folder (tools/fixtures, written night by night) goes through the
phone library (`inkluse-e2e phone`, the calls the apps make) into a vault from the release image
with Postgres and the test issuer; `inkluse` on this machine, configured by nothing but the read
key the phone shows, finds everything again, and the independent reference reader opens the same
archive. Then the owner acts and the states that need a person, and `inkluse import` over the same
folder. The phone apps' own walks (emulator, simulator) are other jobs of the same workflow
(.github/workflows/e2e.yaml).

Every check is a line of `<dir>/summary.md` (also appended to $GITHUB_STEP_SUMMARY) with the code
that owns it when it fails; `<dir>/result.json` holds the same. A check that meets a known defect is
marked expected-to-fail with the defect named, and fails the run once it passes. The run exits
non-zero when any other check failed or a step could not run.
"""

import argparse
import filecmp
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
import tomllib
import traceback
import urllib.request
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import refread  # noqa: E402
from vault import OWNER, Vault  # noqa: E402

# The sign-in an agent's computer uses: a machine identity the owner lets read.
AGENT = "agent"
# A second person on the same vault, invited by its operator (the owner), and a third who tries the
# same invite code after it was used.
FRIEND = "friend"
STRANGER = "stranger"

STEPS = {
    1: "Signal's folder for an invented account: three nights, the third still being written",
    2: "A vault from the release image with Postgres and the test issuer",
    3: (
        "The phone library against that vault: setup, check, first look, "
        "an import ended in media and continued, later nights"
    ),
    4: (
        "inkluse on Linux configured by nothing but the read key; "
        "the reference reader opens the same archive"
    ),
    5: "Owner acts: a new read key, a replacement phone, a lost phone, a redaction",
    6: (
        "States that need a person: a locked read key, the breaker, a rotation elsewhere, "
        "a vault serving an older device list"
    ),
    7: (
        "inkluse import of the same folder gives an archive with equal text, "
        "voice note, edit and media"
    ),
    8: (
        "Running the vault: the operator invites a second person, who creates an archive of their "
        "own; neither reaches the other's"
    ),
}

# Which code a failed check of each kind points at.
SEEDER = "tools/fixtures (the seeder)"
VAULT = "server/ and docker/ (the vault)"
IMPORT = "crates/import, crates/mobile (the phone library)"
CLI = "crates/cli (inkluse)"
CLIENT = "crates/client (reader, owner acts)"
REFREAD = "tools/refdecrypt or spec/format.md (the reference reader)"
PROOF = "scripts/e2e (this proof)"


@dataclass
class Check:
    """One line of the proof."""

    step: int
    what: str
    ok: bool
    owner: str
    detail: str = ""
    # The defect a check is known to meet, when it is.
    defect: str = ""

    @property
    def state(self) -> str:
        """pass, fail, expected failure, or an expected failure that passed."""
        if self.defect:
            return "fail: passes, the defect mark is stale" if self.ok else "expected failure"
        return "pass" if self.ok else "fail"

    @property
    def failed(self) -> bool:
        """Whether this check fails the run."""
        return self.ok == bool(self.defect)


@dataclass
class Proof:
    """The checks so far, the steps that could not run, and the paths everything runs from."""

    out: Path
    e2e: Path
    inkluse: Path
    checks: list[Check] = field(default_factory=list)
    broken: dict[int, str] = field(default_factory=dict)
    started: float = field(default_factory=time.monotonic)
    timings: dict[int, float] = field(default_factory=dict)

    def check(
        self, step: int, what: str, ok: object, owner: str, detail: object = "", defect: str = ""
    ) -> bool:
        """Records one check; returns whether it held."""
        text = detail if isinstance(detail, str) else json.dumps(detail, default=str)[:600]
        c = Check(step, what, bool(ok), owner, text, defect)
        self.checks.append(c)
        print(f"[{step}] {c.state}: {what}" + (f" ({text})" if text and not ok else ""), flush=True)
        return c.ok

    def require(self, step: int, what: str, ok: object, owner: str, detail: object = "") -> None:
        """A check the rest of its step builds on: a failure stops the step."""
        if not self.check(step, what, ok, owner, detail):
            raise Stop(what)

    def run(
        self,
        cmd: list[str],
        *,
        stdin: str | None = None,
        env: dict[str, str] | None = None,
        timeout: int = 1800,
    ) -> "Ran":
        """One command, its output kept beside the summary."""
        log = self.out / "commands.log"
        begin = time.monotonic()
        done = subprocess.run(
            cmd, input=stdin, capture_output=True, text=True, timeout=timeout,
            env={**os.environ, **(env or {})}, check=False,
        )  # fmt: skip
        with log.open("a") as f:
            f.write(
                f"$ {' '.join(cmd)}\n"
                f"# exit {done.returncode} after {time.monotonic() - begin:.1f} s\n"
            )
            f.write(
                done.stdout[-20000:]
                + ("\n# stderr\n" + done.stderr[-20000:] if done.stderr else "")
                + "\n"
            )
        return Ran(done.returncode, done.stdout, done.stderr)


class Stop(Exception):
    """A step cannot go on."""


@dataclass
class Ran:
    """What a command did."""

    code: int
    stdout: str
    stderr: str

    def docs(self) -> list[dict[str, Any]]:
        """Every JSON document on standard output, one per line."""
        out = []
        for line in self.stdout.splitlines():
            line = line.strip()
            if line.startswith("{"):
                out.append(json.loads(line))
        return out

    def doc(self, key: str | None = None) -> dict[str, Any]:
        """The last document, or the last one holding `key` (its value then)."""
        docs = [d for d in self.docs() if key is None or key in d]
        if not docs:
            return {}
        return docs[-1][key] if key else docs[-1]


def plain(v: Any) -> Any:
    """A document with every {"untrusted": …} wrapper taken off."""
    if isinstance(v, dict):
        if set(v) == {"untrusted"}:
            return plain(v["untrusted"])
        return {k: plain(x) for k, x in v.items()}
    if isinstance(v, list):
        return [plain(x) for x in v]
    return v


class World:
    """Everything the steps share: the vault, the folder, the phones and the computers."""

    def __init__(self, p: Proof, vault: Vault) -> None:
        """Paths under the proof's output folder."""
        self.p = p
        self.vault = vault
        # The folder Signal backs up into, chosen before Signal's first backup.
        self.signal = p.out / "phone-folder"
        self.signal.mkdir()
        # Nights an hour apart, ending well before now, so the archive reads as fresh.
        hour = 3_600_000
        self.epoch_ms = (int(time.time() * 1000) // hour - 14) * hour
        self.night = 0
        self.archive_key = p.out / "keys" / "archive-key"
        self.recovery_key = p.out / "keys" / "recovery-key"
        self.archive_key.parent.mkdir(parents=True, exist_ok=True)
        self.nights: dict[int, dict[str, Any]] = {}
        # Device ids of the phones, the archive's owner anchor (hex), the computers.
        self.devices: dict[str, str] = {}
        self.anchor = ""
        self.computers: dict[str, Computer] = {}
        # The seeder's busy-night options, once a night was busy.
        self.busy: list[str] = []

    # Signal's folder

    def seed(self, night: int, shape: str = "complete", plant: str | None = None) -> dict[str, Any]:
        """Signal writes night `night`."""
        cmd = [
            str(self.p.e2e),
            "seed",
            str(self.signal),
            "--epoch-ms",
            str(self.epoch_ms),
            "--night",
            str(night),
            "--shape",
            shape,
        ]
        if plant:
            cmd += ["--plant", plant]
        r = self.p.run(cmd + self.busy)
        if r.code != 0:
            raise Stop(f"the seeder failed on night {night}: {r.stderr[-300:]}")
        n = r.doc()
        self.recovery_key.write_text(n["recovery_key"])
        if night == 0:
            return n
        self.nights[night] = n
        self.night = max(self.night, night)
        return n

    def seed_file(self, message: int, out: Path) -> dict[str, Any]:
        """The file Signal received for `message`, as the seeder made it."""
        r = self.p.run(
            [
                str(self.p.e2e),
                "seed-file",
                str(self.signal),
                "--epoch-ms",
                str(self.epoch_ms),
                "--night",
                "1",
                "--message",
                str(message),
                "--out",
                str(out),
            ]
        )
        if r.code != 0:
            raise Stop(f"seed-file failed: {r.stderr[-300:]}")
        return r.doc()

    def newest(self) -> str:
        """The unique word of the newest message of the newest night written."""
        return tag(self.nights[self.night]["newest_message"])

    # Phones

    def phone(self, name: str, *args: str, timeout: int = 1800) -> Ran:
        """One act of the phone library on phone `name`."""
        return self.p.run(
            [str(self.p.e2e), "phone", str(self.p.out / "phones" / name), *args], timeout=timeout
        )

    def setup(
        self, name: str, *, create: bool = False, others: list[str] | None = None
    ) -> dict[str, Any]:
        """Setup of phone `name` with the owner's sign-in."""
        (self.p.out / "phones" / name).mkdir(parents=True, exist_ok=True)
        args = [
            "setup", "--vault", self.vault.url, "--token-file", str(self.vault.token(OWNER)),
            "--archive-key-file", str(self.archive_key),
            "--recovery-key-file", str(self.recovery_key),
        ]  # fmt: skip
        if create:
            args.append("--create")
        for o in others or []:
            args += ["--other", o]
        r = self.phone(name, *args)
        if r.code != 0:
            raise Stop(f"setup of {name} failed: {r.stdout[-400:]} {r.stderr[-400:]}")
        return r.doc("setup")

    def import_(self, name: str, *extra: str) -> tuple[dict[str, Any], dict[str, Any], Ran]:
        """One run of phone `name` over Signal's folder: outcome, status, the run."""
        r = self.phone(name, "run", "--folder", str(self.signal), *extra)
        return r.doc("outcome"), r.doc("status"), r

    def describe(self, name: str) -> dict[str, Any]:
        """The archive as phone `name`'s read key opens it."""
        r = self.phone(name, "describe")
        if r.code != 0:
            raise Stop(f"describe failed: {r.stderr[-300:]}")
        return r.doc("describe")

    def look(self, name: str) -> dict[str, Any]:
        """The archive's devices as the archive key shows them."""
        return self.phone(name, "look", "--archive-key-file", str(self.archive_key)).doc("archive")

    def read_key(self, name: str, to: str) -> Path:
        """Copies phone `name`'s read key into a file, as its Copy button does."""
        path = self.p.out / "keys" / to
        self.phone(name, "read-key", "--to", str(path))
        return path

    # Computers

    def computer(
        self, name: str, subject: str, read_key: Path | None = None, **settings: Any
    ) -> "Computer":
        """A computer running inkluse with its own state, signed in as `subject`."""
        return Computer(self, name, subject, read_key, settings)


class Computer:
    """inkluse with a configuration file of its own."""

    def __init__(
        self, w: World, name: str, subject: str, read_key: Path | None, settings: dict[str, Any]
    ) -> None:
        """Writes the configuration: where the keys and the sign-in come from, nothing else."""
        self.w = w
        self.dir = w.p.out / "computers" / name
        self.dir.mkdir(parents=True, exist_ok=True)
        self.config = self.dir / "config.toml"
        self.settings = {
            "token_from": f"file:{w.vault.token(subject)}",
            "local_copy": str(self.dir / "local-copy.db"),
            "state_dir": str(self.dir / "state"),
            **({"read_key_from": f"file:{read_key}"} if read_key else {}),
            **settings,
        }
        self.write()

    def write(self) -> None:
        """The configuration file from the settings."""
        lines = [f"{k} = {json.dumps(v)}" for k, v in self.settings.items()]
        self.config.write_text("\n".join(lines) + "\n")

    def set(self, **settings: Any) -> None:
        """Changes settings."""
        self.settings.update(settings)
        self.write()

    def run(self, *args: str, timeout: int = 1800) -> Ran:
        """One inkluse command with --json."""
        return self.w.p.run(
            [str(self.w.p.inkluse), "--config", str(self.config), "--json", *args], timeout=timeout
        )

    def sql(self, query: str) -> list[dict[str, Any]]:
        """Rows of one read-only query over the documented views."""
        r = self.run("sql", query)
        d = plain(r.doc())
        if r.code != 0 or "rows" not in d:
            raise Stop(f"sql failed ({r.code}): {r.stdout[-300:]} {r.stderr[-300:]}")
        cols = d["columns"]
        return [
            dict(zip(cols, row, strict=True)) if isinstance(row, list) else row for row in d["rows"]
        ]

    def search(self, term: str) -> list[dict[str, Any]]:
        """The messages a search finds."""
        r = self.run("search", term)
        return [plain(x) for x in r.doc().get("results", [])]


def signal_text(i: int) -> str:
    """The text the seeder gives message `i` (tools/fixtures signal_folder::signal_text)."""
    return f"synthetic signal message {i} s{i:07}"


def edited_text(i: int) -> str:
    """The text of message `i` after its edit (tools/fixtures signal_folder::edited_text)."""
    return f"{signal_text(i)} corrected"


def tag(i: int) -> str:
    """The word of message `i`'s text that no other message has."""
    return f"s{i:07}"


# Step 1 checks run as the nights are written; they are the seeder's.


def check_night(p: Proof, n: dict[str, Any], night: int, *, messages: int) -> None:
    """What every written night must hold."""
    p.check(
        1,
        f"night {night}: {n['messages']} messages in {n['chats']} chats, snapshot {n['snapshot']}",
        n["messages"] == messages,
        SEEDER,
        n["messages"],
    )


def step2(p: Proof, w: World) -> None:
    """The vault answers, from the image built for this commit."""
    r = p.run(["curl", "-sf", f"{w.vault.url}/api/auth/config"])
    p.require(
        2,
        "the vault serves its sign-in configuration",
        r.code == 0 and "issuer" in r.stdout,
        VAULT,
        r.stdout[:300],
    )
    p.check(
        2,
        "the vault refuses a request without a token",
        p.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", f"{w.vault.url}/api/v1/tenants"]
        ).stdout
        == "401",
        VAULT,
    )
    p.check(
        2,
        "Postgres holds the vault's schema",
        "tenants" in w.vault.sql("SELECT tablename FROM pg_tables WHERE schemaname='public'"),
        VAULT,
    )


def step3(p: Proof, w: World) -> None:
    """The phone library through setup, check, first look and three nights."""
    # Backups switched on in Signal: its recovery key, no backup yet.
    w.seed(0)
    s = w.setup("phone-1", create=True)
    p.require(
        3,
        "setup on a new sign-in finds no archive, creates one and enrols the phone (generation 1)",
        s["archives_before"] == [] and not s["before"]["exists"] and s["generation"] == 1,
        IMPORT,
        s,
    )
    w.devices["phone-1"] = s["device_id"]
    w.anchor = s["anchor"]

    out, status, _ = w.import_("phone-1", "--check")
    p.check(
        3,
        "a check before Signal's first backup waits for it",
        (out.get("result"), out.get("reason")) == ("waiting", "no_backup"),
        IMPORT,
        out,
    )

    one = w.seed(1)
    check_night(p, one, 1, messages=20_000)
    attachments = one["attachments"]
    video = next(a for a in attachments if a["message"] == one["video_message"])
    p.check(
        1,
        f"night 1: {len(attachments)} attachments, "
        f"{sum(a['on_phone'] for a in attachments)} on the phone",
        100 <= len(attachments) < 1000,
        SEEDER,
    )
    p.check(
        1,
        f"night 1: one large video of {video['size'] >> 20} MiB on the newest message",
        video["size"] >= 64 << 20 and video["on_phone"],
        SEEDER,
        video,
    )
    sparse = w.signal / "SignalBackups"
    p.check(
        1,
        "Signal's folder holds the snapshot, its manifest and the files",
        (sparse / one["snapshot"] / "files").exists(),
        SEEDER,
    )

    out, _, _ = w.import_("phone-1", "--check")
    look = out.get("report", {}).get("first_look") or {}
    on_phone = [a for a in attachments if a["on_phone"]]
    p.check(
        3,
        f"the check's first look: {look.get('messages')} messages, {look.get('chats')} chats, "
        f"{look.get('attachments')} attachments",
        look.get("messages") == 20_000
        and look.get("chats") == one["chats"]
        and look.get("attachments") == len(attachments),
        IMPORT,
        look,
    )
    p.check(3, "the check uploads nothing", w.describe("phone-1")["identities"] == [], IMPORT)

    # Start import; the app is ended inside the video's upload.
    # The phone reports media progress per file, so the app is ended once the first file, the
    # video (newest message first), is stored.
    out, _, r = w.import_("phone-1", "--end-in-media-after", "1")
    ended = r.doc("ended")
    p.check(
        3,
        f"the import is ended in the middle of media, after {ended.get('bytes_sent', 0) >> 20} MiB",
        r.code == 137
        and ended.get("phase") == "media"
        and ended.get("bytes_sent") == video["size"],
        IMPORT,
        {"code": r.code, "ended": ended},
    )
    out, status, _ = w.import_("phone-1")
    report = out.get("report", {})
    media_bytes = sum(a["size"] for a in on_phone)
    p.require(
        3,
        "the next run continues it to ok",
        out.get("result") == "ok",
        VAULT if str(out.get("reason")).startswith("vault") else IMPORT,
        {"outcome": out, "vault_log": w.vault.last_error()},
    )
    p.check(
        3,
        f"and sends the other {report.get('bytes_sent', 0) >> 20} MiB, not the video again",
        report.get("bytes_sent", 0) == media_bytes - video["size"],
        IMPORT,
        report,
    )
    d1 = w.describe("phone-1")
    p.check(
        3,
        f"the archive holds {len(d1['media'])} files, every one on the phone, and verifies",
        set(d1["media"]) == {a["plaintext_hash"] for a in on_phone} and d1["findings"] == 0,
        IMPORT,
        {k: d1[k] for k in ("findings", "entries_by_device")},
    )
    p.check(
        3,
        "the local status after the first import: ok, nothing waits, nothing needs the person",
        status.get("last_result") == "ok"
        and status["notify"]["needs_you"] is None
        and status["waiting"]["media_bytes"] == 0,
        IMPORT,
        status,
    )

    def files() -> int:
        return sum(1 for f in (sparse / "files").rglob("*") if f.is_file())

    before = files()
    two = w.seed(2)
    check_night(p, two, 2, messages=20_005)
    on_phone_two = sum(a["on_phone"] for a in two["attachments"])
    p.check(
        1,
        "night 2: renumbered, 3 messages changed, 4 only read, 1 late download",
        len(two["changed"]) == 3 and len(two["volatile"]) == 4 and two["late_download"] is not None,
        SEEDER,
        {k: two[k] for k in ("changed", "volatile", "late_download")},
    )
    p.check(
        1,
        f"night 2: every one of its {on_phone_two} files under a new local key (a new file name)",
        files() - before == on_phone_two,
        SEEDER,
        {"before": before, "after": files()},
    )
    out, status, _ = w.import_("phone-1")
    report = out.get("report", {})
    p.check(
        3,
        "night 2 (nightly run): ok, 5 new and 4 changed messages (one the late download), one file",
        out.get("result") == "ok"
        and report.get("messages_new") == 5
        and report.get("messages_changed") == 4
        and report.get("media_uploaded") == 1,
        IMPORT,
        report,
    )

    three = w.seed(3, "ios-writing")
    p.check(
        1,
        "night 3 while iOS's Signal writes it: no manifest yet, a new photo not written yet",
        not (sparse / three["snapshot"] / "files").exists(),
        SEEDER,
    )
    out, status, _ = w.import_("phone-1")
    p.check(
        3,
        "night 3 while Signal still writes it: its text imported, its photo waits for Signal",
        out.get("result") in ("ok", "ok_media_waiting")
        and out["report"]["messages_new"] == 5
        and status["waiting"]["media_bytes_for_signal"] > 0,
        IMPORT,
        {"outcome": out, "status": status},
    )
    p.check(
        3,
        "and the phone says Signal is still writing it",
        out.get("reason") == "signal_still_writing",
        IMPORT,
        out,
    )
    w.seed(3)
    out, status, _ = w.import_("phone-1")
    p.check(
        3,
        "night 3 once Signal finished: ok, its photo stored, nothing waits",
        out.get("result") == "ok"
        and out["report"]["media_uploaded"] == 1
        and status["waiting"]["media_bytes"] == 0,
        IMPORT,
        {"outcome": out, "status": status},
    )

    four = w.seed(4, "android-writing")
    p.check(
        1,
        "night 4 while Android's Signal writes it: under a -tmp name",
        four["snapshot"].endswith("-tmp"),
        SEEDER,
        four["snapshot"],
    )
    out, _, _ = w.import_("phone-1")
    p.check(
        3,
        "night 4 in Android's shape is reported as still being written",
        out.get("reason") == "signal_still_writing",
        IMPORT,
        out,
    )
    # Signal renames the folder once it is written.
    shutil.rmtree(sparse / four["snapshot"])
    w.seed(4)
    out, status, _ = w.import_("phone-1")
    p.check(
        3,
        "night 4 once Signal finished: ok, nothing waits",
        out.get("result") == "ok" and status["waiting"]["media_bytes"] == 0,
        IMPORT,
        {"outcome": out, "status": status},
    )


def step4(p: Proof, w: World) -> None:
    """inkluse configured by the read key alone; the reference reader."""
    rk = w.read_key("phone-1", "read-key-phone")
    owner = w.computer("owner", OWNER, rk, archive_key_from=f"file:{w.archive_key}")
    r = owner.run("sync")
    p.require(4, "the owner's computer syncs with the read key", r.code == 0, CLI, r.stderr[-300:])
    r = owner.run("members", "add", AGENT, "--reader")
    p.require(
        4,
        "the owner lets the agent's sign-in read (members add --reader)",
        r.code == 0,
        CLI,
        r.stdout[-300:] + r.stderr[-300:],
    )

    agent = w.computer("agent", AGENT, rk)
    w.computers.update(agent=agent, owner=owner)
    r = agent.run("sync")
    d = r.doc()
    p.require(
        4,
        "the first sync with nothing but the read key configures the computer",
        r.code == 0 and d.get("configured") is True,
        CLI,
        d or r.stderr[-300:],
    )
    written = (
        (agent.dir / "state" / "archive.toml").read_text()
        if (agent.dir / "state" / "archive.toml").exists()
        else ""
    )
    p.check(
        4,
        "it wrote the vault and the anchor it read from the key",
        w.vault.url in written and "inkluse-anchor-1" in written,
        CLI,
        written,
    )
    p.check(
        4,
        "the sync verified everything (no findings)",
        d.get("findings") in ([], 0, None),
        CLI,
        d.get("findings"),
    )

    planted = 12_345
    found = agent.search(tag(planted))
    bodies = [f.get("body") or f.get("message", {}).get("body") for f in found]
    p.check(
        4,
        f'a search finds the planted sentence "{signal_text(planted)}"',
        bodies == [signal_text(planted)],
        CLI,
        found[:2],
    )

    video_message = w.nights[1]["video_message"]
    rows = agent.sql(
        f"SELECT m.id AS id FROM messages m WHERE m.body = '{signal_text(video_message)}'"
    )
    planted_file = p.out / "planted-video"
    w.seed_file(video_message, planted_file)
    got = p.out / "media-get-video"
    r = agent.run("media", "get", str(rows[0]["id"]) if rows else "0", "--out", str(got))
    p.check(
        4,
        "media get writes the video byte for byte as Signal received it",
        r.code == 0 and got.exists() and filecmp.cmp(planted_file, got, shallow=False),
        CLI,
        r.stderr[-300:],
    )

    voice_message = w.nights[1]["voice_message"]
    voice = next(a for a in w.nights[1]["attachments"] if a["message"] == voice_message)
    notes = agent.sql(
        "SELECT a.message AS message, a.idx AS idx, a.content_type AS content_type, "
        "a.duration_s AS duration_s, a.size AS size, a.in_archive AS in_archive "
        "FROM attachments a WHERE a.role = 'voice_message'"
    )
    p.check(
        4,
        "the voice note is found as a voice note: one audio file, its length, held in the archive",
        len(notes) == 1
        and notes[0]["content_type"] == "audio/aac"
        and notes[0]["duration_s"] == w.nights[1]["voice_seconds"]
        and notes[0]["size"] == voice["size"]
        and notes[0]["in_archive"],
        CLI,
        notes,
    )
    planted_voice = p.out / "planted-voice"
    w.seed_file(voice_message, planted_voice)
    got = p.out / "media-get-voice"
    r = agent.run(
        "media", "get", str(notes[0]["message"]) if notes else "0",
        "--index", str(notes[0]["idx"]) if notes else "0", "--out", str(got),
    )  # fmt: skip
    p.check(
        4,
        "media get writes the voice note byte for byte as Signal received it",
        r.code == 0 and got.exists() and filecmp.cmp(planted_voice, got, shallow=False),
        CLI,
        r.stderr[-300:],
    )

    edited_message = w.nights[1]["edited_message"]
    rows = agent.sql(
        "SELECT id, sent_ms, edited_ms, body FROM messages "
        f"WHERE body IN ('{signal_text(edited_message)}', '{edited_text(edited_message)}')"
    )
    p.check(
        4,
        "the edited message reads with its latest text, once, and says when it was edited",
        len(rows) == 1
        and rows[0]["body"] == edited_text(edited_message)
        and (rows[0]["edited_ms"] or 0) > rows[0]["sent_ms"],
        CLI,
        rows,
    )
    versions = (
        agent.sql(
            f"SELECT idx, sent_ms, body FROM revisions WHERE message = {rows[0]['id']} ORDER BY idx"
        )
        if len(rows) == 1
        else []
    )
    p.check(
        4,
        "and its earlier revision, the original text at the original's sent time",
        len(rows) == 1
        and versions
        == [{"idx": 0, "sent_ms": rows[0]["sent_ms"], "body": signal_text(edited_message)}],
        CLI,
        versions,
    )
    found = agent.search(tag(edited_message))
    p.check(
        4,
        "a search finds the edited message by its latest text",
        [f.get("body") or f.get("message", {}).get("body") for f in found]
        == [edited_text(edited_message)],
        CLI,
        found[:2],
    )

    r = agent.run("verify", "--chains")
    p.check(
        4,
        "verify --chains: every stream verifies with no key",
        r.code == 0,
        CLI,
        r.stdout[-400:] + r.stderr[-300:],
    )
    r = agent.run("verify", "--blobs", "--all")
    p.check(
        4,
        "verify --blobs --all: every file the local copy names is stored and hashes right",
        r.code == 0,
        CLI,
        r.stdout[-400:] + r.stderr[-300:],
    )

    r = agent.run("status")
    st = r.doc()
    memory = sorted(x.name for x in (agent.dir / "state").iterdir())
    p.check(4, "status is healthy", r.code == 0 and st.get("outcome") in ("ok", "healthy"), CLI, st)
    p.check(4, "status wrote its memory", any("memory" in x for x in memory), CLI, memory)

    mirror = p.out / "mirror"
    r = agent.run("mirror", "--to", str(mirror))
    p.require(4, "mirror copies the archive into a folder vault", r.code == 0, CLI, r.stderr[-300:])
    try:
        ref: dict[str, Any] = refread.main(mirror, rk)
    except Exception as e:  # noqa: BLE001 — every failure of the reader is the check's result
        ref = {"error": f"{type(e).__name__}: {e}"}
    rust = w.describe("phone-1")
    p.check(
        4,
        f"the reference reader opens the same archive: {len(ref.get('identities', []))} "
        f"observations, {len(ref.get('media', []))} files "
        f"({ref.get('media_bytes', 0) >> 20} MiB), equal to what the Rust reader opens",
        "error" not in ref
        and ref["identities"] == rust["identities"]
        and ref["media"] == rust["media"]
        and not ref["unreadable"],
        REFREAD,
        {k: v for k, v in ref.items() if k not in ("identities", "media")},
    )
    p.check(
        4,
        "the reference reader reads the same voice note and the same edit out of the observations",
        ref.get("voice_notes") == [voice["plaintext_hash"]]
        and ref.get("edits") == [[edited_text(edited_message), [signal_text(edited_message)]]],
        REFREAD,
        {k: ref.get(k) for k in ("voice_notes", "edits")},
    )


def step7(p: Proof, w: World) -> None:
    """inkluse import of the same folder into an archive of its own."""
    agent = w.computers["agent"]
    keys = p.out / "keys"
    importer = w.computer("importer", OWNER, keys / "read-key-importer", vault=w.vault.url,
                          archive_key_from=f"file:{keys / 'archive-key-importer'}",
                          signal_key_from=f"file:{keys / 'signal-key'}")  # fmt: skip
    r = importer.run(
        "init", "--importer", "--archive-key-to", f"file:{keys / 'archive-key-importer'}"
    )
    p.require(
        7,
        "init --importer creates a second archive and enrols this computer",
        r.code == 0,
        CLI,
        r.stdout[-300:] + r.stderr[-300:],
    )
    r = importer.run(
        "signal-key",
        "derive",
        "--from",
        f"file:{w.recovery_key}",
        "--to",
        f"file:{keys / 'signal-key'}",
    )
    p.require(7, "signal-key derive makes Signal's backup key", r.code == 0, CLI, r.stderr[-300:])
    r = importer.run("read-key", "--to", f"file:{keys / 'read-key-importer'}")
    p.require(
        7, "read-key issues the importer archive's read key", r.code == 0, CLI, r.stderr[-300:]
    )
    r = importer.run("import", str(w.signal))
    d = r.doc()
    p.require(
        7,
        "inkluse import over the same folder: ok",
        r.code == 0 and d.get("result") == "ok",
        CLI,
        d or r.stderr[-300:],
    )

    exports = {}
    for name, c in (("phones", agent), ("importer", importer)):
        dest = p.out / f"export-{name}"
        r = c.run("export", "--plain", str(dest))
        p.require(7, f"export --plain of the {name}' archive", r.code == 0, CLI, r.stderr[-300:])
        exports[name] = dest
    cols = (
        "chat, author, sent_ms, edited_ms, received_ms, direction, kind, body, "
        "quote_author, quote_sent_ms, quote_text, attachments, reactions, deleted"
    )
    texts = {}
    for name, dest in exports.items():
        with sqlite3.connect(dest / "archive.sqlite") as db:
            texts[name] = db.execute(
                f"SELECT {cols} FROM messages ORDER BY chat, author, sent_ms"
            ).fetchall()
    a, b = texts["phones"], texts["importer"]
    p.check(
        7,
        f"the text is equal: {len(a)} messages, every field the messages view shows",
        a == b,
        CLI,
        {
            "phones": len(a),
            "importer": len(b),
            "first_difference": next((x for x in zip(a, b, strict=False) if x[0] != x[1]), None),
        },
    )
    # Attachments and revisions by their message's identity, not by either archive's own ids.
    by_message = (
        "JOIN messages m ON m.id = {t}.message ORDER BY m.chat, m.author, m.sent_ms, {t}.idx"
    )
    kinds: dict[str, dict[str, list[Any]]] = {}
    for name, dest in exports.items():
        with sqlite3.connect(dest / "archive.sqlite") as db:
            kinds[name] = {
                "attachments": db.execute(
                    "SELECT m.chat, m.author, m.sent_ms, a.idx, a.role, a.content_type, "
                    "a.file_name, a.size, a.width, a.height, a.duration_s, a.in_archive "
                    "FROM attachments a " + by_message.format(t="a")
                ).fetchall(),
                "revisions": db.execute(
                    "SELECT m.chat, m.author, m.sent_ms, r.idx, r.sent_ms, r.body FROM revisions r "
                    + by_message.format(t="r")
                ).fetchall(),
            }
    ours, theirs = kinds["phones"], kinds["importer"]
    p.check(
        7,
        f"the attachments are equal, the voice note among them: {len(ours['attachments'])} rows",
        ours["attachments"] == theirs["attachments"]
        and sum(1 for row in ours["attachments"] if row[4] == "voice_message") == 1,
        CLI,
        {k: len(v) for k, v in kinds.items()},
    )
    p.check(
        7,
        "the revisions are equal: the one edit's original",
        ours["revisions"] == theirs["revisions"]
        and [row[5] for row in ours["revisions"]] == [signal_text(w.nights[1]["edited_message"])],
        CLI,
        {k: v["revisions"] for k, v in kinds.items()},
    )
    files = {
        name: Counter(
            hashlib.sha256(f.read_bytes()).hexdigest()
            for f in (dest / "media").rglob("*")
            if f.is_file()
        )
        for name, dest in exports.items()
    }
    p.check(
        7,
        f"the media are equal: {sum(files['phones'].values())} files",
        files["phones"] == files["importer"] and files["phones"],
        CLI,
        {k: sum(v.values()) for k, v in files.items()},
    )


def step5(p: Proof, w: World) -> None:
    """New read key, replacement phone, lost phone, redaction."""
    agent, owner = w.computers["agent"], w.computers["owner"]

    # A new read key on the phone: a new generation.
    r = w.phone("phone-1", "rotate", "--archive-key-file", str(w.archive_key))
    p.require(
        5,
        "the phone makes a new read key (a new generation)",
        r.code == 0 and r.doc().get("read_key_generations") == 2,
        IMPORT,
        r.stdout[-300:],
    )
    w.seed(w.night + 1)
    out, _, _ = w.import_("phone-1")
    p.check(
        5,
        "the phone imports the next night under the new generation",
        out.get("result") == "ok" and out["report"]["messages_new"] == 5,
        IMPORT,
        out,
    )
    r = agent.run("sync")
    line = (
        "inkluse: this read key cannot read the archive's current generation; "
        "copy the new one from the phone app"
    )
    p.check(
        5,
        "the old read key is refused with the stated line (exit 11)",
        r.code == 11 and r.stderr.strip() == line,
        CLI,
        {"code": r.code, "stderr": r.stderr.strip()},
    )
    new = w.read_key("phone-1", "read-key-phone-2")
    agent.set(read_key_from=f"file:{new}")
    owner.set(read_key_from=f"file:{new}")
    r = agent.run("sync")
    p.check(
        5,
        "the new read key reads on, the night under the new generation included",
        r.code == 0 and agent.search(w.newest()),
        CLI,
        r.stderr[-300:],
    )

    # A second phone replaces the first.
    p1 = w.devices["phone-1"]
    before = len(agent.sql("SELECT id FROM messages"))
    s = w.setup("phone-2", others=[f"{p1}=stop"])
    p2 = w.devices["phone-2"] = s["device_id"]
    look = {d["id"]: d for d in w.look("phone-2")["devices"]}
    first = look.get(p1, {})
    p.check(
        5,
        "a replacement phone enrols; the first is not watched and not revoked",
        first.get("watched") is False
        and first.get("revoked") is False
        and look.get(p2, {}).get("watched") is True,
        CLIENT,
        look,
    )
    r = agent.run("sync")
    after = len(agent.sql("SELECT id FROM messages"))
    p.check(
        5,
        "nothing is retracted: every message stays",
        r.code == 0 and before == after,
        CLIENT,
        {"before": before, "after": after},
    )
    st = agent.run("status").doc()
    p.check(
        5,
        "status no longer judges the first phone",
        p1 in json.dumps(st)
        and "not_judged" in json.dumps([d for d in st.get("devices", []) if p1 in json.dumps(d)]),
        CLI,
        st.get("devices"),
    )
    out, _, _ = w.import_("phone-2")
    p.check(
        5,
        "the replacement phone's first import of the same folder writes no message again",
        out.get("result") == "ok"
        and out["report"]["messages_new"] == 0
        and out["report"]["messages_changed"] == 0,
        IMPORT,
        out,
    )

    # The second phone is lost after a busy night whose run the system cut short in media. A
    # writer uploads a batch when it fills or its epoch closes, and closes every full epoch with a
    # seal, so what reached the vault is sealed and what did not stayed on the phone. That records
    # after a lost device's last seal stop counting is proven exactly in the Rust tests
    # crates/client/tests/reader.rs a_revoked_stream_counts_only_up_to_its_seal and
    # crates/replica/tests/sync.rs a_revocation_seen_late_retracts_what_followed_the_seal.
    busy = 9000
    w.busy = ["--busy-night", str(w.night + 1), "--busy-messages", str(busy)]
    agent.run("sync")

    def count() -> int:
        rows = agent.sql("SELECT count(*) AS n FROM messages")
        return int(rows[0]["n"]) if rows else -1

    before = count()
    w.seed(w.night + 1)
    out, _, r = w.import_("phone-2", "--cancel-in-media")
    second: dict[str, Any] = next((d for d in w.look("phone-2")["devices"] if d["id"] == p2), {})
    agent.run("sync")
    stored = count() - before
    p.check(
        5,
        f"a busy night's run cut short in media: {stored} of its {busy + 5} messages reached the "
        "vault, all of them under a seal",
        out.get("result") == "unfinished"
        and 0 < stored < busy + 5
        and second.get("records_after_last_seal") == 0,
        IMPORT,
        {"outcome": out, "device": second},
    )
    s = w.setup("phone-3", others=[f"{p2}=revoke"])
    w.devices["phone-3"] = s["device_id"]
    look = {d["id"]: d for d in w.look("phone-3")["devices"]}
    p.check(
        5,
        "a third phone marks it lost: revoked, a new generation",
        look.get(p2, {}).get("revoked") is True and s["generation"] == 3,
        CLIENT,
        {"generation": s["generation"], "lost": look.get(p2)},
    )
    rk3 = w.read_key("phone-3", "read-key-phone-3")
    agent.set(read_key_from=f"file:{rk3}")
    owner.set(read_key_from=f"file:{rk3}")
    r = agent.run("sync")
    p.check(
        5,
        "what the lost phone sealed keeps counting",
        r.code == 0 and count() == before + stored,
        CLIENT,
        {"before": before, "stored": stored, "now": count(), "stderr": r.stderr[-300:]},
    )
    out, _, _ = w.import_("phone-2")
    r = agent.run("sync")
    p.check(
        5,
        "the lost phone's next run writes nothing that counts",
        out.get("result") == "failed" and r.code == 0 and count() == before + stored,
        IMPORT,
        {"outcome": out, "now": count()},
    )
    out, _, _ = w.import_("phone-3")
    r = agent.run("sync")
    p.check(
        5,
        "the new phone imports the rest of that night: every one of its messages is archived",
        out.get("result") == "ok"
        and out["report"]["messages_new"] == busy + 5 - stored
        and r.code == 0
        and count() == before + busy + 5,
        IMPORT,
        {"outcome": out, "before": before, "now": count()},
    )

    # A redaction from the command line.
    target = 101
    rows = agent.sql(
        f"SELECT chat, author, sent_ms FROM messages WHERE body = '{signal_text(target)}'"
    )
    p.require(5, "the message to redact is in the local copy", len(rows) == 1, CLI, rows)
    m = rows[0]
    r = owner.run("sync")
    r = owner.run(
        "redact",
        "--chat",
        m["chat"],
        "--author",
        m["author"],
        "--sent-ms",
        str(m["sent_ms"]),
        "--yes",
    )
    p.require(
        5, "inkluse redact signs the redaction", r.code == 0, CLI, r.stdout[-300:] + r.stderr[-300:]
    )
    agent.run("sync")
    p.check(
        5, "the redacted message is gone from the local copy", agent.search(tag(target)) == [], CLI
    )
    w.seed(w.night + 1)
    out, _, _ = w.import_("phone-3")
    agent.run("sync")
    p.check(
        5,
        "the next night's import does not bring it back",
        out.get("result") == "ok" and agent.search(tag(target)) == [],
        IMPORT,
        out,
    )


def step6(p: Proof, w: World) -> None:
    """A locked key, a rotation from the command line, the breaker, a vault serving the past."""
    agent, owner = w.computers["agent"], w.computers["owner"]
    keyed = agent.settings["read_key_from"]
    agent.set(read_key_from="cmd:exit 5")
    r = agent.run("sync")
    p.check(
        6,
        "a locked read key: exit 9 and the line to act on",
        r.code == 9
        and r.stderr.strip()
        == "inkluse: The read key is locked. Ask for it (the key command exited 5).",
        CLI,
        {"code": r.code, "stderr": r.stderr.strip()},
    )
    agent.set(read_key_from=keyed)

    # A rotation from the command line; the phone asks for the archive key and goes on.
    rk = p.out / "keys" / "read-key-rotated"
    r = owner.run("rotate", "--yes", "--read-key-to", f"file:{rk}")
    p.require(
        6,
        "inkluse rotate starts a new generation",
        r.code == 0,
        CLI,
        r.stdout[-300:] + r.stderr[-300:],
    )
    w.seed(w.night + 1)
    out, status, _ = w.import_("phone-3")
    p.check(
        6,
        "the phone's next run asks for the archive key (rotated elsewhere)",
        out.get("reason") == "rotated_elsewhere"
        and status["notify"]["needs_you"] == "rotated_elsewhere",
        IMPORT,
        out,
    )
    r = w.phone("phone-3", "issue-read-key", "--archive-key-file", str(w.archive_key))
    out, _, _ = w.import_("phone-3")
    p.check(
        6,
        "given the archive key, it continues",
        r.code == 0 and out.get("result") == "ok",
        IMPORT,
        out,
    )
    agent.set(read_key_from=f"file:{rk}")
    owner.set(read_key_from=f"file:{rk}")
    r = agent.run("sync")
    p.check(
        6,
        "the rotated read key reads what the phone wrote after the rotation",
        r.code == 0 and agent.search(w.newest()),
        CLI,
        r.stderr[-300:],
    )

    # A field Signal would rewrite every night.
    w.seed(w.night + 1, plant="date-received")
    out, status, _ = w.import_("phone-3")
    b = out.get("report", {}).get("breaker") or {}
    p.check(
        6,
        f"a planted nightly-changing field trips the breaker "
        f"({b.get('changed')} of {b.get('known')} known messages)",
        (out.get("result"), out.get("reason")) == ("failed", "breaker")
        and status["notify"]["needs_you"] == "breaker",
        IMPORT,
        out,
    )
    agent.run("sync")
    r = agent.run("debug", "changed")
    paths = r.doc().get("paths", [])
    p.check(
        6,
        "debug changed names the planted field's path and nothing else",
        r.code == 0
        and [(x["path"], x["field"]) for x in paths]
        == [("ChatItem.IncomingMessageDetails.1", "dateReceived")],
        CLI,
        r.doc(),
    )
    sample = r.doc().get("messages")
    p.check(
        6,
        f"only the breaker's sample was uploaded ({sample} messages)",
        isinstance(sample, int) and 0 < sample < (b.get("changed") or 0),
        IMPORT,
        r.doc().get("breakers"),
    )
    out, status, _ = w.import_("phone-3", "--past-breaker")
    p.check(
        6,
        "Import anyway completes",
        out.get("result") == "ok" and status["notify"]["needs_you"] is None,
        IMPORT,
        out,
    )

    # The vault serves an older device list.
    r = agent.run("status")
    p.require(6, "status is healthy before the vault lies", r.code == 0, CLI, r.doc())
    tenant = f"(SELECT pk FROM tenants WHERE owner_anchor = decode('{w.anchor}', 'hex'))"
    newest = w.vault.sql(
        f"SELECT max(version) FROM statements "
        f"WHERE tenant_pk = {tenant} AND statement_class = 'directory'"
    )
    w.vault.sql(
        f"DELETE FROM statements WHERE tenant_pk = {tenant} "
        f"AND statement_class = 'directory' AND version = {int(newest)}"
    )
    r = agent.run("status")
    st = r.doc()
    p.check(
        6,
        f"a vault serving device list {int(newest) - 1} below the remembered {newest}: "
        "status alarms",
        r.code in (6, 7) and st.get("alarms"),
        CLI,
        {"code": r.code, "alarms": st.get("alarms")},
    )


def tenants_of(w: World, subject: str) -> list[str]:
    """The tenant ids the vault lists for `subject` (listTenants)."""
    request = urllib.request.Request(
        f"{w.vault.url}/api/v1/tenants",
        headers={"Authorization": f"Bearer {w.vault.token(subject).read_text().strip()}"},
    )
    with urllib.request.urlopen(request, timeout=30) as r:
        return sorted(t["tenant"] for t in json.load(r)["tenants"])


def step8(p: Proof, w: World) -> None:
    """The operator's commands, and a second person's archive beside the owner's."""
    owner = w.computers["owner"]
    before = owner.run("operator", "archives").doc().get("archives", [])
    code = p.out / "keys" / "invite"
    r = owner.run(
        "operator", "invite", "--quota", "1 GiB", "--days", "1", "--note", "for a friend",
        "--to", f"file:{code}",
    )  # fmt: skip
    p.require(
        8,
        "the operator makes an invite code (operator invite)",
        r.code == 0 and code.exists(),
        CLI,
        r.stdout[-300:] + r.stderr[-300:],
    )

    listed = owner.run("operator", "invites").doc().get("invites", [])
    p.check(
        8,
        "operator invites lists the code that can still be used, with its note and no code",
        [i.get("note") for i in listed] == ["for a friend"]
        and code.read_text().strip() not in str(listed),
        CLI,
        listed,
    )

    friend = w.computer("friend", FRIEND, vault=w.vault.url)
    r = friend.run("operator", "archives")
    p.check(
        8,
        "a sign-in that is no operator is refused the operator commands, in one line",
        r.code == 1 and "not one of its operators" in r.stderr,
        CLI,
        r.stderr[-300:],
    )
    r = friend.run(
        "init", "--archive-key-to", f"file:{p.out / 'keys' / 'friend-archive-key'}",
        "--invite-from", f"file:{code}",
    )  # fmt: skip
    p.require(
        8,
        "the invite code lets a second sign-in create its own archive (init --invite-from)",
        r.code == 0,
        CLI,
        r.stdout[-300:] + r.stderr[-300:],
    )
    friend_anchor = r.doc().get("owner_anchor")
    stranger = w.computer("stranger", STRANGER, vault=w.vault.url)
    r = stranger.run(
        "init", "--archive-key-to", f"file:{p.out / 'keys' / 'stranger-archive-key'}",
        "--invite-from", f"file:{code}",
    )  # fmt: skip
    p.check(
        8,
        "the used code creates no second archive",
        r.code == 1 and "invite_invalid" in r.stderr,
        VAULT,
        r.stderr[-300:],
    )

    wrong = p.out / "keys" / "invite-cancelled"
    owner.run("operator", "invite", "--to", f"file:{wrong}")
    left = owner.run("operator", "invites").doc().get("invites", [])
    r = owner.run("operator", "invites", "cancel", left[0]["id"][:8]) if len(left) == 1 else None
    r2 = stranger.run(
        "init", "--archive-key-to", f"file:{p.out / 'keys' / 'stranger-archive-key-2'}",
        "--invite-from", f"file:{wrong}",
    )  # fmt: skip
    p.check(
        8,
        "a cancelled invite code creates no archive (operator invites cancel)",
        r is not None and r.code == 0 and r2.code == 1 and "invite_invalid" in r2.stderr,
        VAULT,
        {"listed": left, "cancel": r and r.stderr[-200:], "init": r2.stderr[-300:]},
    )
    r = owner.run("operator", "archives")
    rows = r.doc().get("archives", [])
    theirs = [a for a in rows if a.get("owner_anchor") == friend_anchor]
    p.require(
        8,
        "operator archives lists the new archive beside the others, with the invite's quota",
        r.code == 0
        and len(rows) == len(before) + 1 >= 2
        and [a["quota_bytes"] for a in theirs] == [1 << 30],
        CLI,
        rows or r.stderr[-300:],
    )
    archive = theirs[0]["archive"]
    r = owner.run("operator", "quota", archive, "2 GiB")
    listed = owner.run("operator", "archives").doc().get("archives", [])
    p.check(
        8,
        "operator quota gives that archive more room",
        r.code == 0 and [a["quota_bytes"] for a in listed if a["archive"] == archive] == [2 << 30],
        CLI,
        r.stderr[-300:],
    )

    mine = sorted(a["archive"] for a in rows if a["archive"] != archive)
    p.check(
        8,
        "the vault lists each person only their own archive",
        tenants_of(w, OWNER) == mine and tenants_of(w, FRIEND) == [archive],
        VAULT,
        {"owner": tenants_of(w, OWNER), "friend": tenants_of(w, FRIEND)},
    )
    written = tomllib.loads((owner.dir / "state" / "archive.toml").read_text())
    looks = w.computer("friend-looks", FRIEND, vault=w.vault.url, anchor=written["anchor"])
    r = looks.run("status")
    p.check(
        8,
        "the second person's sign-in does not reach the owner's archive",
        r.code == 1 and "tenant_not_found" in r.stderr,
        VAULT,
        r.stderr[-300:],
    )


def summary(p: Proof) -> str:
    """The run's summary in Markdown."""
    lines = ["## End-to-end proof on invented data", ""]
    lines.append(
        f"{len(p.checks)} checks in {int(time.monotonic() - p.started)} s. The phone side here "
        "is the phone library (the calls the apps make) on Linux against the vault; the Android "
        "app on the emulator against the vault and the iPhone app on the simulator against the "
        "mock vault are this workflow's other jobs."
    )
    lines += ["", "| Step | | Result | Checks | Failing code |", "|---|---|---|---|---|"]
    for n, title in STEPS.items():
        cs = [c for c in p.checks if c.step == n]
        failed = [c for c in cs if c.failed]
        expected = [c for c in cs if c.defect and not c.ok]
        if n in p.broken:
            result = "**did not finish**"
        elif failed:
            result = "**fail**"
        elif not cs:
            result = "not run"
        else:
            result = "pass" + (f" ({len(expected)} expected failure)" if expected else "")
        owners = ", ".join(sorted({c.owner for c in failed}))
        took = f" ({int(p.timings[n])} s)" if n in p.timings else ""
        lines.append(
            f"| {n} | {title}{took} | {result} | {len(cs) - len(failed)}/{len(cs)} | {owners} |"
        )
    for n, title in STEPS.items():
        lines += ["", f"### {n}. {title}", ""]
        if n in p.broken:
            lines.append(f"- **did not finish**: {p.broken[n]}")
        for c in (c for c in p.checks if c.step == n):
            mark = {"pass": "✅", "fail": "❌", "expected failure": "⚠️"}.get(c.state, "❌")
            line = f"- {mark} {c.what}"
            if c.defect:
                line += f" — **{c.state}**, defect: {c.defect}"
            elif not c.ok:
                line += f" — failing code: {c.owner}"
            if not c.ok and c.detail:
                line += f"\n  <details><summary>detail</summary>\n\n  `{c.detail}`\n  </details>"
            lines.append(line)
    return "\n".join(lines) + "\n"


def main() -> int:
    """Runs every step in order; a step that cannot run leaves the later ones that need it."""
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--image", required=True, help="the vault image")
    parser.add_argument("--e2e", type=Path, required=True, help="the inkluse-e2e binary")
    parser.add_argument("--inkluse", type=Path, required=True, help="the inkluse binary")
    parser.add_argument(
        "--out", type=Path, required=True, help="a new folder for everything the run writes"
    )
    args = parser.parse_args()
    args.out.mkdir(parents=True)
    p = Proof(args.out.resolve(), args.e2e.resolve(), args.inkluse.resolve())
    vault = Vault(args.image, p.out / "vault")
    order: list[tuple[int, Callable[[Proof, World], None], tuple[int, ...]]] = [
        (3, step3, ()), (4, step4, (3,)), (7, step7, (3, 4)),
        (5, step5, (3, 4)), (6, step6, (3, 4, 5)), (8, step8, (3, 4)),
    ]  # fmt: skip
    try:
        begin = time.monotonic()
        try:
            vault.start()
            w = World(p, vault)
            step2(p, w)
        except (Stop, RuntimeError, subprocess.SubprocessError) as e:
            p.broken[2] = str(e)
        p.timings[2] = time.monotonic() - begin
        for n, step, needs in order:
            if 2 in p.broken or any(m in p.broken for m in needs):
                p.broken[n] = "not run: it needs step " + ", ".join(
                    str(m) for m in needs if m in p.broken or 2 in p.broken
                )
                continue
            begin = time.monotonic()
            try:
                step(p, w)
            except Stop as e:
                p.broken[n] = f"stopped at: {e}"
            except Exception:  # noqa: BLE001 — the summary says where, the log says why
                p.broken[n] = (
                    "the proof itself failed: " + traceback.format_exc(limit=3).splitlines()[-1]
                )
                traceback.print_exc()
            p.timings[n] = time.monotonic() - begin
        if 3 in p.broken and not [c for c in p.checks if c.step == 1]:
            p.broken[1] = "not run: Signal's folder is written by step 3"
    finally:
        vault.stop()
        text = summary(p)
        (p.out / "summary.md").write_text(text)
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
                f.write(text)
        (p.out / "result.json").write_text(json.dumps({
            "checks": [c.__dict__ | {"state": c.state} for c in p.checks],
            "broken": p.broken,
            "seconds": {str(k): round(v) for k, v in p.timings.items()},
        }, indent=1))  # fmt: skip
        print(text)
    return 1 if p.broken or any(c.failed for c in p.checks) else 0


if __name__ == "__main__":
    sys.exit(main())
