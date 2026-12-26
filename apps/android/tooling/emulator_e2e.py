#!/usr/bin/env python3
"""
The Android app end to end on an emulator, driven through its debug server.

Three parts, each from a cleared app:

- The fake engine on a server that creates archives only with an invite code: setup asks for the
  notification permission at sign-in and, left after its first step, reminds of itself with a
  notification; a wrong invite code is refused at *Create the archive* and corrected there.
- The fake engine (fixture mode): the review of an archive with six other devices keeps *Add this
  phone* on screen, a wrong Signal recovery key is replaced on the Signal step, a run that leaves
  messages out says so, every state only the person can end shows its state and buttons of
  spec/phone-states.json and posts its notification (a full archive with the server's numbers among
  them), Start import ends the setup reminder, and a revoked phone is set up again through
  its confirmation, keeping only the library's memory of the device list.
- The import library against the mock vault of `crates/mobile/examples/fixture-vault.rs`, with
  Signal's folder written by it and served to the app by the debug build's documents provider:
  setup with paste-back (the app's own copy refused, a copy from a second app taken), the check and
  its first look, *Start import* on a metered network (media
  waits for Wi-Fi), mobile data allowed and the app ended in the middle of media and the import
  continued, the second night through the nightly job while Signal is still
  writing it, and the same night again once Signal has finished; *Archive now* on the healthy
  status runs an import; Android's pause of unused apps is said while the app is not exempt and
  is gone once it is, and an app the system paused takes up its nightly job again when opened. The
  screen stays on exactly while the import screen shows a running import. A debug build looks at no
  releases feed by itself; pointed at a stand-in that names a newer version, it tells of it once.

Every state is kept as a screenshot in the output folder, beside the app's state and log when a
step fails.

    emulator_e2e.py --fixture-vault target/debug/examples/fixture-vault \\
        --apk app-debug.apk --out screenshots [--large] [--serial emulator-5554]
"""

import argparse
import http.server
import json
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any, ClassVar, TextIO
from xml.etree import ElementTree

PACKAGE = "com.frederikberg.inkluse"
ACTIVITY = f"{PACKAGE}/.MainActivity"
PORT = 8766
# Where the debug build's documents provider serves Signal's folder from, relative to the app's data.
FOLDER = "files/fixture-signal-folder"
# What the status screen says and offers in each state, as the app renders it.
PHONE_STATES = Path(__file__).resolve().parents[3] / "spec" / "phone-states.json"

State = dict[str, Any]


class WalkFailed(Exception):
    """A step did not reach what it waited for."""


class Device:
    """One emulator, reached through adb, and the app's debug server on it."""

    def __init__(self, serial: str | None, out: Path) -> None:
        """
        Args:
            serial: The adb serial, or None for the only device.
            out: Where screenshots and failure records go.
        """
        self.base = ["adb"] + (["-s", serial] if serial else [])
        self.out = out
        self.shots = 0

    def adb(self, *args: str, stdin: bytes | None = None, check: bool = True) -> str:
        """Runs one adb command and returns its output as text."""
        done = subprocess.run(self.base + list(args), input=stdin, capture_output=True, check=False, timeout=600)
        if check and done.returncode != 0:
            raise WalkFailed(f"adb {' '.join(args)}: {done.stderr.decode(errors='replace')}")
        return done.stdout.decode(errors="replace")

    def shell(self, command: str, check: bool = True) -> str:
        """Runs one shell command on the device."""
        return self.adb("shell", command, check=check)

    def call(self, route: str, **params: object) -> State:
        """POSTs to the debug server and returns the state it answers with."""
        query = urllib.parse.urlencode({k: str(v) for k, v in params.items()})
        url = f"http://127.0.0.1:{PORT}{route}" + (f"?{query}" if query else "")
        request = urllib.request.Request(url, method="POST")
        with urllib.request.urlopen(request, timeout=120) as response:
            answer: State = json.load(response)
        return answer

    def get(self, route: str) -> Any:
        """GETs from the debug server."""
        with urllib.request.urlopen(f"http://127.0.0.1:{PORT}{route}", timeout=30) as response:
            return json.load(response)

    def state(self) -> State:
        """What the app shows and holds."""
        answer: State = self.get("/state")
        return answer

    def wait(
        self,
        what: str,
        timeout_s: float,
        condition: Callable[[State], bool],
        stop: Callable[[State], str | None] | None = None,
    ) -> State:
        """
        Polls the app's state until [condition] holds. Ends at once when [stop] names a reason the
        condition can no longer come; on that or on timeout it records where the app stood.
        """
        deadline = time.monotonic() + timeout_s
        last: State = {}
        while time.monotonic() < deadline:
            try:
                last = self.state()
                if condition(last):
                    return last
                why = stop(last) if stop else None
                if why:
                    self.record_failure(what, last)
                    raise WalkFailed(f"{what}: {why}; state: {json.dumps(last)[:4000]}")
            except OSError:
                pass  # The app is starting or was ended; the next poll asks again.
            time.sleep(1)
        self.record_failure(what, last)
        raise WalkFailed(f"waited {timeout_s:.0f}s for {what}; state: {json.dumps(last)[:4000]}")

    def run_end(
        self,
        what: str,
        timeout_s: float,
        mode: str,
        accept: Callable[[State], bool],
        before: object,
    ) -> State:
        """
        Waits for the next run of [mode] ("Check" or "Import") to finish after the one finished at
        [before], and fails at once when it ended other than [accept] wants.
        """
        ended = self.wait(what, timeout_s, lambda s: finished(mode)(s) and s["run"].get("atMs") != before)
        if not accept(ended):
            self.record_failure(what, ended)
            raise WalkFailed(f"{what}: the run ended otherwise: {json.dumps(ended['run'])}")
        return ended

    def last_end(self) -> object:
        """When the run on display finished, to tell a later run's end from it."""
        return self.state()["run"].get("atMs")

    @property
    def api(self) -> int:
        """The device's API level."""
        return int(self.shell("getprop ro.build.version.sdk").strip())

    skip_metered = False

    def can_switch_metered(self) -> bool:
        """
        Whether the shell can set the network metered. Below API 28 `svc wifi` needs a permission
        the shell lacks (CHANGE_WIFI_STATE) and fails inside the system process.
        """
        return self.api >= 28 and not self.skip_metered

    def network(self, metered: bool) -> None:
        """Wi-Fi only, metered or not as a person's phone may be; the app must see it so."""
        if not self.can_switch_metered():
            self.wait("the app to see a free network", 120, lambda s: s["meteredOk"])
            return
        self.shell("svc data disable", check=False)
        self.shell("svc wifi enable", check=False)
        self.shell(f"cmd netpolicy set metered-network '\"AndroidWifi\"' {str(metered).lower()}", check=False)
        self.wait(
            f"the app to see a {'metered' if metered else 'free'} network",
            120,
            lambda s: s["mobileData"] or s["meteredOk"] != metered,
        )

    def record_failure(self, what: str, last: State) -> None:
        """The app's state, its log and the screen at a failed step."""
        name = re.sub(r"[^a-z0-9]+", "-", what.lower()).strip("-")
        (self.out / f"failed-{name}.json").write_text(json.dumps(last, indent=2))
        try:
            (self.out / f"failed-{name}-log.json").write_text(json.dumps(self.get("/logs"), indent=2))
        except OSError:
            pass
        self.shot(f"failed-{name}")
        self.crashes(name)

    def crashes(self, name: str) -> None:
        """The device's log, and its crash log, which names the exception when the app stopped."""
        (self.out / f"failed-{name}-logcat.txt").write_text(self.adb("logcat", "-d", check=False))
        log = self.adb("logcat", "-d", "-b", "crash", check=False)
        if log.strip():
            (self.out / f"failed-{name}-crash.txt").write_text(log)
            print(log[-6000:], file=sys.stderr)

    def shot(self, name: str) -> None:
        """A screenshot, numbered in walk order."""
        self.shots += 1
        data = subprocess.run(
            self.base + ["exec-out", "screencap", "-p"], capture_output=True, check=False, timeout=60
        ).stdout
        (self.out / f"{self.shots:02d}-{name}.png").write_bytes(data)

    def launch(self, fixture_mode: bool) -> None:
        """Opens the app and waits for its debug server."""
        extra = ["--ez", "fixture_mode", "true"] if fixture_mode else []
        self.adb("shell", "am", "start", "-W", "-n", ACTIVITY, *extra)
        self.adb("forward", f"tcp:{PORT}", f"tcp:{PORT}")
        self.wait("the debug server", 180, lambda s: "screen" in s)

    def fresh_app(self) -> None:
        """The app as just installed, allowed to notify, on a charger."""
        self.shell(f"am force-stop {PACKAGE}")
        self.shell(f"pm clear {PACKAGE}")
        # Granted where the permission exists (API 33 and later).
        self.shell(f"pm grant {PACKAGE} android.permission.POST_NOTIFICATIONS", check=False)
        self.shell("svc power stayon true")
        self.shell("settings put global hide_error_dialogs 1")
        self.shell("dumpsys battery set ac 1")
        self.shell("dumpsys battery set status 2")
        self.shell("input keyevent KEYCODE_WAKEUP")
        self.shell("wm dismiss-keyguard", check=False)
        # Exempt from Android's pause of unused apps, as the person is asked to make it; the library
        # part takes the exemption away and back. Below API 30 the operation does not exist.
        self.exempt(True)

    def exempt(self, on: bool) -> None:
        """Exempts the app from Android's pause of unused apps, or takes the exemption away."""
        mode = "ignore" if on else "allow"
        self.shell(f"appops set {PACKAGE} AUTO_REVOKE_PERMISSIONS_IF_UNUSED {mode}", check=False)

    def push_folder(self, phone: Path | None) -> None:
        """
        Replaces the folder the documents provider serves by [phone]'s content, or an empty one, and
        checks every file arrived whole: pushed to a shell folder, copied into the app's files by
        the app's own user.
        """
        staging = "/data/local/tmp/inkluse-signal-folder"
        self.shell(f"rm -rf {staging}")
        self.shell(f"run-as {PACKAGE} sh -c 'rm -rf {FOLDER} && mkdir -p {FOLDER}'")
        if phone is None:
            return
        # A folder pushed to a path that does not exist yet becomes that path.
        self.adb("push", str(phone), staging)
        self.shell(f"run-as {PACKAGE} cp -R {staging}/. {FOLDER}")
        self.shell(f"rm -rf {staging}", check=False)
        listing = self.shell(f"run-as {PACKAGE} sh -c 'cd {FOLDER} && find . -type f -exec stat -c \"%s %n\" {{}} +'")
        held: dict[str, int] = {}
        for line in listing.splitlines():
            size, _, name = line.strip().partition(" ")
            if name:
                held[name.removeprefix("./")] = int(size)
        wanted = {str(f.relative_to(phone)): f.stat().st_size for f in phone.rglob("*") if f.is_file()}
        if held != wanted:
            missing = sorted(set(wanted) - set(held))
            wrong = sorted(n for n in wanted if n in held and held[n] != wanted[n])
            raise WalkFailed(f"Signal's folder did not arrive whole: missing {missing[:10]}, wrong size {wrong[:10]}")

    def screen_dump(self) -> str:
        """The accessibility tree as uiautomator writes it into a file on the device."""
        path = "/data/local/tmp/inkluse-ui.xml"
        for _ in range(5):
            self.shell(f"uiautomator dump {path}", check=False)
            dump = self.shell(f"cat {path}", check=False)
            if "</hierarchy>" in dump:
                return dump
            time.sleep(2)
        raise WalkFailed("the accessibility tree could not be read")

    def screen_texts(self) -> list[tuple[str, int, int]]:
        """Each text on screen with the top and bottom of its box, from the accessibility tree."""
        dump = self.screen_dump()
        root = ElementTree.fromstring(dump[dump.find("<?xml") : dump.rfind("</hierarchy>") + len("</hierarchy>")])
        found = []
        for node in root.iter("node"):
            text = node.get("text") or ""
            box = re.findall(r"\d+", node.get("bounds") or "")
            if text and len(box) == 4:
                found.append((text, int(box[1]), int(box[3])))
        return found

    def on_screen(
        self, what: str, text: str, timeout_s: float = 60, scroll: bool = False
    ) -> tuple[str, int, int]:
        """
        Waits for [text] to be drawn wholly within the display, with [scroll] scrolling the screen's
        content up as a finger would between looks; records the screen when it is not.
        """
        height = self.screen_height()
        deadline = time.monotonic() + timeout_s
        texts: list[tuple[str, int, int]] = []
        while time.monotonic() < deadline:
            texts = self.screen_texts()
            hit = [t for t in texts if t[0] == text and t[2] <= height]
            if hit:
                return hit[0]
            if scroll:
                self.shell(f"input swipe 100 {height * 3 // 4} 100 {height // 4} 400")
            time.sleep(2)
        name = re.sub(r"[^a-z0-9]+", "-", what.lower()).strip("-")
        (self.out / f"failed-{name}-screen.xml").write_text(self.screen_dump())
        self.shot(f"failed-{name}")
        self.crashes(name)
        raise WalkFailed(f"{what}: {text!r} is not on a display {height} high; texts: {texts}")

    def tap(self, what: str, text: str, timeout_s: float = 60, scroll: bool = False) -> None:
        """Taps the middle of [text] as a finger would, once it is drawn within the display."""
        self.on_screen(what, text, timeout_s, scroll)
        dump = self.screen_dump()
        root = ElementTree.fromstring(dump[dump.find("<?xml") : dump.rfind("</hierarchy>") + len("</hierarchy>")])
        for node in root.iter("node"):
            box = [int(n) for n in re.findall(r"\d+", node.get("bounds") or "")]
            if node.get("text") == text and len(box) == 4:
                self.shell(f"input tap {(box[0] + box[2]) // 2} {(box[1] + box[3]) // 2}")
                return
        raise WalkFailed(f"{what}: {text!r} went away before it could be tapped")

    def screen_height(self) -> int:
        """The display's height in pixels."""
        size = re.findall(r"(\d+)x(\d+)", self.shell("wm size"))
        if not size:
            raise WalkFailed("the display size could not be read")
        return int(size[-1][1])

    def notification_texts(self) -> str:
        """
        Every posted notification of the app, as the notification service prints them. On a loaded
        emulator the dump fails now and then without a word; it is asked again a few times.
        """
        for _ in range(5):
            done = subprocess.run(
                self.base + ["shell", "dumpsys notification --noredact"],
                capture_output=True,
                check=False,
                timeout=600,
            )
            if done.returncode == 0:
                return done.stdout.decode(errors="replace")
            time.sleep(3)
        raise WalkFailed(
            "adb shell dumpsys notification --noredact failed five times: "
            + (done.stderr or done.stdout).decode(errors="replace")[-400:]
        )


class Fixture:
    """The host side: Signal's folder and the mock vault, from fixture-vault."""

    def __init__(self, binary: Path, directory: Path, large: bool) -> None:
        """
        Starts it and reads its first line. Night `n` is backed up `n` days after the history's time
        base; a base two days and an hour before now puts night 2 an hour ago and night 1 a day
        before it, both fresh to the app's clocks.
        """
        epoch_ms = int((time.time() - 2 * 86_400 - 3_600) * 1000)
        self.process = subprocess.Popen(
            [str(binary), str(directory), "--epoch-ms", str(epoch_ms)] + (["--large"] if large else []),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        self.input: TextIO = self.process.stdin  # type: ignore[assignment]
        self.output: TextIO = self.process.stdout  # type: ignore[assignment]
        self.hello: dict[str, str] = json.loads(self.output.readline())

    def ask(self, command: str) -> State:
        """One command, one answer line."""
        self.input.write(command + "\n")
        self.input.flush()
        line = self.output.readline()
        if not line:
            raise WalkFailed(f"the fixture ended at {command}")
        answer: State = json.loads(line)
        return answer

    def close(self) -> None:
        """Ends it at the end of its input."""
        self.input.close()
        self.process.wait(timeout=60)


def finished(mode: str) -> Callable[[State], bool]:
    """A run of [mode] ("Check" or "Import") has finished."""
    return lambda s: s["run"]["state"] == "finished" and mode in s["run"]["mode"]


def reached(reason: str) -> Callable[[State], bool]:
    """A finished run ended for [reason]."""
    return lambda s: s["run"]["reason"] == reason


def wait_notification(device: Device, what: str, text: str, last: State) -> None:
    """Waits for a posted notification of the app that holds [text]."""
    deadline = time.monotonic() + 120
    while text not in device.notification_texts():
        if time.monotonic() > deadline:
            device.record_failure(f"notification {what}", last)
            raise WalkFailed(f"no notification for {what}: {text}")
        time.sleep(2)


def invite_part(device: Device) -> None:
    """
    A server that creates an archive only with an invite code, and a setup left after its first
    step: the reminder comes as a notification, the refused invite is said and corrected at the
    review, and the archive is created with the right one.
    """
    device.fresh_app()
    device.launch(fixture_mode=True)
    device.call("/fixture/script", scenario="fresh")
    device.call("/fixture/patch", invite_required="invite-1", setup_reminder_ms=5000)
    # The status the reminder's delay is read from, read again as when the app comes to the front.
    device.call("/action/came-to-front")
    device.call("/action/sign-in")
    planned = device.wait(
        "the reminder of an unfinished setup",
        60,
        lambda s: any(n["kind"] == "SETUP_UNFINISHED" for n in s["notices"]),
    )
    reminder = next(n for n in planned["notices"] if n["kind"] == "SETUP_UNFINISHED")
    wait_notification(device, "an unfinished setup", reminder["text"], planned)
    device.shell("cmd statusbar expand-notifications", check=False)
    time.sleep(2)
    device.shot("notification-setup-unfinished")
    device.shell("cmd statusbar collapse", check=False)

    device.wait("the choice of archive", 60, lambda s: s["screen"] == "ARCHIVE" and s["setup"]["archives"] == 0)
    device.on_screen("the invite field", "Invite code")
    device.call("/action/invite", code="not-it")
    device.call("/action/create")
    device.wait("the new archive key", 60, lambda s: s["setup"]["archiveKeyShown"])
    device.call("/action/paste-back")
    device.wait("the review of a new archive", 60, lambda s: s["setup"]["step"] == "REVIEW" and s["setup"]["review"])
    # The code typed at the choice is not asked for again until the server refuses it.
    device.on_screen("the review of a new archive", "Create the archive")
    if any(text == "Invite code" for text, _, _ in device.screen_texts()):
        raise WalkFailed("the review asks for the invite code before the server refused it")
    refused = device.call("/action/enrol")
    if refused["setup"]["step"] != "REVIEW" or "invite code" not in (refused["setup"]["error"] or ""):
        raise WalkFailed(f"a wrong invite code is not said: {refused['setup']}")
    if refused["setup"]["invite"] != "not-it":
        raise WalkFailed(f"the review does not show the invite code to correct: {refused['setup']}")
    device.on_screen("the invite field on the review", "Invite code")
    device.shot("archive-invite-refused")
    device.call("/action/invite", code="invite-1")
    device.call("/action/enrol")
    device.wait("the Signal screen after the invite", 60, lambda s: s["screen"] == "SIGNAL")


def fake_part(device: Device) -> None:
    """The states the fake engine plays that a test vault cannot produce."""
    device.fresh_app()
    device.launch(fixture_mode=True)
    device.call("/fixture/script", scenario="existing", devices=6)
    device.call("/fixture/folder", shape="complete")
    device.call("/fixture/patch", steps=4, step_ms=200)
    device.call("/action/sign-in")
    device.wait("the archive this sign-in has", 60, lambda s: s["setup"]["archives"] == 1)
    device.call("/action/paste-existing")
    review = device.wait(
        "the review of six other devices",
        60,
        lambda s: s["screen"] == "ARCHIVE" and len(s["setup"]["others"]) == 6,
    )
    device.on_screen("the review of six devices", "Add this phone")
    device.on_screen("the count of other devices", "This archive has 6 other devices.")
    device.shot("review-six-devices")
    for other in review["setup"]["others"]:
        device.call("/action/answer", device=other, answer="STILL_IN_USE")
    device.call("/action/enrol")
    device.wait("the Signal screen", 60, lambda s: s["screen"] == "SIGNAL")
    device.call("/action/folder")
    # An older recovery key from the password manager: the check says so, and another can be pasted.
    device.call("/fixture/patch", recovery_key_wrong="on")
    device.call("/action/recovery-key")
    device.wait("a check with the wrong key", 90, lambda s: finished("Check")(s) and reached("WRONG_SIGNAL_KEY")(s))
    device.on_screen("another recovery key offered", "Paste Signal's recovery key again")
    device.shot("signal-wrong-recovery-key")
    device.call("/fixture/patch", recovery_key_wrong="off")
    device.call("/action/recovery-key")
    device.wait(
        "the first look", 90, lambda s: finished("Check")(s) and (s["run"].get("report") or {}).get("kind") == "FirstLook"
    )
    device.on_screen(
        "the first look's headline",
        "Here is what Signal's backup holds. Nothing has been uploaded yet.",
    )
    device.shot("signal-first-look-headline")

    # Each state only the person can end, and the change that brings it about.
    needs_you: list[tuple[str, dict[str, object], str | None]] = [
        ("FRAMES_LEFT_OUT", {"left_out": 3}, None),
        ("VAULT_REFUSED", {"left_out": "", "vault_refused": "on"}, None),
        ("BUDGET_TOO_SHORT", {"vault_refused": "off", "budget_too_short": "on"}, None),
        ("UNREADABLE_BACKUP", {"budget_too_short": "off", "read_failure": "step: frame rule"}, None),
        ("BREAKER", {"read_failure": "", "breaker": "on"}, None),
        ("WRONG_SIGNAL_KEY", {"breaker": "off", "recovery_key_wrong": "on"}, None),
        ("CANNOT_READ_FOLDER", {"recovery_key_wrong": "off", "folder": "unreadable"}, None),
        ("FOLDER_ACCESS_LOST", {"folder": "withdrawn"}, None),
        ("STORAGE_FAILED", {"folder": "complete", "storage_failed": "on"}, None),
        ("ARCHIVE_FULL", {"storage_failed": "off", "archive_full": "quota_exceeded"}, None),
        ("ROTATED_ELSEWHERE", {"archive_full": ""}, "/fixture/rotate-elsewhere"),
        ("REVOKED", {}, "/fixture/revoke-self"),
        ("SIGNED_OUT", {}, "/action/sign-out"),
    ]
    states = json.loads(PHONE_STATES.read_text())["states"]
    first = True
    for reason, patch, route in needs_you:
        if patch:
            device.call("/fixture/patch", **patch)
        if route:
            device.call(route)
        before = device.last_end()
        device.call("/action/start-import")
        ended = device.run_end(f"a run ending in {reason}", 120, "Import", reached(reason), before)
        # Start import ended setup, and with it the reminder of an unfinished setup.
        reminder = (ended["work"]["notice-setup_unfinished"] or {}).get("state")
        planned = any(n["kind"] == "SETUP_UNFINISHED" for n in ended["notices"])
        if first and (planned or reminder not in (None, "CANCELLED")):
            raise WalkFailed(f"the setup reminder stands after Start import: {reminder}, {ended['notices']}")
        first = False
        if ended["status"]["needsYou"] != reason:
            raise WalkFailed(f"the status names {ended['status']['needsYou']} as due, not {reason}")
        if ended["status"]["state"] != reason.lower():
            raise WalkFailed(f"the screen shows {ended['status']['state']}, not {reason.lower()}")
        # The table's buttons for the state, Share diagnostic among them only while a diagnostic is
        # kept; a state whose way out is the diagnostic must have one.
        buttons = states[reason.lower()]["buttons"]
        if "share_diagnostic" in buttons and not ended["status"]["diagnostic"]:
            raise WalkFailed(f"{reason}: the table offers the diagnostic, the run kept none: {ended['status']}")
        offered = [b.upper() for b in buttons if b != "share_diagnostic" or ended["status"]["diagnostic"]]
        if ended["status"]["actions"] != offered:
            raise WalkFailed(f"{reason}: the screen offers {ended['status']['actions']}, the table {offered}")
        if reason == "FRAMES_LEFT_OUT":
            left_out = ended["status"]["leftOut"]
            if not left_out:
                raise WalkFailed("an import that left messages out shows no left-out line")
            device.on_screen("the left-out line", left_out)
            device.shot("import-left-out")
        if reason == "ARCHIVE_FULL":
            todo = ended["status"]["todo"] or ""
            if "(50.0 GB of 50.0 GB)" not in todo or ended["status"]["archiveFull"] != "quota_exceeded":
                raise WalkFailed(f"a full archive does not say the server's numbers: {ended['status']}")
            device.on_screen("the full archive's sentence", todo, scroll=True)
            device.shot("import-archive-full")
        text = next(n["text"] for n in ended["notices"] if n["kind"] == "NEEDS_YOU")
        wait_notification(device, reason, text, ended)
        device.shell("cmd statusbar expand-notifications", check=False)
        time.sleep(2)
        device.shot(f"notification-{reason.lower()}")
        device.shell("cmd statusbar collapse", check=False)
        if reason == "REVOKED":
            set_up_again(device)


def set_up_again(device: Device) -> None:
    """
    A revoked phone set up again from its status screen: the confirmation names what happens, and
    setup starts as a new device that keeps only the library's memory of the device list.
    """
    device.call("/fixture/state-files")
    before = device.state()
    device.tap("the revoked phone's way out", "Set up this phone again")
    device.on_screen("the confirmation", "Set up this phone again?")
    device.shot("set-up-again-confirmation")
    device.tap("the confirmation", "Set up again")
    after = device.wait("setup from the choice of archive", 60, lambda s: s["setup"]["step"] == "ARCHIVE")
    if after["setup"]["stateFiles"] != ["memory.json"]:
        raise WalkFailed(f"set up again kept {after['setup']['stateFiles']}, not only memory.json")
    device.call("/action/paste-existing")
    review = device.wait("the review after setting up again", 60, lambda s: s["setup"]["step"] == "REVIEW")
    if before["setup"]["deviceId"] in review["setup"]["others"]:
        raise WalkFailed("the revoked device is asked about again")
    for other in review["setup"]["others"]:
        device.call("/action/answer", device=other, answer="STILL_IN_USE")
    device.call("/action/enrol")
    enrolled = device.wait("the Signal screen as a new device", 60, lambda s: s["screen"] == "SIGNAL")
    if enrolled["setup"]["deviceId"] == before["setup"]["deviceId"]:
        raise WalkFailed("set up again kept the revoked device's key")
    device.wait("the first look as a new device", 90, lambda s: (s["run"].get("report") or {}).get("kind") == "FirstLook")
    before_import = device.last_end()
    device.call("/action/start-import")
    device.run_end("an import as the new device", 120, "Import", lambda s: s["run"]["result"] == "OK", before_import)
    new_read_key_asks(device)
    things_to_know(device)


def things_to_know(device: Device) -> None:
    """The help list opens from the import screen, leads on to the licence and returns to the list."""
    device.tap("the import screen's help", "Things to know", scroll=True)
    device.on_screen("the help list", "Changed Signal's recovery key? Paste the new one under Keys.", scroll=True)
    device.shot("things-to-know")
    device.tap("the way to the licence", "Licence and source", scroll=True)
    device.on_screen("the licence screen", "Open the source")
    device.shell("input keyevent KEYCODE_BACK")
    device.on_screen("the help list again", "Licence and source", scroll=True)
    device.tap("the help list's way back", "Back", scroll=True)
    device.on_screen("the import screen again", "Things to know", scroll=True)


def new_read_key_asks(device: Device) -> None:
    """*New read key* asks what it means before it reads the clipboard or makes anything."""
    device.tap("the import screen's keys", "Keys", scroll=True)
    device.tap("the keys screen's new read key", "New read key", scroll=True)
    device.on_screen("the question before a new read key", "Make a new read key?")
    device.shot("keys-new-read-key-asks")
    device.tap("the question", "Cancel")
    time.sleep(2)
    if any(text.startswith("A new read key was made") for text, _, _ in device.screen_texts()):
        raise WalkFailed("a new read key was made without being confirmed")
    device.tap("the keys screen's way back", "Back", scroll=True)


def library_part(device: Device, fixture: Fixture, phone: Path, references: bool) -> None:
    """Setup and the runs of three nights on the import library against the mock vault."""
    hello = fixture.hello
    vault = hello["vault_url"]
    port = vault.rsplit(":", 1)[1]
    device.fresh_app()
    device.adb("reverse", f"tcp:{port}", f"tcp:{port}")
    device.push_folder(None)
    device.launch(fixture_mode=False)
    device.network(metered=False)
    started = device.state()
    if started["releasesUrl"] is not None or started["work"]["update-check"] is not None:
        raise WalkFailed(f"a debug build looks at a releases feed by itself: {started['work']['update-check']}")

    # Setup: the test vault's sign-in, the archive it serves as the new archive's key, paste-back.
    device.call("/fixture/sign-in-token", vault=vault, token=hello["token"], sign_in_days=180)
    device.wait("the choice of archive", 120, lambda s: s["screen"] == "ARCHIVE" and s["setup"]["archives"] == 0)
    device.shot("archive-none-yet")
    device.call("/fixture/archive-key", key=hello["archive_key"])
    device.call("/action/create")
    device.wait("the new archive key", 120, lambda s: s["setup"]["archiveKeyShown"])
    device.shot("archive-key-shown-secure")
    refused = device.call("/action/paste-back", key="inkluse-archive-key-1-not-this-one")
    if refused["setup"]["step"] != "NEW_ARCHIVE_KEY" or not refused["setup"]["error"]:
        raise WalkFailed(f"a wrong paste was not refused: {refused['setup']}")
    # The app's own copy pasted straight back proves nothing saved and is refused; the key copied
    # from a second app, as from a password manager, passes.
    device.call("/action/copy-archive-key")
    own = device.call("/action/paste-back-clipboard")
    if own["setup"]["step"] != "NEW_ARCHIVE_KEY" or "still the copy" not in (own["setup"]["error"] or ""):
        raise WalkFailed(f"the app's own copy was not refused: {own['setup']}")
    device.call("/fixture/clipboard", text=hello["archive_key"])
    device.call("/action/paste-back-clipboard")
    device.wait("the review", 120, lambda s: s["setup"]["step"] == "REVIEW" and s["setup"]["review"])
    device.shot("review-new-archive")
    device.call("/action/enrol")
    device.wait("the Signal screen", 180, lambda s: s["screen"] == "SIGNAL")

    # Signal's steps: the folder, the recovery key, then the screen's own checks.
    device.call("/action/folder")
    device.call("/action/recovery-key", key=hello["recovery_key"])
    waiting = device.run_end(
        "a check of the empty folder",
        120,
        "Check",
        lambda s: s["run"]["reason"] == "NO_BACKUP" and not s["keepScreenOn"],
        before=None,
    )
    device.shot("signal-waiting-for-first-backup")
    fixture.ask("night 1")
    device.push_folder(phone)
    device.run_end(
        "the first look",
        900,
        "Check",
        lambda s: (s["run"].get("report") or {}).get("kind") == "FirstLook" and not s["keepScreenOn"],
        before=waiting["run"]["atMs"],
    )
    device.shot("signal-first-look")

    # Start import on a metered network: the text goes up, media waits for Wi-Fi.
    if device.can_switch_metered():
        device.network(metered=True)
        before = device.last_end()
        device.call("/action/start-import")
        waits = device.run_end(
            "an import on a metered network",
            2400,
            "Import",
            lambda s: s["run"]["reason"] == "METERED_NETWORK" and s["run"]["report"]["mediaUploaded"] == 0,
            before,
        )
        if not waits["status"]["todo"] or "CONTINUE_IMPORT" not in waits["status"]["actions"]:
            raise WalkFailed(f"media waiting for Wi-Fi is not said: {waits['status']}")
        device.shot("import-media-waits-for-wifi")
    else:
        why = (
            "asked for (--no-metered)"
            if device.skip_metered
            else f"on API {device.api} the shell cannot set the network metered (svc wifi needs CHANGE_WIFI_STATE)"
        )
        print(f"skipped the import on a metered network: {why}", file=sys.stderr)

    # The person allows mobile data and continues; the app is ended in the middle of media.
    device.call("/fixture/hold-media", after=2)
    device.call("/action/mobile-data", on="true")
    before = device.last_end()
    device.call("/action/start-import")
    held = device.wait(
        "the import in the middle of media",
        1200,
        lambda s: s["hold"]["holding"] and s["run"]["state"] == "running" and s["run"]["phase"] == "MEDIA",
        stop=lambda s: "the run ended first" if finished("Import")(s) and s["run"]["atMs"] != before else None,
    )
    if held["screen"] != "IMPORT" or held["keepScreenOn"] is not True:
        raise WalkFailed(f"a running import with the screen off: {held['screen']}, {held['keepScreenOn']}")
    device.on_screen("the import's step", "Step 3 of 3: Archiving media")
    device.shot("import-running-screen-on")
    device.shell(f"am force-stop {PACKAGE}")
    time.sleep(3)
    device.launch(fixture_mode=False)
    # WorkManager starts the interrupted job again; whether one run or two follow depends on the
    # platform, so the walk waits for the job to be done and judges what the archive holds.
    device.run_end("the continued import", 2400, "Import", lambda s: s["run"]["result"] == "OK", before=None)
    done = device.wait(
        "the first import's job to be done",
        600,
        lambda s: (
            s["run"]["state"] != "running"
            and (s["work"]["first-import"] or {}).get("state") in ("SUCCEEDED", None)
            and s["status"]["lastResult"] == "OK"
        ),
    )
    if done["status"]["waitingMediaBytes"] != 0:
        raise WalkFailed(f"media still waits after the continued import: {done['status']}")
    if done["keepScreenOn"]:
        raise WalkFailed("the screen stays on after the import")
    if not done["status"]["storage"] or not done["status"]["signInEnds"]:
        raise WalkFailed(f"storage or sign-in line missing: {done['status']}")
    if not any(n["kind"] == "SIGN_IN_ENDING" for n in done["notices"]):
        raise WalkFailed("no sign-in notice planned")
    device.shot("import-done")
    if references:
        compare(device, fixture, 1)

    # The nightly job runs on a free network only; mobile data is off again.
    device.call("/action/mobile-data", on="false")
    device.network(metered=False)

    # Night 2 while Signal still writes it, through the nightly job.
    fixture.ask("night 2 ios-writing")
    device.push_folder(phone)
    before = device.last_end()
    device.call("/action/nightly-now")
    writing = device.run_end(
        "the nightly run over a backup Signal is still writing",
        1200,
        "Import",
        lambda s: s["run"]["result"] == "OK_MEDIA_WAITING" and s["run"]["reason"] == "SIGNAL_STILL_WRITING",
        before,
    )
    if writing["status"]["waitingForSignal"] <= 0:
        raise WalkFailed(f"nothing waits for Signal: {writing['status']}")
    device.shot("night-2-still-writing")

    # Signal finishes night 2; the nightly job archives what waited.
    fixture.ask("night 2 complete")
    device.push_folder(phone)
    before = device.last_end()
    device.call("/action/nightly-now")
    complete = device.run_end(
        "the nightly run after Signal finished",
        1200,
        "Import",
        lambda s: s["run"]["result"] == "OK" and s["run"]["reason"] is None,
        before,
    )
    if complete["status"]["waitingForSignal"] != 0:
        raise WalkFailed(f"media still waits for Signal: {complete['status']}")
    device.shot("night-2-complete")
    if references:
        compare(device, fixture, 2)

    archive_now(device)
    paused(device)
    update_notice(device)


class Releases(http.server.BaseHTTPRequestHandler):
    """A stand-in for GitHub's newest-release answer, naming a version far ahead of any build."""

    requests: ClassVar[list[dict[str, str]]] = []

    def do_GET(self) -> None:
        """Answers the newest release and remembers the request's path and headers."""
        Releases.requests.append({"path": self.path, **{k.lower(): v for k, v in self.headers.items()}})
        body = json.dumps({"tag_name": "v99.0.0", "name": "Inkluse 99.0.0"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        """Quiet."""


def update_notice(device: Device) -> None:
    """
    The weekly look at the releases feed, pointed at a stand-in on the host: a newer version is told
    once with a notification, the request carries no token, and a second look tells nothing new.
    """
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Releases)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        device.adb("reverse", f"tcp:{port}", f"tcp:{port}")
        url = f"http://127.0.0.1:{port}/repos/frederikberg/inkluse/releases/latest"
        device.call("/fixture/releases", url=url)
        told = device.wait("the newer version told", 120, lambda s: s["announcedRelease"] == "v99.0.0")
        wait_notification(device, "a newer version", "Inkluse 99.0.0 is out", told)
        device.shell("cmd statusbar expand-notifications", check=False)
        time.sleep(2)
        device.shot("notification-new-version")
        device.shell("cmd statusbar collapse", check=False)
        if len(Releases.requests) != 1 or "authorization" in Releases.requests[0]:
            raise WalkFailed(f"the look at the feed is not one plain request: {Releases.requests}")
        device.call("/fixture/releases", url=url)
        device.wait("the second look", 120, lambda s: len(Releases.requests) >= 2)
        again = device.wait(
            "the second look's job to end",
            60,
            lambda s: (s["work"]["update-check"] or {}).get("state") in ("ENQUEUED", "SUCCEEDED"),
        )
        if again["announcedRelease"] != "v99.0.0":
            raise WalkFailed(f"the second look changed what was told: {again['announcedRelease']}")
    finally:
        server.shutdown()


def archive_now(device: Device) -> None:
    """
    A status with nothing to do still offers a run, and the button starts one. The fixture's
    nights are dated from shortly before the walk, so after them the status is ok.
    """
    ok = device.wait("the healthy status", 60, lambda s: s["status"]["state"] == "ok")
    if "ARCHIVE_NOW" not in ok["status"]["actions"]:
        raise WalkFailed(f"a healthy status offers no run: {ok['status']}")
    device.shot("status-ok-archive-now")
    before = device.last_end()
    device.tap("the healthy status's run", "Archive now")
    device.run_end("the run Archive now started", 1200, "Import", lambda s: s["run"]["result"] == "OK", before)


def paused(device: Device) -> None:
    """
    Android's pause of unused apps: said, with its notification, while the app is not exempt, and
    gone once it is. Then, where the emulator can hibernate an app, the paused app is opened and its
    nightly job is in place again.
    """
    if device.api < 30:
        print(f"skipped the pause of unused apps: API {device.api} has none", file=sys.stderr)
        return
    device.exempt(False)
    device.call("/action/came-to-front")
    said = device.wait("the pause said", 60, lambda s: s["mayBePaused"])
    note = next((n for n in said["status"]["notes"] if n["state"] == "may_be_paused"), None)
    if note is None or note["actions"] != ["KEEP_RUNNING"]:
        raise WalkFailed(f"the pause is not said with its button: {said['status']['notes']}")
    # The status screen scrolls; on a small display the notes below the state are under the fold.
    device.on_screen("the pause's button", "Keep Inkluse running", scroll=True)
    title = next(n["title"] for n in said["notices"] if n["kind"] == "MAY_BE_PAUSED")
    deadline = time.monotonic() + 120
    while title not in device.notification_texts():
        if time.monotonic() > deadline:
            device.record_failure("notification of the pause", said)
            raise WalkFailed(f"no notification: {title}")
        time.sleep(2)
    device.shot("status-may-be-paused")
    device.exempt(True)
    device.call("/action/came-to-front")
    device.wait("the pause no longer said", 60, lambda s: not s["mayBePaused"] and not s["status"]["notes"])

    hibernation = device.shell(f"cmd app_hibernation set-state {PACKAGE} true", check=False)
    state = device.shell(f"cmd app_hibernation get-state {PACKAGE}", check=False).strip()
    if "true" not in state:
        print(f"skipped hibernating the app: the emulator answered {hibernation!r} {state!r}", file=sys.stderr)
        return
    device.shell(f"am force-stop {PACKAGE}")
    device.launch(fixture_mode=False)
    back = device.wait(
        "the opened app's nightly job",
        120,
        lambda s: (s["work"]["nightly"] or {}).get("state") in ("ENQUEUED", "RUNNING", "BLOCKED"),
    )
    if back["screen"] != "IMPORT":
        raise WalkFailed(f"the app opened after its pause on {back['screen']}")
    device.shot("status-after-hibernation")


def compare(device: Device, fixture: Fixture, nights: int) -> None:
    """The mock vault holds what one uninterrupted import of the same nights writes."""
    held = fixture.ask("archive")
    expected = fixture.ask(f"reference {nights}")
    if held == expected:
        return
    differences = {}
    for key in ("identities", "media"):
        have, want = set(held.get(key, [])), set(expected.get(key, []))
        differences[key] = {
            "held": len(have),
            "expected": len(want),
            "missing": sorted(want - have)[:20],
            "extra": sorted(have - want)[:20],
        }
    differences["findings"] = {"held": held.get("findings"), "expected": expected.get("findings")}
    device.record_failure(f"archive after night {nights}", device.state())
    for name in ("import.json", "passes.json"):
        text = device.shell(f"run-as {PACKAGE} cat no_backup/live/engine/{name}", check=False)
        (device.out / f"failed-night-{nights}-{name}").write_text(text)
    raise WalkFailed(f"after night {nights} the archive differs from the reference: {json.dumps(differences)}")


def main() -> int:
    """Runs both parts; the exit code says whether they passed."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fixture-vault", type=Path, required=True)
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--serial")
    parser.add_argument("--large", action="store_true", help="Signal's folder in the large profile")
    parser.add_argument(
        "--no-metered", action="store_true", help="start the first import on a free network, as below API 28"
    )
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    device = Device(args.serial, args.out)
    device.skip_metered = args.no_metered
    device.adb("install", "-r", "-t", str(args.apk))
    with tempfile.TemporaryDirectory() as tmp:
        fixture = Fixture(args.fixture_vault, Path(tmp), args.large)
        try:
            invite_part(device)
            fake_part(device)
            # The reference archives are made of the standard profile only.
            library_part(device, fixture, Path(fixture.hello["phone"]), references=not args.large)
        except WalkFailed as e:
            print(f"FAILED: {e}", file=sys.stderr)
            return 1
        except OSError as e:
            # The debug server is the app's own: a refused call means the app is gone, and only the
            # device's logs say why.
            device.record_failure("the app stopped answering", {})
            print(f"FAILED: the app stopped answering: {e}", file=sys.stderr)
            return 1
        finally:
            fixture.close()
    print(f"passed; {device.shots} screenshots in {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
