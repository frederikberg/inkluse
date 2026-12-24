#!/usr/bin/env python3
"""Walk the five screens in fixture mode through the debug bridge, and screenshot each state.

Runs on the Mac against a booted simulator with the Debug build installed. Every step goes through
the same code a tap does (the bridge's `/action` and `/paste` routes call the screens' models and
the paste handler of the field on screen). Every check records what it measured, so a failure
reads as numbers, not as a verdict; the walk carries on after a failed check and fails at the end.
A walk that dies names the bridge call it stopped in and the last check that passed.

Nothing here is decided by how fast the runner is. The Signal screen's checks are held by the app
and released one at a time (`POST /checks/step`), and what each run found is read back from the
app's own record (`GET /runs/history`); an import stays active at a fixed step until the walk
releases it (`POST /import/release`), so "a run is active" is a state the walk holds; a run that
ends by itself (the breaker, a rotation) is awaited with the app's `waitIdle` action; the
paste route is used once the screen reports a field to paste into. What is left to a deadline is
a state that settles and stays (the idle timer, a screen coming up), and the deadline only bounds
how long a broken app is waited for.

The `library` walk runs the import library itself, against the mock vault and the synthetic
Signal folder of `crates/mobile/examples/fixture-vault.rs` (its binary in $FIXTURE_VAULT), which
writes Signal's folder straight into the app's Documents folder on the simulator. Its nights are
dated from shortly before the walk, so the backups the app reads are as fresh as a phone's.

    walk.py <udid> [walk names…]      walks: fresh existing breaker rotated unreadable still-writing
                                      media-waiting sign-in-ending wrong-key revoked frames-left-out
                                      vault-refused budget-too-short on-open metered notifications-off
                                      build-update setup-reminder invite archive-full library

Writes artifacts/walk.json and artifacts/<walk>-<nn>-<state>.png.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

BRIDGE = "http://127.0.0.1:8765"
BUNDLE = "com.frederikberg.inkluse"
ARTIFACTS = Path("artifacts")
RECOVERY_KEY = "abcd" * 16
# A recovery key the `wrong-key` script opens Signal's backup with; RECOVERY_KEY it does not.
OTHER_RECOVERY_KEY = "efgh" * 16
# A cancelled run closes with a checkpoint; this is how long that may take.
GRACE_SECONDS = 10
# How long a run of the import library may take on a simulator: each seal is two hash-based
# signatures, seconds each.
LIBRARY_RUN_SECONDS = 600

checks: list[dict] = []
#: Where the walk is: the bridge call in flight and the last check that was recorded.
position: dict = {"call": None, "after": None}
#: What the runs met, beside the checks: which secret store the fixture used, for one.
facts: dict = {}


def check(name: str, ok: bool, measured) -> bool:
    checks.append({"check": name, "ok": bool(ok), "measured": measured})
    position["after"] = name
    print(("ok   " if ok else "FAIL ") + f"{name}: {json.dumps(measured, default=str)[:300]}", flush=True)
    return ok


def request(method: str, path: str, body: str | None = None, timeout: float = 60):
    data = body.encode() if body is not None else (b"" if method == "POST" else None)
    req = urllib.request.Request(BRIDGE + path, data=data, method=method)
    position["call"] = f"{method} {path}"
    with urllib.request.urlopen(req, timeout=timeout) as response:
        answer = json.loads(response.read() or b"null")
    position["call"] = None
    return answer


def get(path: str):
    return request("GET", path)


def post(path: str, body: str | None = None, timeout: float = 120):
    return request("POST", path, body, timeout)


def action(name: str, **query) -> dict:
    query["name"] = name
    return post("/action?" + urllib.parse.urlencode(query))


def wait_for(describe: str, probe, timeout: float = 30, interval: float = 0.5):
    """Polls `probe` until it returns something truthy; the last value either way."""
    deadline = time.time() + timeout
    value = None
    while time.time() < deadline:
        try:
            value = probe()
        except (urllib.error.URLError, ConnectionError, TimeoutError, json.JSONDecodeError):
            value = None
        if value:
            return value
        time.sleep(interval)
    print(f"timed out waiting for {describe}", flush=True)
    return value


class Simulator:
    def __init__(self, udid: str):
        self.udid = udid

    def simctl(self, *args: str, check_rc: bool = False) -> subprocess.CompletedProcess:
        return subprocess.run(["xcrun", "simctl", *args], capture_output=True, text=True, check=check_rc)

    def terminate(self) -> None:
        self.simctl("terminate", self.udid, BUNDLE)
        # Gone means the bridge's port refuses, not merely that terminate returned.
        for _ in range(20):
            try:
                get("/health")
            except Exception:
                return
            time.sleep(0.5)

    def launch(self, script: str, reset: bool = False, extra: list[str] | None = None,
               walk_extra: bool = True) -> dict:
        """Starts the app afresh in fixture mode: `script` is a fake script's name, or `library`
        with the token in `extra`; `walk_extra` adds the walk's own launch arguments."""
        self.terminate()
        args = ["launch", self.udid, BUNDLE]
        if script != "library":
            args += ["-InkluseFixture", SCRIPT_OF.get(script, script), "-InkluseFixtureStepped", "YES"]
        args += (LAUNCH_EXTRA.get(script, []) if walk_extra else []) + (extra or [])
        if reset:
            args += ["-InkluseFixtureReset", "YES"]
        self.simctl(*args)
        state = wait_for("the bridge after launch", lambda: get("/state"), timeout=40)
        # The bridge starts at the end of launch; the first screen settles right after.
        time.sleep(1.5)
        return get("/state") if state else {}

    def screenshot(self, name: str, shows: str | None = None, below: list[str] | None = None) -> int:
        """A picture of the screen. `shows` names the status screen's state the picture is of, and
        `below` the app's states under it: the bridge's account of the screen must say the same,
        so each picture is known to show the state its name claims."""
        time.sleep(1.2)
        if shows is not None or below is not None:
            screen = get("/status/screen")
            found = (screen.get("state"), [n["state"] for n in screen.get("below", [])])
            check(f"screenshot {name} shows {shows}{' with ' + ', '.join(below) if below else ''}",
                  (shows is None or found[0] == shows) and (below is None or found[1] == below),
                  {"state": found[0], "below": found[1], "sentence": screen.get("sentence"),
                   "buttons": screen.get("buttons")})
        path = ARTIFACTS / f"{name}.png"
        self.simctl("io", self.udid, "screenshot", str(path))
        size = path.stat().st_size if path.exists() else 0
        check(f"screenshot {name} is not blank", size > 20_000, size)
        return size

    def reinstall(self) -> None:
        """Installs the app again from its own bundle: the system forgets what the person answered
        about notifications, as on a new install."""
        self.terminate()
        app = self.simctl("get_app_container", self.udid, BUNDLE, "app", check_rc=True).stdout.strip()
        copy = Path(tempfile.mkdtemp(prefix="inkluse-app-")) / Path(app).name
        subprocess.run(["cp", "-R", app, str(copy)], check=True)
        self.simctl("uninstall", self.udid, BUNDLE, check_rc=True)
        self.simctl("install", self.udid, str(copy), check_rc=True)

    def pbpaste(self) -> str:
        return self.simctl("pbpaste", self.udid).stdout.strip()

    def pbcopy(self, text: str) -> None:
        """Writes the pasteboard from outside the app, as a password manager's Copy does."""
        subprocess.run(["xcrun", "simctl", "pbcopy", self.udid], input=text, text=True, check=True)

    def documents(self) -> Path:
        """The app's Documents folder on the host: the folder Signal writes into on a phone."""
        data = self.simctl("get_app_container", self.udid, BUNDLE, "data", check_rc=True).stdout.strip()
        folder = Path(data) / "Documents"
        folder.mkdir(parents=True, exist_ok=True)
        return folder


#: The fake's script of a walk not named after one.
SCRIPT_OF = {"sign-in-ending": "fresh", "on-open": "fresh", "metered": "fresh", "notifications-off": "breaker",
             "build-update": "fresh", "setup-reminder": "fresh"}

#: A build made 85 days ago: its "test build ends soon" is due.
OLD_BUILD = str(int(time.time()) - 85 * 86_400)

#: Launch arguments a walk's app gets beyond its script's.
LAUNCH_EXTRA: dict[str, list[str]] = {
    # Signed in 175 of 180 days ago: the sign-in ends within the week.
    "sign-in-ending": ["-InkluseFixtureSignedInDaysAgo", "175"],
    # The system's answer about the network is kept out until the walk gives one.
    "metered": ["-InkluseNetworkUnknown", "YES"],
    # Setup does not ask for notification permission, as if the person had not answered.
    "notifications-off": ["-InkluseNotificationsUnasked", "YES"],
    "build-update": ["-InkluseBuildDate", OLD_BUILD],
    # Signed in two days ago and left there: the setup reminder is due.
    "setup-reminder": ["-InkluseFixtureSignedInDaysAgo", "2"],
}


def state() -> dict:
    return get("/state")


def paste(text: str) -> dict:
    """Pastes into the field on screen, once the app reports there is one."""
    wait_for("a paste field on screen", lambda: get("/screen/current").get("pasteField") or None, timeout=30)
    return post("/paste", text)


def import_state() -> dict:
    return get("/import/state")


def kind_of(identifier: str) -> str:
    """`needs-you-1766400000` → `needs-you`: a notification's series."""
    return identifier.rsplit("-", 1)[0]


def notifications() -> dict:
    """What is pending and what was shown, by series: the earliest pending time, whether one is
    due at once or was shown, and the texts."""
    found: dict = {}
    for shown, entries in ((True, get("/notifications/delivered")), (False, get("/notifications/pending"))):
        for n in entries:
            entry = found.setdefault(kind_of(n["id"]), {"next": None, "now": False, "bodies": []})
            entry["bodies"].append(n.get("body") or "")
            at = n.get("fireAt")
            if shown or at is None:
                entry["now"] = True
            elif entry["next"] is None or stamp(at) < stamp(entry["next"]):
                entry["next"] = at
    return found


def expected_notifications() -> dict:
    """The series the app's own state calls for now, each with its next time and whether one is
    due at once: the status's times and its repeat, the sign-in's end a week ahead, the build's
    age, and while setup is not through only the setup reminder of those of the status. Each is
    due at its start and again every repeat while it stands."""
    status = get("/status")
    s = state()
    notify = status.get("notify", {})
    every = notify.get("repeatEverySeconds") or 0
    now = time.time()
    unfinished = s["progress"].get("unfinishedSince")
    if unfinished:
        after = notify.get("setupReminderAfterSeconds") or 0
        series = {"setup-unfinished": (iso(stamp(unfinished) + after) if after else None, None)}
    else:
        series = {
            "source-stale": (notify.get("sourceStaleAt"), None),
            "not-running": (notify.get("notRunningAt"), None),
            "needs-you": (notify.get("needsYouAt") if notify.get("needsYou") else None, None),
        }
    ends = s["progress"].get("signInEndsAt")
    if ends:
        series["sign-in-ending"] = (iso(stamp(ends) - 7 * 86_400), stamp(ends))
    built = s.get("buildDate")
    if built:
        series["build-ending"] = (iso(stamp(built) + 80 * 86_400), stamp(built) + 90 * 86_400)
    expected = {}
    for kind, (start, until) in series.items():
        if not start:
            continue
        first = stamp(start)
        due_now = first <= now and (until is None or first < until)
        index = 0 if first > now else (int((now - first) // every) + 1 if every > 0 else None)
        upcoming = None if index is None else first + index * every
        if upcoming is not None and until is not None and upcoming >= until:
            upcoming = None
        if due_now or upcoming is not None:
            expected[kind] = {"next": iso(upcoming) if upcoming else None, "now": due_now}
    return expected


def check_notifications(walk: str, contains: dict | None = None) -> None:
    """The notifications pending or shown equal what the status, the sign-in and the build call
    for: each series at its next time, the one due already shown, and nothing shown of a series
    not yet due; `contains` names words a series' text must hold."""
    def same(want: dict, have: dict) -> bool:
        return set(want) == set(have) and all(
            (want[k]["next"] is None or close(have[k]["next"], want[k]["next"]))
            and want[k]["now"] == have[k]["now"] for k in want)

    def settled():
        want, have = expected_notifications(), notifications()
        return (want, have) if same(want, have) else None

    # The app schedules after a run ends, on its own task: a state that settles and stays.
    found = wait_for("the notifications to be scheduled", settled, timeout=30) or (expected_notifications(), notifications())
    want, have = found
    texts_ok = all(any(word in body for body in have.get(k, {}).get("bodies", [])) for k, word in (contains or {}).items())
    measured = {"expected": want, "found": {k: {"next": v["next"], "now": v["now"], "body": v["bodies"][:1]}
                                            for k, v in have.items()}}
    if not (same(want, have) and texts_ok):
        # What each plan the app applied handed over, kept and took back.
        measured["plans"] = [f'{e["at"]} {e["message"]}' for e in get("/logs?limit=500")
                             if e.get("category") == "notifications"][-12:]
    check(f"{walk}: the notifications equal what the status, the sign-in and the build call for",
          same(want, have) and texts_ok, measured)


def stamp(text: str) -> float:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def iso(seconds: float) -> str:
    return datetime.fromtimestamp(seconds).astimezone().isoformat()


# MARK: Setup, step by step, ending the app after each one


def setup_new_archive(sim: Simulator, walk: str, restart_every_step: bool) -> str:
    """Steps 1 to 6 for a new archive. Returns the archive key."""
    s = sim.launch(walk, reset=True)
    check(f"{walk}: a fresh start shows the server screen", s.get("step") == "server", s.get("step"))
    if restart_every_step:
        sim.screenshot(f"{walk}-01-server")

    s = action("signIn", address="inkluse.example.org")
    check(f"{walk}: signed in, choosing the archive", s.get("archivePhase") == "choose:0", s.get("archivePhase"))
    if restart_every_step:
        sim.screenshot(f"{walk}-02-archive")
        s = sim.launch(walk)
        s = wait_for("the archive choice after restart", lambda: state() if state().get("archivePhase") == "choose:0" else None, 30) or s
        check(f"{walk}: after a restart still choosing, sign-in kept", s.get("archivePhase") == "choose:0", s.get("archivePhase"))

    s = action("create")
    anchor = s.get("interimKeyAnchor")
    check(f"{walk}: a new key is shown and the device key exists first",
          s.get("archivePhase") == "newKey" and anchor and s["secrets"].get("deviceKey"),
          {"phase": s.get("archivePhase"), "anchor": anchor, "deviceKey": s["secrets"].get("deviceKey")})
    check(f"{walk}: the window is covered while the key shows and the app is not in front",
          s.get("keyOnScreen") is True, s.get("keyOnScreen"))
    if restart_every_step:
        sim.screenshot(f"{walk}-03-new-key")
        s = sim.launch(walk)
        s = wait_for("the new key after restart", lambda: state() if state().get("archivePhase") == "newKey" else None, 30) or s
        check(f"{walk}: after a restart the same key is shown",
              s.get("archivePhase") == "newKey" and s.get("interimKeyAnchor") == anchor,
              {"phase": s.get("archivePhase"), "before": anchor, "after": s.get("interimKeyAnchor")})

    action("copyArchiveKey")
    copy = get("/pasteboard/last-copy")
    check(f"{walk}: the copied archive key is local-only and expires",
          copy.get("localOnly") is True and 0 < (copy.get("expiresInSeconds") or 0) <= 600, copy)
    key = sim.pbpaste()
    check(f"{walk}: the pasteboard holds the archive key", key == s.get("interimKeyText"),
          {"pasteboardPrefix": key[:24], "length": len(key)})
    key = s.get("interimKeyText") or key

    facts.setdefault("secretBackend", s.get("secretBackend"))
    # The app's own copy, pasted straight back, proves nothing was saved anywhere.
    own = paste(key)
    s = state()
    check(f"{walk}: the paste-back refuses the copy this screen made",
          own.get("accepted") is False and "still the copy" in (own.get("message") or "")
          and s["progress"].get("keyConfirmed") is False,
          {"paste": own, "keyConfirmed": s["progress"].get("keyConfirmed")})
    if restart_every_step:
        sim.screenshot(f"{walk}-04-own-copy-refused")

    # From here the pasteboard is written from outside the app, as the password manager does.
    foreign = get("/fixture/keys")["foreign"]
    sim.pbcopy(foreign)
    wrong = paste(foreign)
    s = state()
    check(f"{walk}: a wrong paste-back is refused and creates nothing",
          wrong.get("accepted") is False and s["progress"].get("enrolledAnchor") is None
          and s.get("archivePhase") == "newKey",
          {"paste": wrong, "phase": s.get("archivePhase"), "enrolled": s["progress"].get("enrolledAnchor")})
    if restart_every_step:
        sim.screenshot(f"{walk}-04-wrong-paste-back")

    sim.pbcopy(key)
    right = paste(key)
    s = wait_for("the device list line", lambda: state() if state().get("archivePhase", "").startswith("devices") else None, 30) or state()
    check(f"{walk}: the paste-back leads to what will be signed",
          right.get("accepted") is True and s.get("archivePhase", "").startswith("devices"),
          {"paste": right, "phase": s.get("archivePhase")})
    if restart_every_step:
        sim.screenshot(f"{walk}-05-before-signing")
        s = sim.launch(walk)
        s = wait_for("the device list after restart", lambda: state() if state().get("archivePhase", "").startswith("devices") else None, 30) or s
        check(f"{walk}: after a restart it continues before signing with the same key",
              s.get("archivePhase", "").startswith("devices") and s.get("interimKeyAnchor") == anchor,
              {"phase": s.get("archivePhase"), "anchor": s.get("interimKeyAnchor")})

    s = action("enrol")
    check(f"{walk}: enrolled into the same archive, read key stored, archive key forgotten",
          s.get("step") == "signal" and s["progress"].get("enrolledAnchor") == anchor
          and s["secrets"].get("readKey") and not s["secrets"].get("interimArchiveKey")
          and s.get("keyOnScreen") is False,
          {"step": s.get("step"), "enrolled": s["progress"].get("enrolledAnchor"), "secrets": s.get("secrets"),
           "keyOnScreen": s.get("keyOnScreen")})
    if restart_every_step:
        sim.screenshot(f"{walk}-06-signal")
        s = sim.launch(walk)
        check(f"{walk}: after a restart the Signal step", s.get("step") == "signal", s.get("step"))
    return key


def paste_recovery_key_and_watch(sim: Simulator, walk: str, until_first_look: bool, repeats: int = 3) -> list:
    """Step 7, then the live line through each state the checks report."""
    pasted = paste(RECOVERY_KEY)
    check(f"{walk}: Signal's recovery key accepted", pasted.get("accepted") is True, pasted)
    return step_checks(sim, walk, until_first_look, repeats)


def step_checks(sim: Simulator, walk: str, until_first_look: bool, repeats: int = 3) -> list:
    """Releases the Signal screen's checks one at a time and photographs the line after each.

    The app holds every check until released, so the screen shows one state for as long as the
    walk looks at it, and the app's own record lists every check that ran. Returns that record as
    (result, reason) pairs: up to the first look, or `repeats` checks when no first look is due.
    """
    seen: list = []
    for number in range(1, (6 if until_first_look else repeats) + 1):
        record = post("/checks/step")
        if isinstance(record, dict):
            check(f"{walk}: the app steps its checks", False, record)
            break
        seen = [(e["result"], e["reason"]) for e in record if e["kind"] == "check"]
        marker = seen[-1]
        sim.screenshot(f"{walk}-live-{number:02d}-{marker[1] or marker[0]}")
        if until_first_look and marker[0] == "ok":
            break
    return seen


def to_home(sim: Simulator, walk: str) -> str:
    key = setup_new_archive(sim, walk, restart_every_step=False)
    paste_recovery_key_and_watch(sim, walk, until_first_look=True)
    return key


def finish_import() -> dict:
    """Lets the held import run to its end; answers once no run is active."""
    return post("/import/release", timeout=150)


def idle_disabled() -> bool:
    return bool(import_state().get("idleTimerDisabled"))


def wait_idle_timer(expected: bool, timeout: float = 30) -> dict:
    wait_for(f"idle timer {expected}", lambda: idle_disabled() == expected or None, timeout)
    return import_state()


# MARK: The walks


def walk_fresh(sim: Simulator) -> None:
    walk = "fresh"
    setup_new_archive(sim, walk, restart_every_step=True)
    seen = paste_recovery_key_and_watch(sim, walk, until_first_look=True)
    check("fresh: the live line went from waiting through still writing to the first look",
          seen == [("waiting", "noBackup"), ("waiting", "signalStillWriting"), ("ok", None)], seen)

    action("startImport")
    current = wait_idle_timer(True)
    check("fresh: screen kept on while the import runs on its screen",
          current.get("importing") and current.get("importScreenVisible") and current.get("idleTimerDisabled"),
          current)
    line = wait_for("the progress line", lambda: (import_state().get("progress") or {}).get("line"), 30) or ""
    check("fresh: the progress names its step of three", line.startswith("Step ") and " of 3: " in line, line)
    check_notifications("fresh while the first import runs")
    sim.screenshot("fresh-07-importing")

    action("openKeys")
    current = wait_idle_timer(False)
    check("fresh: screen may sleep while Keys covers the import",
          current.get("importing") and not current.get("importScreenVisible") and not current.get("idleTimerDisabled"),
          current)
    action("revealReadKey")
    keys = get("/keys/state")
    check("fresh: the read key is shown after device authentication",
          keys.get("revealed") and keys.get("authenticationsGranted") == keys.get("authenticationRequests") == 1, keys)
    sim.screenshot("fresh-08-keys-read-key")
    action("copyReadKey")
    copy = get("/pasteboard/last-copy")
    check("fresh: the copied read key is local-only and expires",
          copy.get("localOnly") is True and 0 < (copy.get("expiresInSeconds") or 0) <= 600, copy)
    s = state()
    check("fresh: the shown read key covers the window when the app is not in front", s.get("keyOnScreen") is True,
          s.get("keyOnScreen"))
    action("leftFront")
    keys = get("/keys/state")
    check("fresh: the read key is forgotten when the app leaves the front", keys.get("revealed") is False, keys)
    action("closeKeys")
    current = wait_idle_timer(True)
    check("fresh: screen kept on again back on the import", current.get("idleTimerDisabled") is True, current)

    action("openHelp")
    current = wait_idle_timer(False)
    check("fresh: screen may sleep while help covers the import", current.get("idleTimerDisabled") is False, current)
    action("openAbout")
    about = wait_for("the licence screen", lambda: get("/about") if get("/about").get("showing") else None, 10) or get("/about")
    check("fresh: the help leads to the licence, the source's address and the notices the build carries",
          about.get("showing") is True and about.get("licence") == "AGPL-3.0-only"
          and about.get("source") == "https://github.com/frederikberg/inkluse" and (about.get("notices") or 0) > 100,
          about)
    sim.screenshot("fresh-08-about")
    action("closeHelp")
    wait_idle_timer(True)

    played = post("/background/continued?expireAfter=2", timeout=60)
    current = import_state()
    check("fresh: the system ending the continued task with the app in front leaves the run going",
          played.get("completed") is True and played["record"].get("expired") and played["record"].get("keptInFront")
          and current.get("importing") and current.get("idleTimerDisabled") is True
          and not current.get("continuedAttached"),
          {"played": played, "import": current})

    started = time.time()
    played = post("/background/continued?expireAfter=2&inFront=false", timeout=60)
    current = import_state()
    check("fresh: the continued task's expiration out of the front stops the run cleanly",
          played.get("completed") is False and played["record"].get("expired")
          and not played["record"].get("keptInFront") and played["record"].get("result") == "cancelled"
          and (played["record"].get("cancelSeconds") or 99) < GRACE_SECONDS and not current.get("importing"),
          {"played": played, "seconds": round(time.time() - started, 1)})
    current = wait_idle_timer(False)
    check("fresh: screen may sleep once the run has stopped", current.get("idleTimerDisabled") is False, current)
    sim.screenshot("fresh-09-stopped", shows="cancelled")

    action("continueImport")
    wait_idle_timer(True)
    finish_import()
    current = wait_idle_timer(False)
    check("fresh: the import finished and the screen may sleep again",
          not current.get("importing") and current.get("lastResult") == "ok" and current.get("idleTimerDisabled") is False,
          current)
    sim.screenshot("fresh-10-status", shows="ok", below=[])
    screen = get("/status/screen")
    labels = [line["label"] for line in screen.get("lines", [])]
    check("fresh: the status screen shows the storage used and the sign-in's end, and offers a run",
          "Inkluse on this phone" in labels and "Sign-in ends" in labels and screen.get("sentence") is None
          and screen.get("buttons") == ["archive_now"] and screen.get("runsOnOpen") is False, screen)
    check_notifications("fresh")
    # How long the system took to answer the first permission request of a fresh simulator; the
    # paste does not wait for it.
    facts["notificationAuthorization"] = get("/notifications/authorization")

    played = post("/background/nightly?expireAfter=3&inFront=false", timeout=90)
    check("fresh: the nightly task's expiration out of the front stops its run cleanly",
          played["record"].get("started") and played["record"].get("expired") and played.get("completed") is False
          and played["record"].get("result") == "cancelled" and (played["record"].get("cancelSeconds") or 99) < GRACE_SECONDS,
          played)

    folder = get("/folder")
    check("fresh: Documents is shared in Files, out of backups, with the placeholder",
          folder.get("excludedFromBackup") == "true" and folder.get("placeholder") == "true"
          and folder.get("fileSharing") in ("1", "true") and folder.get("openInPlace") in ("1", "true"),
          folder)
    # A simulator's file system keeps no protection class (it reads back "none"), so this checks
    # the request the app made at start; on a phone the read-back `protection` is the fact.
    check("fresh: Documents was asked for until-first-unlock (requested; the simulator keeps no class)",
          folder.get("protectionRequested") == "NSFileProtectionCompleteUntilFirstUserAuthentication"
          and folder.get("protectionRequestError") == "none",
          folder)


def close(a: str, b: str, seconds: float = 2) -> bool:
    try:
        return abs(datetime.fromisoformat(a.replace("Z", "+00:00")).timestamp()
                   - datetime.fromisoformat(b.replace("Z", "+00:00")).timestamp()) <= seconds
    except (AttributeError, ValueError):
        return False


def walk_existing(sim: Simulator) -> None:
    walk = "existing"
    sim.launch(walk, reset=True)
    s = action("signIn", address="inkluse.example.org")
    check("existing: the sign-in's archive is found", s.get("archivePhase") == "choose:1", s.get("archivePhase"))
    sim.screenshot("existing-01-found")
    action("create")
    sim.screenshot("existing-02-create-another-asks")
    s = state()
    check("existing: creating another asks once more", s.get("archivePhase") == "confirmAnother", s.get("archivePhase"))
    action("resume")
    s = action("existing")
    keys = get("/fixture/keys")
    pasted = paste(keys["foreign"])
    check("existing: a key of another archive is refused", pasted.get("accepted") is False
          and "another archive" in (pasted.get("message") or ""), pasted)
    sim.screenshot("existing-03-other-archive")
    s = state()
    pasted = paste(keys["existing"])
    s = wait_for("the devices", lambda: state() if state().get("archivePhase", "").startswith("devices") else None, 30) or state()
    check("existing: before signing it says how many other devices it asks about",
          s.get("archivePhase") == "devices:This archive has 1 other device", s.get("archivePhase"))
    sim.screenshot("existing-04-devices")
    s = action("answer", device="%032x" % 1, answer="notInUse")
    s = action("enrol")
    check("existing: enrolled after answering about the other device", s.get("step") == "signal", s.get("step"))


def archive_then_trip_breaker(walk: str) -> None:
    """The first import archives the backup; the next one finds it changed past the breaker."""
    action("startImport")
    finish_import()
    current = import_state()
    check(f"{walk}: the first import archives the backup", current.get("lastResult") == "ok", current)
    action("archiveNow")
    action("waitIdle")


def walk_breaker(sim: Simulator) -> None:
    to_home(sim, "breaker")
    archive_then_trip_breaker("breaker")
    current = import_state()
    check("breaker: the run stops at the breaker and offers its diagnostic and Import anyway",
          current.get("lastReason") == "breaker" and current.get("buttons") == ["share_diagnostic", "import_anyway"]
          and get("/status/screen").get("diagnostic") is True, current)
    sim.screenshot("breaker-01-needs-you", shows="breaker")
    check_notifications("breaker", {"needs-you": "Open Inkluse to decide"})
    action("importAnyway")
    finish_import()
    current = import_state()
    check("breaker: Import anyway completes", current.get("lastResult") == "ok", current)
    check_notifications("breaker after Import anyway")


def walk_rotated(sim: Simulator) -> None:
    key = to_home(sim, "rotated")
    action("startImport")
    action("waitIdle")
    current = import_state()
    check("rotated: the run reports the rotation elsewhere",
          current.get("lastReason") == "rotatedElsewhere" and "paste_archive_key" in current.get("buttons", []), current)
    sim.screenshot("rotated-01-needs-you", shows="rotated_elsewhere")
    check_notifications("rotated", {"needs-you": "paste the archive key"})
    action("openKeys", act="rotated")
    pasted = paste(key)
    keys = get("/keys/state")
    check("rotated: the archive key brings this phone to the current generation", pasted.get("accepted") is True, keys)
    sim.screenshot("rotated-02-keys")
    action("closeKeys")
    action("continueImport")
    finish_import()
    current = import_state()
    check("rotated: the next import completes", current.get("lastResult") == "ok", current)


def no_check_waits(seconds: float = 6) -> dict:
    """The Signal screen's state after longer than its pause between checks: a check it asked
    for would be waiting at the app's gate by then."""
    time.sleep(seconds)
    return state()


def walk_unreadable(sim: Simulator) -> None:
    walk = "unreadable"
    setup_new_archive(sim, walk, restart_every_step=False)
    seen = paste_recovery_key_and_watch(sim, walk, until_first_look=False, repeats=1)
    check("unreadable: the check ends in a diagnostic, nothing uploaded", seen == [("failed", "unreadableBackup")], seen)
    s = no_check_waits()
    signal = s.get("signal", {})
    check("unreadable: a failed check is not repeated by itself and offers its diagnostic and another key",
          s.get("checkWaiting") is False and signal.get("stoppedOnFailure") and signal.get("diagnostic")
          and signal.get("offersAnotherRecoveryKey"),
          {"checkWaiting": s.get("checkWaiting"), "signal": signal})
    sim.screenshot("unreadable-01-share-diagnostic")
    action("checkAgain")
    seen = step_checks(sim, walk, until_first_look=False, repeats=1)
    check("unreadable: Check again checks once more", seen == [("failed", "unreadableBackup")] * 2, seen)


def walk_wrong_key(sim: Simulator) -> None:
    """Signal's recovery key from an older password-manager item: the check says so, and another
    key is pasted on the same screen."""
    walk = "wrong-key"
    setup_new_archive(sim, walk, restart_every_step=False)
    seen = paste_recovery_key_and_watch(sim, walk, until_first_look=False, repeats=1)
    s = no_check_waits()
    signal = s.get("signal", {})
    check("wrong-key: the check says the key is wrong and offers to paste another, not repeating itself",
          seen == [("failed", "wrongSignalKey")] and s.get("checkWaiting") is False
          and signal.get("offersAnotherRecoveryKey") and "Keys" not in (signal.get("text") or ""),
          {"seen": seen, "checkWaiting": s.get("checkWaiting"), "signal": signal})
    check("wrong-key: a wrong recovery key offers no diagnostic to share, and no line says the key is fine",
          signal.get("diagnostic") is False and signal.get("recoveryKeyFailed") is True, signal)
    sim.screenshot("wrong-key-01-paste-another")
    pasted = paste(OTHER_RECOVERY_KEY)
    check("wrong-key: another recovery key is accepted on the Signal step", pasted.get("accepted") is True, pasted)
    seen = step_checks(sim, walk, until_first_look=True)
    check("wrong-key: the other key gives the first look", seen and seen[-1] == ("ok", None), seen)
    s = state()
    check("wrong-key: no recovery key is offered once the first look is there",
          s.get("signal", {}).get("offersAnotherRecoveryKey") is False, s.get("signal"))
    sim.screenshot("wrong-key-02-first-look")


def walk_revoked(sim: Simulator) -> None:
    """This phone marked lost from another device: Set up this phone again asks first, keeps the
    sign-in, Signal's key and the device-list memory, and enrols a new device key that imports."""
    walk = "revoked"
    key = to_home(sim, walk)
    action("startImport")
    action("waitIdle")
    current = import_state()
    check("revoked: the run reports this phone revoked and offers to set it up again",
          current.get("lastReason") == "revoked" and "set_up_again" in current.get("buttons", []), current)
    sim.screenshot("revoked-01-needs-you", shows="revoked")
    old = state()
    old_device = old.get("deviceId")

    s = action("startOver")
    check("revoked: nothing is set up again without the dialog's yes",
          s.get("step") == "home" and s.get("deviceId") == old_device, {"step": s.get("step"), "device": s.get("deviceId")})

    s = action("confirmStartOver")
    check("revoked: set up again keeps the sign-in, Signal's key and only the memory of the state",
          s.get("step") == "archive" and not s["secrets"].get("deviceKey") and not s["secrets"].get("readKey")
          and s["secrets"].get("signIn") and s["secrets"].get("signalBackupKey")
          and s.get("stateFiles") == ["memory.json"],
          {"step": s.get("step"), "secrets": s.get("secrets"), "stateFiles": s.get("stateFiles")})
    sim.screenshot("revoked-02-archive-again")
    action("existing")
    pasted = paste(key)
    s = wait_for("the devices", lambda: state() if state().get("archivePhase", "").startswith("devices") else None, 30) or state()
    check("revoked: the archive key leads to what will be signed", pasted.get("accepted") is True
          and s.get("archivePhase", "").startswith("devices"), {"paste": pasted, "phase": s.get("archivePhase")})
    s = action("enrol")
    check("revoked: enrolled again under a new device key, on to the Signal step",
          s.get("step") == "signal" and s.get("deviceId") not in (None, old_device)
          and "memory.json" in (s.get("stateFiles") or []),
          {"step": s.get("step"), "device": s.get("deviceId"), "old": old_device, "stateFiles": s.get("stateFiles")})
    seen = step_checks(sim, walk, until_first_look=True)
    check("revoked: the check gives the first look with the kept recovery key", seen and seen[-1] == ("ok", None), seen)
    action("startImport")
    finish_import()
    current = import_state()
    check("revoked: the new device imports", current.get("lastResult") == "ok", current)
    sim.screenshot("revoked-03-status", shows="ok")


def walk_still_writing(sim: Simulator) -> None:
    setup_new_archive(sim, "still-writing", restart_every_step=False)
    seen = paste_recovery_key_and_watch(sim, "still-writing", until_first_look=False)
    check("still-writing: no first look while Signal is still writing",
          seen and all(m == ("waiting", "signalStillWriting") for m in seen), seen)


def walk_media_waiting(sim: Simulator) -> None:
    to_home(sim, "media-waiting")
    action("startImport")
    finish_import()
    current = import_state()
    screen = get("/status/screen")
    waiting = next((line["value"] for line in screen.get("lines", []) if line["label"] == "Waiting"), "")
    check("media-waiting: the run keeps media for Wi-Fi and says so",
          current.get("lastResult") == "okMediaWaiting" and "GB of media" in waiting
          and screen.get("state") == "metered_network" and "continue_import" in screen.get("buttons", []),
          {"import": current, "screen": screen})
    sim.screenshot("media-waiting-01-status", shows="metered_network")
    check_notifications("media-waiting")


def walk_sign_in_ending(sim: Simulator) -> None:
    to_home(sim, "sign-in-ending")
    action("startImport")
    finish_import()
    screen = get("/status/screen")
    below = screen.get("below") or [{}]
    check("sign-in-ending: in its last week the status screen asks to sign in again, below its own state",
          "sign-in ends around" in (below[0].get("sentence") or "")
          and screen.get("buttons") == ["archive_now", "sign_in"], screen)
    sim.screenshot("sign-in-ending-01-status", shows="ok", below=["sign_in_ending"])
    check_notifications("sign-in-ending")


def walk_needs_you(sim: Simulator, walk: str, reason: str, words: str, settles: bool, held: bool = True,
                   notice: str | None = None) -> None:
    """An import that ends in `reason`, which only the person can end: the status screen says
    `words` with a way on, and it notifies at once, with `notice` in its text where given.
    `settles` when the next import ends it; a run not `held` ends before the step where imports
    are held."""
    to_home(sim, walk)
    action("startImport")
    if held:
        finish_import()
    else:
        action("waitIdle")
    current = import_state()
    screen = get("/status/screen")
    check(f"{walk}: the run ends needing the person, and the status says what to do",
          current.get("lastReason") == reason and get("/status").get("notify", {}).get("needsYou") == reason
          and words in (screen.get("sentence") or "") and screen.get("buttons"),
          {"import": current, "screen": screen})
    sim.screenshot(f"{walk}-01-needs-you", shows=screen.get("state"))
    check_notifications(walk, {"needs-you": notice or words})
    action("continueImport")
    finish_import()
    status = get("/status")
    check(f"{walk}: the next import ends it" if settles else f"{walk}: it stands until an update reads them",
          (status.get("notify", {}).get("needsYou") is None) == settles, status)
    sim.screenshot(f"{walk}-02-after")


def walk_frames_left_out(sim: Simulator) -> None:
    walk_needs_you(sim, "frames-left-out", "framesLeftOut", "3 items", settles=False)
    screen = get("/status/screen")
    left = next((line["value"] for line in screen.get("lines", []) if line["label"] == "Left out"), "")
    check("frames-left-out: the status lines count what is left out", "3 items" in left, screen)


def walk_vault_refused(sim: Simulator) -> None:
    walk_needs_you(sim, "vault-refused", "vaultRefused", "server refused", settles=True)


def walk_budget_too_short(sim: Simulator) -> None:
    walk_needs_you(sim, "budget-too-short", "budgetTooShort", "tap Continue import", settles=True,
                   held=False, notice="Open Inkluse on the charger")


def walk_on_open(sim: Simulator) -> None:
    """An import that stopped asks for a run when the app comes to the front, and one starts; a
    fresh status offers Archive now and starts nothing by itself."""
    walk = "on-open"
    to_home(sim, walk)
    action("startImport")
    wait_for("the import to hold", lambda: import_state().get("importing") or None, 30)
    action("cancelRun")
    action("waitIdle")
    screen = get("/status/screen")
    check(f"{walk}: an import that stopped says so, offers Continue import and asks for a run on open",
          screen.get("state") == "cancelled" and screen.get("buttons") == ["continue_import"]
          and screen.get("runsOnOpen") is True, screen)
    sim.screenshot(f"{walk}-01-stopped", shows="cancelled")
    action("cameToFront")
    current = wait_for("a run started on open", lambda: import_state() if import_state().get("importing") else None, 30) \
        or import_state()
    check(f"{walk}: coming to the front starts the import, with the screen kept on",
          current.get("importing") is True and current.get("idleTimerDisabled") is True, current)
    finish_import()
    action("cameToFront")
    time.sleep(2)
    current = import_state()
    screen = get("/status/screen")
    check(f"{walk}: a fresh status starts nothing on open and still offers Archive now",
          not current.get("importing") and screen.get("state") == "ok" and screen.get("buttons") == ["archive_now"],
          {"import": current, "screen": screen})
    sim.screenshot(f"{walk}-02-ok", shows="ok")


def network() -> dict:
    return get("/network")


def walk_metered(sim: Simulator) -> None:
    """Media waits on a network not yet known and on one that turns metered mid-run; the
    mobile-data switch lets it go, both ways."""
    walk = "metered"
    to_home(sim, walk)
    known = network()
    check(f"{walk}: a network the system has not answered for counts as metered",
          known.get("known") is False and known.get("metered") is True, known)
    action("startImport")
    finish_import()
    current = import_state()
    screen = get("/status/screen")
    check(f"{walk}: an import on a network not yet known sends no media and says it waits for Wi-Fi",
          current.get("lastReason") == "meteredNetwork" and screen.get("state") == "metered_network"
          and screen.get("buttons") == ["continue_import"], {"import": current, "screen": screen})
    sim.screenshot(f"{walk}-01-waits-for-wifi", shows="metered_network")

    post("/network?metered=false")
    action("continueImport")
    wait_for("the import to hold", lambda: import_state().get("importing") or None, 30)
    post("/network?metered=true")
    turned = wait_for("the run to start again without media",
                      lambda: network() if network().get("restartsForNetwork") == 1 else None, 30) or network()
    finish_import()
    current = import_state()
    check(f"{walk}: a network turning metered mid-run stops the media and the run goes on without",
          turned.get("restartsForNetwork") == 1 and current.get("lastReason") == "meteredNetwork",
          {"network": turned, "import": current})

    action("setMobileData", on="true")
    action("continueImport")
    finish_import()
    current = import_state()
    check(f"{walk}: with Send media on mobile data on, media goes up on the metered network",
          current.get("lastResult") == "ok" and network().get("mediaOnMobileData") is True, current)
    sim.screenshot(f"{walk}-02-mobile-data-on", shows="ok")
    action("setMobileData", on="false")
    check(f"{walk}: the switch turns off again", network().get("mediaOnMobileData") is False, network())


def walk_notifications_off(sim: Simulator) -> None:
    """Notifications never allowed: the status screen says so with the button that turns them on,
    nothing counts as given, and once they are on the standing needs-you notification comes."""
    walk = "notifications-off"
    sim.reinstall()
    to_home(sim, walk)
    permission = get("/notifications/authorization")
    check(f"{walk}: setup left the permission unanswered", permission.get("allowed") is False, permission)
    archive_then_trip_breaker(walk)
    screen = get("/status/screen")
    check(f"{walk}: the status screen says notifications are off, below the state, with Turn on notifications",
          screen.get("state") == "breaker" and [n["state"] for n in screen.get("below", [])] == ["notifications_off"]
          and "turn_on_notifications" in screen.get("buttons", []) and "import_anyway" in screen.get("buttons", []),
          screen)
    sim.screenshot(f"{walk}-01-off", shows="breaker", below=["notifications_off"])
    action("turnOnNotifications")
    shown = wait_for("the needs-you notification once allowed",
                     lambda: notifications() if notifications().get("needs-you", {}).get("now") else None, 30) \
        or notifications()
    screen = get("/status/screen")
    check(f"{walk}: once notifications are on, the needs-you notification not shown before comes at once",
          shown.get("needs-you", {}).get("now") is True and not screen.get("below"),
          {"notifications": shown, "below": screen.get("below")})
    sim.screenshot(f"{walk}-02-on", shows="breaker", below=[])


def walk_build_update(sim: Simulator) -> None:
    """An old test build's "ends soon" is due and said on the status screen; the build that
    replaces it clears that notice at launch and plans its own."""
    walk = "build-update"
    to_home(sim, walk)
    action("startImport")
    finish_import()
    check_notifications(f"{walk} old build")
    old = notifications().get("build-ending", {})
    check(f"{walk}: the old build's notice is due and shown", old.get("now") is True, old)
    sim.screenshot(f"{walk}-01-old-build", shows="ok", below=["build_ending"])
    sim.launch(walk, walk_extra=False)
    fresh = wait_for("the new build's plan",
                     lambda: notifications() if not notifications().get("build-ending", {}).get("now") else None, 30) \
        or notifications()
    check(f"{walk}: after the update no notice of the old build is pending or shown",
          not fresh.get("build-ending", {}).get("now"), fresh)
    check_notifications(f"{walk} new build")
    sim.screenshot(f"{walk}-02-new-build", shows="ok", below=[])


def walk_setup_reminder(sim: Simulator) -> None:
    """A setup left after the sign-in is reminded of a day later, each completed step plans the
    reminder anew from itself, and Start import ends it."""
    walk = "setup-reminder"
    s = sim.launch(walk, reset=True)
    check(f"{walk}: a fresh start shows the server screen", s.get("step") == "server", s.get("step"))
    s = action("signIn", address="inkluse.example.org")
    check(f"{walk}: signed in two days ago, the setup is not through", bool(s["progress"].get("unfinishedSince")),
          s.get("progress"))
    check_notifications(f"{walk} after the sign-in", {"setup-unfinished": "Open Inkluse to finish it"})
    shown = notifications().get("setup-unfinished", {})
    check(f"{walk}: a day after the sign-in the reminder is shown", shown.get("now") is True, shown)
    permission = get("/notifications/authorization")
    check(f"{walk}: the notification permission was asked for at sign-in", bool(permission.get("askedAt")), permission)

    s = action("create")
    key = s.get("interimKeyText") or ""
    sim.pbcopy(key)
    paste(key)
    wait_for("the device list line", lambda: state() if state().get("archivePhase", "").startswith("devices") else None, 30)
    s = action("enrol")
    check(f"{walk}: enrolled, on to the Signal step", s.get("step") == "signal", s.get("step"))
    check_notifications(f"{walk} after the archive")
    after = notifications().get("setup-unfinished", {})
    check(f"{walk}: the archive step plans the reminder anew, the shown one is taken back",
          after.get("now") is False and bool(after.get("next")), after)

    paste_recovery_key_and_watch(sim, walk, until_first_look=True)
    check_notifications(f"{walk} after Signal's backup")
    action("startImport")
    finish_import()
    check_notifications(f"{walk} after Start import")
    gone = notifications()
    check(f"{walk}: Start import ends the reminder", "setup-unfinished" not in gone, gone)


def walk_invite(sim: Simulator) -> None:
    """A server that creates archives only with an invite code: refused without one and with a
    wrong one, each saying what to do, created with the right one typed into the field."""
    walk = "invite"
    sim.launch(walk, reset=True)
    action("signIn", address="inkluse.example.org")
    s = action("create")
    key = s.get("interimKeyText") or ""
    sim.pbcopy(key)
    paste(key)
    s = wait_for("the device list line", lambda: state() if state().get("archivePhase", "").startswith("devices") else None, 30) or state()
    check(f"{walk}: before creating the archive", s.get("archivePhase") == "devices:A new archive will be created.",
          s.get("archivePhase"))
    sim.screenshot(f"{walk}-01-before-creating")
    s = action("enrol")
    check(f"{walk}: without a code the archive is not created and the screen asks for one",
          s.get("step") == "archive" and "only with an invite code" in (s.get("message") or ""),
          {"step": s.get("step"), "message": s.get("message")})
    sim.screenshot(f"{walk}-02-code-wanted")
    action("invite", code="inv-0000-0000")
    s = action("enrol")
    check(f"{walk}: a code the server does not know is refused and said",
          s.get("step") == "archive" and "did not take this invite code" in (s.get("message") or ""),
          {"step": s.get("step"), "message": s.get("message")})
    action("invite", code=get("/fixture/keys")["invite"])
    s = action("enrol")
    check(f"{walk}: the right code creates the archive", s.get("step") == "signal" and s["progress"].get("enrolledAnchor"),
          {"step": s.get("step"), "message": s.get("message")})


def walk_archive_full(sim: Simulator) -> None:
    """The first look says the archive's room at the server is short of the attachments; the
    import stops with the archive full, says the server's numbers and notifies; after the
    operator made room, Continue import ends it."""
    walk = "archive-full"
    to_home(sim, walk)
    room = state().get("signal", {}).get("firstLookRoom") or {}
    check(f"{walk}: the first look says the room left is short of the attachments",
          room.get("short") is True and "less than" in (room.get("text") or ""), room)
    sim.screenshot(f"{walk}-01-first-look-room")
    action("startImport")
    action("waitIdle")
    current = import_state()
    screen = get("/status/screen")
    check(f"{walk}: the import stops with the archive full and says the server's numbers",
          current.get("lastReason") == "archiveFull" and screen.get("state") == "archive_full"
          and "(50.0 GB of 50.0 GB)" in (screen.get("sentence") or "") and screen.get("buttons") == ["continue_import"]
          and screen.get("runsOnOpen") is True, {"import": current, "screen": screen})
    sim.screenshot(f"{walk}-02-full", shows="archive_full")
    check_notifications(walk, {"needs-you": "no more room"})
    action("continueImport")
    finish_import()
    status = get("/status")
    check(f"{walk}: with room made the next import ends it",
          status.get("reason") is None and status.get("archiveFull") is None
          and status.get("notify", {}).get("needsYou") is None, status)
    check_notifications(f"{walk} after room was made")


class FixtureVault:
    """`fixture-vault <dir>`: the mock vault, and Signal's synthetic folder written into `phone`,
    which is the app's Documents folder. Commands and answers are one JSON line each.

    Night `n` is backed up `n` days after the history's time base; a base two days and an hour
    before now puts night 1 a day before night 2 and night 2 an hour ago, both fresh to the
    app's clocks."""

    def __init__(self, binary: str, documents: Path):
        self.dir = Path(tempfile.mkdtemp(prefix="fixture-vault-"))
        (self.dir / "phone").symlink_to(documents)
        epoch_ms = int((time.time() - 2 * 86_400 - 3_600) * 1000)
        self.process = subprocess.Popen([binary, str(self.dir), "--epoch-ms", str(epoch_ms)], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, text=True, bufsize=1)
        self.info = self._answer()

    def _answer(self) -> dict:
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError(f"fixture-vault ended (exit {self.process.poll()})")
        return json.loads(line)

    def ask(self, command: str) -> dict:
        self.process.stdin.write(command + "\n")
        self.process.stdin.flush()
        return self._answer()

    def close(self) -> None:
        self.process.stdin.close()
        self.process.wait(timeout=30)


def run_history() -> list:
    return get("/runs/history")


def wait_run(describe: str, predicate, timeout: float = LIBRARY_RUN_SECONDS):
    """The newest ended run once it satisfies `predicate`."""
    def probe():
        history = run_history()
        return history[-1] if history and predicate(history[-1]) else None
    return wait_for(describe, probe, timeout=timeout, interval=1)


def same_archive(fixture: FixtureVault, nights: int) -> tuple[bool, dict]:
    """The mock vault's archive against one uninterrupted import of the same nights by the
    library in Rust: the identities of the observations and Signal's hashes of the media."""
    archive, reference = fixture.ask("archive"), fixture.ask(f"reference {nights}")
    measured = {
        "observations": len(archive.get("identities", [])), "reference observations": len(reference.get("identities", [])),
        "media": len(archive.get("media", [])), "reference media": len(reference.get("media", [])),
        "findings": archive.get("findings"),
    }
    equal = (archive.get("identities") == reference.get("identities") and archive.get("media") == reference.get("media")
             and len(archive.get("identities", [])) > 0 and len(archive.get("media", [])) > 0)
    return equal, measured


def walk_library(sim: Simulator) -> None:
    """The app on the import library: setup with the paste-backs, the check and first look, the
    first import ended by the system in the middle of media and continued, a night Signal is still
    writing and the next one through the nightly handler, each archive compared with the library's
    own import of the same nights."""
    walk = "library"
    binary = os.environ.get("FIXTURE_VAULT")
    if not check(f"{walk}: the mock vault's binary is there", bool(binary) and Path(binary).exists(), binary):
        return
    fixture = FixtureVault(binary, sim.documents())
    try:
        library_setup_and_nights(sim, fixture)
    finally:
        fixture.close()


def library_setup_and_nights(sim: Simulator, fixture: FixtureVault) -> None:
    walk = "library"
    info = fixture.info
    token = ["-InkluseLibrary", info["token"]]

    s = sim.launch("library", reset=True, extra=token + ["-InkluseHoldMedia", "YES"])
    check(f"{walk}: a fresh start shows the server screen", s.get("step") == "server" and s.get("library"), s.get("step"))
    facts["librarySecretBackend"] = s.get("secretBackend")
    facts["keychainLastFailure"] = s.get("keychainLastFailure")
    check(f"{walk}: the secrets are in the Keychain", s.get("secretBackend") == "keychain",
          {"secretBackend": s.get("secretBackend"), "keychainLastFailure": s.get("keychainLastFailure")})

    s = action("signIn", address=info["vault_url"])
    check(f"{walk}: signed in at the mock vault, no archive yet", s.get("archivePhase") == "choose:0",
          {"phase": s.get("archivePhase"), "message": s.get("message")})
    sim.screenshot(f"{walk}-01-archive")

    # A new key, refused when another key is pasted back, accepted when it is the one shown.
    s = action("create")
    check(f"{walk}: a new archive key from the library, the device key made first",
          s.get("archivePhase") == "newKey" and s["secrets"].get("deviceKey") and (s.get("interimKeyText") or "").startswith("inkluse-archive-key-1."),
          {"phase": s.get("archivePhase"), "deviceKey": s["secrets"].get("deviceKey"), "message": s.get("message")})
    sim.screenshot(f"{walk}-02-new-key")
    wrong = paste(info["archive_key"])
    check(f"{walk}: another key pasted back is refused", wrong.get("accepted") is False, wrong)
    right = paste(state().get("interimKeyText") or "")
    s = wait_for("the device list line", lambda: state() if state().get("archivePhase", "").startswith("devices") else None, 120) or state()
    check(f"{walk}: the key shown, pasted back, leads to what will be signed",
          right.get("accepted") is True and s.get("archivePhase") == "devices:A new archive will be created.",
          {"paste": right, "phase": s.get("archivePhase"), "message": s.get("message")})

    # The mock vault serves one archive: back, and set up with its key.
    s = action("back")
    s = action("existing")
    pasted = paste(info["archive_key"])
    s = wait_for("the device list line", lambda: state() if state().get("archivePhase", "").startswith("devices") else None, 120) or state()
    check(f"{walk}: the archive key leads to what will be signed",
          pasted.get("accepted") is True and s.get("archivePhase") == "devices:A new archive will be created.",
          {"paste": pasted, "phase": s.get("archivePhase"), "message": s.get("message")})
    sim.screenshot(f"{walk}-03-before-signing")
    s = post("/action?name=enrol", timeout=LIBRARY_RUN_SECONDS)
    check(f"{walk}: enrolled, the archive created, read key stored, archive key forgotten",
          s.get("step") == "signal" and s["progress"].get("generation") == 1 and s["secrets"].get("readKey")
          and not s["secrets"].get("interimArchiveKey"),
          {"step": s.get("step"), "progress": s.get("progress"), "secrets": s.get("secrets"), "message": s.get("message")})

    # Signal's recovery key, then the checks: nothing yet, then night 1 and its first look.
    pasted = paste(info["recovery_key"])
    check(f"{walk}: Signal's recovery key accepted", pasted.get("accepted") is True, pasted)
    first = wait_run("a check of the empty folder", lambda e: e["kind"] == "check")
    check(f"{walk}: a check before Signal's first backup waits for it", first and first["reason"] == "noBackup", first)
    sim.screenshot(f"{walk}-04-waiting")
    night = fixture.ask("night 1")
    look = wait_run("the first look", lambda e: e["kind"] == "check" and e["result"] == "ok")
    check(f"{walk}: the check after night 1 gives the first look", bool(look), {"check": look, "night": night})
    sim.screenshot(f"{walk}-05-first-look")
    check(f"{walk}: the check uploaded nothing", fixture.ask("archive").get("identities") == [], None)

    # The first import, held at its media, then ended as the system or a swipe ends an app.
    action("startImport")
    held = wait_for("the import held at its media", lambda: import_state() if import_state().get("heldAtMedia") else None,
                    LIBRARY_RUN_SECONDS) or import_state()
    check(f"{walk}: the import reached its media with the screen kept on",
          held.get("heldAtMedia") and held.get("importing") and held.get("importScreenVisible")
          and held.get("idleTimerDisabled") is True, held)
    sim.screenshot(f"{walk}-06-importing-media")

    # Opened again, the status is what the library noted of the import under way: it stopped,
    # with what waits, and the app continues it at once. The run that starts is held at its media
    # again, so the walk reads the status while it stands.
    s = sim.launch("library", extra=token + ["-InkluseHoldMedia", "YES"])
    screen = get("/status/screen")
    after = wait_for("the import started on open", lambda: import_state() if import_state().get("importing") else None,
                     60) or import_state()
    facts["libraryRunOnOpenAfterKill"] = after.get("importing")
    waiting = next((line["value"] for line in screen.get("lines", []) if line["label"] == "Waiting"), "")
    last_run = next((line["value"] for line in screen.get("lines", []) if line["label"] == "Last run"), "")
    check(f"{walk}: after the app was ended mid-media it says the import stopped, with what waits, and continues it",
          s.get("step") == "home" and screen.get("state") == "cancelled"
          and "needs Inkluse open" in (screen.get("sentence") or "") and screen.get("buttons") == ["continue_import"]
          and screen.get("runsOnOpen") is True and "stopped" in last_run
          and waiting.startswith("0 messages, ") and not waiting.endswith(" 0 bytes of media")
          and after.get("importing") is True,
          {"step": s.get("step"), "screen": screen, "import": after})
    status = get("/status")
    check(f"{walk}: after the app was ended mid-media the not-running notification is planned",
          bool(status.get("notify", {}).get("notRunningAt")) and "not-running" in notifications(), status.get("notify"))
    check_notifications(f"{walk} after the app was ended mid-media")
    sim.screenshot(f"{walk}-07-after-restart")
    post("/import/release", timeout=LIBRARY_RUN_SECONDS)
    current = wait_idle_timer(False)
    check(f"{walk}: the import continued on open finishes night 1 and the screen may sleep again",
          current.get("lastResult") == "ok" and current.get("idleTimerDisabled") is False, current)
    equal, measured = same_archive(fixture, 1)
    check(f"{walk}: after night 1 the archive equals the library's own import of it", equal, measured)
    sim.screenshot(f"{walk}-08-status-night-1", shows="ok")
    check_notifications(walk)

    # Night 2 while Signal is still writing it, through the nightly handler: reported, not imported.
    fixture.ask("night 2 ios-writing")
    played = post("/background/nightly", timeout=LIBRARY_RUN_SECONDS)
    screen = get("/status/screen")
    check(f"{walk}: a night Signal is still writing is reported as such",
          played["record"].get("started") and played.get("status", {}).get("reason") == "signalStillWriting"
          and "still writing" in (screen.get("sentence") or ""),
          {"played": played, "screen": screen})
    sim.screenshot(f"{walk}-09-still-writing", shows="signal_still_writing")

    # Night 2 complete, through the nightly handler.
    fixture.ask("night 2 complete")
    played = post("/background/nightly", timeout=LIBRARY_RUN_SECONDS)
    check(f"{walk}: the nightly handler imports night 2",
          played["record"].get("started") and played["record"].get("result") == "ok" and played.get("completed") is True,
          played)
    equal, measured = same_archive(fixture, 2)
    check(f"{walk}: after night 2 the archive equals the library's own import of both nights", equal, measured)
    sim.screenshot(f"{walk}-10-status-night-2", shows="ok")
    check_notifications(walk + " after night 2")


WALKS = {
    "fresh": walk_fresh,
    "existing": walk_existing,
    "breaker": walk_breaker,
    "rotated": walk_rotated,
    "unreadable": walk_unreadable,
    "still-writing": walk_still_writing,
    "media-waiting": walk_media_waiting,
    "sign-in-ending": walk_sign_in_ending,
    "wrong-key": walk_wrong_key,
    "revoked": walk_revoked,
    "frames-left-out": walk_frames_left_out,
    "vault-refused": walk_vault_refused,
    "budget-too-short": walk_budget_too_short,
    "on-open": walk_on_open,
    "metered": walk_metered,
    "notifications-off": walk_notifications_off,
    "build-update": walk_build_update,
    "setup-reminder": walk_setup_reminder,
    "invite": walk_invite,
    "archive-full": walk_archive_full,
    "library": walk_library,
}


def main() -> int:
    udid = sys.argv[1]
    names = sys.argv[2:] or list(WALKS)
    unknown = [n for n in names if n not in WALKS]
    if unknown:
        print(f"unknown walk(s): {unknown}; known: {list(WALKS)}")
        return 2
    ARTIFACTS.mkdir(exist_ok=True)
    sim = Simulator(udid)
    for name in names:
        print(f"== {name}", flush=True)
        try:
            WALKS[name](sim)
        except Exception as error:  # a walk that dies still leaves the others to run
            stopped = {"error": repr(error), "stopped_in": position["call"], "after_check": position["after"]}
            check(f"{name}: walk ran to its end", False, stopped)
            try:
                sim.screenshot(f"{name}-died")
                (ARTIFACTS / f"{name}-state.json").write_text(json.dumps(
                    {"state": state(), "import": import_state(), "logs": get("/logs?limit=300")}, indent=2))
            except Exception:
                pass
    sim.terminate()
    (ARTIFACTS / "walk.json").write_text(json.dumps({"facts": facts, "checks": checks}, indent=2, default=str))
    failed = [c for c in checks if not c["ok"]]
    print(f"\n{len(checks) - len(failed)} of {len(checks)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
