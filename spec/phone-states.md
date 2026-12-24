# What the phones say

[`phone-states.json`](phone-states.json) fixes, for every state the status screen and the
notifications of the phone apps can be in, the sentence, the buttons and the notification. Both
apps render it as it stands and test their own text against it; a test in
[`crates/import`](../crates/import/tests/phone_states.rs) checks that it covers every reason a run
can end with and that its notification rules agree with the library's.

The person this is written for sets the app up once and opens it only when it notifies him. So
every state that stops the archive notifies, says in its sentence what to do, and offers the button
that does it; no state is a dead end.

## Which state the screen shows

When no run is active, the status screen shows the clock lines and then the first of these that
applies, from the library's `LocalStatus`:

- `notify.needs_you`: its reason's state;
- `reason`: its state;
- `phone_clock_level` other than fresh: `not_running`;
- `source_clock_level` other than fresh, with `notify.source_stale` no new backup: `no_new_backup`;
- otherwise `ok`.

States from the app (`from: app`) are shown below that one, with their own sentence and buttons,
and never take its buttons away: a sign-in about to end does not hide *Continue import*.

## The fields of a state

- `from`: `reason` for a reason of the library (the key is the reason's name in snake case:
  `cannot_read_folder` is Swift's `.cannotReadFolder` and Kotlin's `CANNOT_READ_FOLDER`), `status`
  for a state read off the clocks, `app` for one the app knows of itself.
- `sentence`: what the screen says, `null` for none. A sentence that differs by platform is an
  object with `ios` and `android`.
- `buttons`: in the order shown, by the keys of `buttons`, whose values are the labels.
  - *Archive now* and *Continue import* both start an import in front with no budget; the label
    says whether an earlier import has work left.
  - *Share diagnostic* shares `LocalStatus.diagnostic`, which the library keeps across app starts.
  - *Set up this phone again* asks first, naming what happens: the phone gets a new device key,
    `Importer::forget_device` removes its writer, index and run state, and the memory of the
    device list stays.
- `on_open`: the app starts an import when it comes to the front with no run active and the
  shown state has it set. Every such state has a run button.
- `notify` and `notification`: when the notification with that title and body is due.
  - `needs_you`: from `notify.needs_you_at`, then every `notify.repeat_every` while the status
    names the reason.
  - `alarm`: from the clock's alarm time (`notify.not_running_at` for `not_running`,
    `notify.source_stale_at` for `no_new_backup` and `import_behind` as `notify.source_stale`
    says), then every `notify.repeat_every` while the clock stays stale.
  - `app`: at a time the app knows (`sign_in_ending` seven days before the sign-in ends,
    `build_ending` when the test build is 80 days old, `may_be_paused` at once,
    `setup_unfinished` as below), then every `notify.repeat_every` while it stands.
  - `none`: no notification; a state that lasts shows in the clocks' alarms.
  - A time already past is due now. A notification counts as given only once the system took it;
    one the person could not be shown (notifications off) is given when they are turned on.

Placeholders in sentences and notifications: `{phone_day}` and `{source_day}` the day of the
clock ("Tuesday", "22 Dec"), `{ends}` a date, `{changed}` and `{known}` the breaker's counts,
`{items}` the count of `frames_left_out` with its noun ("1 item", "412 items"), `{room}` what
`LocalStatus.archive_full.room` says, as " (12.4 GB of 50 GB)" with the system's byte format, and
empty when it is not set. In `first_look`, `{room_left}` is `quota_bytes - used_bytes` of
`FirstLook.archive_room` and `{attachment_bytes}` is `FirstLook.attachment_bytes`.

## A setup left unfinished

Until *Start import* is tapped, the app keeps one local notification planned, `setup_unfinished`:
due `notify.setup_reminder_after` after the newest setup step the person completed (sign-in,
archive, Signal's folder, recovery key), then every `notify.repeat_every`; each completed step
plans it anew from that step, and *Start import* removes it. Both durations come from
`Importer::status`, which answers before any run. The notification permission is asked at
sign-in, so that the reminder can be shown from the first step on.

## Before *Start import*

Under every *Share diagnostic* button both apps show `diagnostic.destination`.

The first look shows `first_look.room` when `FirstLook.archive_room` is set, and
`first_look.room_short` instead when the room left is smaller than `attachment_bytes`. Neither is
shown for a vault that states no quota.

## Refusals of the app's own

When the app does not start a run because of something it found itself (no key in the keychain,
no sign-in, a folder permission gone), it calls `Importer::remember_failure` with the reason the
table names for it and a content-free detail: the status then says it and notifies as after a run
that ended so.

## Controls beside the states

- *Send media on mobile data*: a switch on the status screen, always shown, both ways. Off by
  default; media then goes up only on an unmetered network.
- *Skip disappearing messages*: a switch on the first look, off by default (they are kept and
  flagged).

## Run budgets

An import in front runs without a budget on iOS and within 5 h 50 min on Android (the system ends a
data-sync foreground service after six hours a day). The nightly run has 9 minutes on Android
(WorkManager ends a job at ten) and none on iOS, where the system's expiration cancels it.

## The vault address

The library talks to a vault over `https://` only; plain `http://` only to the phone itself
(`localhost` or a loopback address), and refuses anything else with `InvalidAddress`.
