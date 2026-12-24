# The phone apps

Inkluse for iPhone and Inkluse for Android read the backup Signal writes on the phone, seal it on
the phone and upload the sealed bytes to a vault. This page is the setup, step by step, then what
the status screen and the notifications mean and what to do about each. The words in *italics*
are the words on the screen.

## What you need

- A vault to sign in to: its address, and a sign-in its identity provider accepts. Both come from
  whoever runs the vault; on a vault you run yourself, the address is its `vault.base_url`
  ([self-hosting.md](self-hosting.md#inviting-someone)). The address starts with `https://`; the
  apps refuse plain `http://` except to the phone itself, for testing.
- To create an archive on a vault you do not run, the invite code its operator gave you. A sign-in
  that is one of the vault's operators needs none ([With an invite code](#with-an-invite-code)).
- A password manager on the phone that you can copy from and paste into. Two keys go there.
- A current Signal on the same phone, with its on-device backup available (Signal: *Settings →
  Backups → On-Device Backups*). If Signal's Backups settings show no On-Device Backups, update
  Signal from the App Store or the Play Store. Inkluse reads only this backup, which Signal writes
  into a folder on the phone; Signal's Secure Backups are stored at Signal and are not read.
- An iPhone on iOS 26 or later, or an Android phone on Android 8 or later with a 64-bit processor
  (arm64-v8a). 32-bit Android phones cannot install the app.
- Free space on the phone for Signal's own backup: about the size of the Signal history again,
  since the backup is a second copy of all media on the phone. Without the room, Signal cannot
  finish its backup and Inkluse keeps waiting for it.

## Getting the app

- **iPhone:** through TestFlight. There is no App Store listing and no public TestFlight link:
  whoever runs a build adds you as a tester in App Store Connect, and TestFlight sends you the
  invitation. Leave TestFlight's automatic updates on: a TestFlight build stops launching 90 days
  after it was uploaded, and Inkluse warns you ten days before. To run your own build from your
  own Apple developer account, see
  [development.md](development.md#shipping-your-own-iphone-build).
- **Android:** the signed APK `inkluse-android-vX.Y.Z.apk` attached to each
  [GitHub release](https://github.com/frederikberg/inkluse/releases), with its checksum in
  `SHA256SUMS`. Installing it needs Android's permission to install apps from the browser or
  file manager you open it with. There is no Play Store listing. Once a week the app asks
  api.github.com for this repository's newest release (one request, nothing sent but the request)
  and notifies once for each newer version, *A new version of Inkluse*; the notification opens the
  release page, where you install the new APK over the old one.

## A phone your employer manages

A phone under an employer's device management can be set up to block what Inkluse relies on: an
installation from TestFlight or from outside a store, apps sharing a folder in Files (Signal
writes its backup where Inkluse reads it), or notifications. A blocked step then fails without
saying why; the management's own settings or its administrator are the only way around it.
Inkluse itself needs no management profile and asks for none. On an Android
phone with a work profile, Signal and Inkluse have to be on the same side of it, since the two
sides do not see each other's files.

## Setting up the iPhone

<p align="center"><img src="images/iphone-setup.png" alt="Three iPhone screens: the server address with Sign in, the new archive key with Copy and the paste field below it, and the steps in Signal with the field for Signal's recovery key" width="85%"></p>

The phone needs about fifteen minutes of your hands; then the first import runs on its own,
which may take hours.

1. Install *Inkluse* from TestFlight.
2. Open Inkluse. Type the vault's address (`https://` is added when you leave it out) and tap
   *Sign in*. Sign in in the browser sheet as you always do. Allow notifications when iOS asks:
   they are how Inkluse tells you that the archive stopped, and a setup left unfinished before
   *Start import* reminds you a day after its last step.
3. *There is no archive for this sign-in yet.* Tap *Create a new archive*. The phone makes its
   device key first, which takes a few seconds. If the server could not be asked, Inkluse says
   *Inkluse could not look for this sign-in's archives.* with *Try again*.
4. *This is your archive key.* Tap *Copy* and save the key as a new item in your password
   manager. Then copy it there, come back to Inkluse and tap *Paste* under *Paste it back from
   your password manager*. Inkluse refuses its own copy (*That is still the copy made on this
   screen.*), so the key that passes is the one you saved. Leaving the app and coming back, or
   *Back* and *Create a new archive* again, shows the same key. Every *Paste* in Inkluse is iOS's
   own paste button, so iOS does not ask "Allow Paste" there.
5. *A new archive will be created.* On a vault you do not run, type the code from its operator
   into *Invite code*. Tap *Create the archive*; signing it takes a moment (*Creating the archive.
   This takes a moment…*).
6. The *Signal* screen lists four steps in Signal's own order. Do them in Signal:
   - *Settings → Backups → On-Device Backups*. If Signal warns that "Optimize Signal Storage" is
     on, the media Signal has offloaded from the phone will not be in the backup.
   - As folder choose *On My iPhone → Inkluse*. If Inkluse is not offered there, choose another
     folder under *On My iPhone*, then tap *Signal's backup is in another folder* in Inkluse and
     choose the same one. Inkluse then says where it reads from, with *Use On My iPhone → Inkluse
     instead* to go back.
   - Signal shows its recovery key and asks for it again: copy it, save it in your password
     manager, enter it in Signal. If you already use Signal's backups, the key is under *Settings
     → Backups → View recovery key*.
   - Tap *Back Up Now* and **stay in Signal until it says the backup is done**. In the background
     Signal stops writing. This wait is Signal writing its own backup, before Inkluse does
     anything; for a long history with many photos and videos it can take a long time.
7. Back in Inkluse, paste Signal's recovery key under *5. Paste Signal's recovery key here*.
   Inkluse keeps it: *Signal's recovery key is stored. It is checked once Signal's backup is
   complete.*
8. Inkluse waits for the backup (*Waiting for Signal's first backup…*, *Signal is still writing
   its backup…*), then shows what it found: *Here is what Signal's backup holds. Nothing has been
   uploaded yet.* The counts, the span of time, how many attachments are not on the phone, and
   the Signal version that wrote the backup. On a vault that sets a quota, it also says how much
   room the archive has at the server against the size of the attachments, and warns when they
   will not fit. If the backup has disappearing messages, a switch *Skip disappearing messages*
   decides whether they are kept.
   - If the backup does not open with the key you pasted, Inkluse says so and stops checking.
     Paste the right one on the same screen, under *Pasted the wrong one? Paste Signal's recovery
     key again*.
   - Any other failed check stops with *Check again* and, where there is one, *Share diagnostic*.
9. Tap *Start import*. Put the phone on the charger with Inkluse open and leave it there; the
   screen stays on by itself, so do not lock the phone. The screen says the same: *Keep Inkluse
   open with the screen on, ideally on the charger.* Locking it counts as leaving the app: iOS may
   then let the import go on in the background and shows its progress; otherwise it stops
   cleanly. Do not swipe Inkluse away in the app switcher: that ends the import. A first import
   that stopped goes on when you open Inkluse again: it says *The import stopped before it was
   done.* and continues at once. The nightly runs are short, and a first import of a long history
   may get no further in them. The progress names its step (*Step 1 of 3*: reading Signal's backup,
   then archiving messages, then media) and, once the media have gone up for a minute, the time
   left at that speed.
10. Once the first import has finished, the read key for a computer: tap the key at the top right
    (*Keys*), *Show the read key* (after Face ID or the passcode), *Copy*, and save the read key as
    a new item in your password manager, then come straight back to Inkluse. On the computer,
    `inkluse` takes it from wherever its `read_key_from` setting names: the same password
    manager's command-line tool there, or another key store you copy it into from the password
    manager ([command-line.md](command-line.md#configure)).

## Setting up an Android phone

<p align="center"><img src="images/android-signal-import-status.png" alt="Four Android screens: what Signal's backup holds with Start import, the import running at step 3 of 3 with its progress bar, the status with media waiting for Wi-Fi and Continue import, and the status asking to keep Inkluse running" width="100%"></p>

The steps are the same as on the iPhone, with these differences:

- The first screen asks for *Server*, then *Sign in*; the sign-in opens in the browser. From Android
  13 on, Inkluse then asks to send notifications.
- On a vault you do not run, type the operator's code into *Invite code* on *There is no archive
  for this sign-in yet.*, before *Create a new archive*. The field is shown again before the archive
  is created, so a code the server refused can be corrected there.
- After *Create a new archive* and *Copy*, copy the key in your password manager and tap *Paste it
  back*; the archive is created with *Create the archive*. Android hides the archive key from
  screenshots.
- In Signal, choose any folder for its backups; then tap *Choose the same folder here* in Inkluse
  and pick that folder.
- *Paste Signal's recovery key* is a button; copy the key in your password manager first. A key
  that turns out wrong is replaced with *Paste Signal's recovery key again*.
- *Start import* opens Android's settings page for Inkluse when Android may pause it (below).
  Allow Inkluse to keep running there: on recent Android versions, turn off *Pause app activity
  if unused*.
- While the import runs, Inkluse shows a progress bar and keeps the screen on. It runs as a
  foreground task with a notification, so neither leaving the app nor locking the phone stops it.
  Android allows such a task six hours a day; if it refuses one, the import runs in short
  background slots and continues at night or with *Continue import*.
- *Keys* is a button on the main screen; *Show the read key* asks for the screen lock first.
- *Licence and source* is on the first screen and under Keys.

## Afterwards

The archive holds what Signal's newest backup holds. Two nightly runs lie between a message and
the archive: Signal writes its backup on its own schedule, and Inkluse imports on its own, text
first, then media. Each waits for the phone to charge and for the system to allow it, so the
archive is usually one to two days behind, and longer when the phone does not charge or, on the
iPhone, Inkluse was swiped away in the app switcher. On the iPhone the nightly run comes when iOS
grants the app time in the background; on Android it runs while the phone charges on Wi-Fi. A
backup it already imported costs almost nothing.

To bring the archive up to date at once, tap *Back Up Now* in Signal and wait until it says the
backup is done, then open Inkluse and tap *Archive now*. The text is in the archive within
minutes.

<p align="center"><img src="images/iphone-first-look-import-status.png" alt="Three iPhone screens: what Signal's backup holds before anything is uploaded, the first import running at step 1 of 3 with its progress ring, and the status after a run with media waiting for Wi-Fi and Continue import" width="85%"></p>

The main screen says where things stand:

- *Archived up to*: the time Signal wrote the newest backup whose text is in the archive.
- *Last run*: when Inkluse last ran, and how it ended.
- *Waiting*: messages and media not yet uploaded.
- *Left out*, only when there are any: how many parts of Signal's backup this version could not
  read.
- How much space Inkluse uses on the phone (on the iPhone, Signal's backup is listed as well).
- *Sign-in ends*: when the vault states how long a sign-in lasts.

Below the lines, one sentence says what the archive needs, with the button that does it. When
everything is fine there is no sentence and only *Archive now*, which archives at once. When you
open Inkluse and the archive is behind (no run for two days, an import that stopped, a server
that could not be reached), it archives right away with the screen on.

Media goes up on Wi-Fi only unless *Send media on mobile data* is on; the switch is on the main
screen and works both ways. A network the phone has not identified yet counts as mobile data, and
an import that loses Wi-Fi goes on without media; the media waits for Wi-Fi. On the iPhone, when
iOS ends the background time it granted, an import with Inkluse open on screen goes on; out of
the front it stops and continues on the next run.

## Notifications

No push service is involved: the notifications are planned on the phone, from what the last run
and the clocks say. Every state that stops the archive notifies at once and again every three
days while it stands; when the archive is behind, the notification comes three days after the
newest backup or run, then every three days. Until *Start import* is tapped, a setup left
unfinished is reminded of a day after its last step, then every three days. If notifications are
off, the main screen says so with *Turn on notifications*, and what was missed meanwhile comes once
they are on.

<p align="center"><img src="images/iphone-needs-you.png" alt="Three iPhone screens: many changed messages with Share diagnostic and Import anyway, nightly runs that get nowhere with Continue import, and the sign-in ending with Sign in again" width="85%"></p>

Both phones use the same titles. What each one asks of you:

| Notification | What to do |
|---|---|
| **Inkluse is not set up yet** | Open Inkluse and finish the step it shows; nothing is archived before *Start import*. |
| **Signal stopped making backups** | In Signal: *Settings → Backups*, check that backups are on and tap *Back Up Now*. |
| **Inkluse is behind Signal's backup** | Open Inkluse and do what its main screen says; *Archive now* or *Continue import* continues the import. |
| **Inkluse is not archiving** | Tap *Archive now*, and leave the phone on the charger at night. |
| **Inkluse needs the app open** | The nightly runs end before they get any further. Put the phone on the charger, open Inkluse and tap *Continue import*; it goes on while the screen is on. |
| **Inkluse stopped before archiving** | Many archived messages look different in Signal's newest backup. That usually means Signal changed something this version does not know yet: *Share diagnostic*. If Signal was updated recently and the messages look right in Signal, tap *Import anyway*. |
| **Inkluse left part of Signal's backup out** | Everything else is archived. *Share diagnostic*; an update of Inkluse reads the rest from Signal's next backup. |
| **Inkluse cannot read Signal's backup** | Either the folder could not be read (iPhone: choose *On My iPhone → Inkluse* in Signal again, then *Continue import*; Android: *Choose Signal's folder*; if that does not help, *Share diagnostic*), or the backup itself could not be read: *Share diagnostic*, and an update of Inkluse continues from there. |
| **Inkluse lost access to Signal's folder** | *Choose Signal's folder*. |
| **Signal's recovery key changed** | *Paste Signal's recovery key*; Signal shows the current one under *Settings → Backups → View recovery key*. |
| **The archive got a new key** | Another device rotated the archive. *Paste the archive key*. |
| **This phone no longer archives** | This phone was answered as lost. *Set up this phone again* with the archive key ([below](#setting-a-phone-up-again)). |
| **Inkluse cannot use its keys** | A key on this phone does not fit the archive. *Set up this phone again*. |
| **Inkluse was signed out** | *Sign in again*. |
| **The archive is full** | The archive has no more room at the server; the status says how much it holds. Whoever runs the server can give it more; then *Continue import*, or the import continues on the next run. |
| **The Inkluse server refused the import** | *Continue import*; if it stays, the server's log says why, which on a vault you do not run is its operator's. |
| **Inkluse cannot write on this phone** | Most likely the storage is full. Free some space, then *Continue import*. |
| **Sign in to Inkluse again soon** | A week before the sign-in ends: *Sign in again*. The working sign-in stays until the new one is stored. |
| **This test build ends soon** (iPhone) | Ten days before the TestFlight build stops launching: update Inkluse in TestFlight. |
| **Android may pause Inkluse** (Android) | *Keep Inkluse running* (below). |

A server that could not be reached, a phone that was locked, Signal still writing, media waiting
for Wi-Fi or an import that was stopped need no notification: the next run continues, or *Continue
import* now. *Share diagnostic* shares a report of what failed that holds no message, name,
number, key or file name; Inkluse keeps it until a run goes through. Under the button both apps
say where it goes: *Paste it into a new issue at https://github.com/frederikberg/inkluse/issues.*

## Android's pause of unused apps

Android pauses an app that is not opened for a few months, and with it the app's nightly runs and
notifications; a run in the background does not count as opening it. At the end of setup Inkluse
asks to be exempt. Until it is, its main screen says *Android pauses an app that is not opened for
a few months, and Inkluse would stop archiving.* and offers *Keep Inkluse running*, which opens the
same settings page.

## Keys

The *Keys* screen holds the owner's acts that the phone can do. Each asks for the archive key,
except a changed Signal recovery key:

- *New read key*: for when the old one may have leaked. The old one keeps reading what was
  written before, nothing after. While an import runs it waits: *An import is running. This is
  offered again once it has finished.*
- *Devices*: the archive's devices. A device out of use is *Not in use any more*: it stays in the
  archive, everything it wrote stays valid, and it is no longer watched. *Lost or stolen* revokes
  it and starts a new key generation, so every computer needs the new read key afterwards. Both
  ask before they sign. *Lost or stolen* does not end the phone's sign-in: end it from a computer
  with `inkluse sign-ins end <id>`, and end the phone's session at your identity provider too. With
  the default handle claim, ending one phone's sign-in ends all of that person's phone sign-ins.
- After `inkluse rotate` or `inkluse device retire --lost` on a computer, the phone finds the new
  key generation on its next run and asks for the archive key (*Another device changed the
  archive's key*): paste it there within a day. A phone that keeps archiving under the old
  generation was not shown the new device list by the vault; `inkluse status` then exits 12 and
  says `ROTATION NOT SEEN`, and a read key from before the rotation keeps reading what that phone
  writes.
- *Another device changed the archive's key*: paste the archive key, and this phone gets the
  archive's current key.
- *Signal's recovery key changed*.
- On Android also *Choose Signal's folder*, for when Signal backs up to another folder.

Leaving the Keys screen, or the app, forgets the archive key pasted there and hides the read key.

## With an invite code

A sign-in that is not one of the vault's operators creates an archive with an invite code from the
vault's operator. Both apps have a field *Invite code* for it: on the iPhone on the step that
creates the archive (*A new archive will be created.*), on Android on *There is no archive for this
sign-in yet.* and again before the archive is created. A code the server does not take is said on
the same screen, and the code can be corrected there. The operator makes a code with `inkluse
operator invite` ([self-hosting.md](self-hosting.md#inviting-someone)); it creates one archive,
once, before it expires.

The archive can also be created on a computer, with the vault set in `inkluse`'s configuration and
the invite code in a file, and joined from the phone afterwards:

```bash
inkluse login
inkluse init --invite-from file:invite.txt --archive-key-to 'cmd:pass insert -m inkluse/archive-key'
```

On the phone, sign in as the same person. Inkluse finds the archive: tap *Paste its archive key*
(Android: *Paste the archive key*), paste it, and tap *Add this phone*.
[command-line.md](command-line.md) explains `--archive-key-to` and the other sources and sinks.

## A new phone

Install Inkluse, sign in, tap *Paste its archive key* (Android: *Paste the archive key*) and
paste it. *This archive has 1 other device*: answer the question about the old phone, *Still in
use*, *Not in use any more* or *Lost or stolen*; *Add this phone* waits until each device has its
answer. *Lost or stolen* is refused when the server holds records of the old phone but shows no
full signature of it: that answer would drop everything it archived. If that is meant, revoke it
on a computer with `inkluse device retire <id> --lost --no-valid-seal`. Then choose the Inkluse
folder in Signal again and paste Signal's recovery key.
What the archive already holds is not uploaded again.

## Setting a phone up again

A phone answered as lost elsewhere, or one whose keys no longer fit the archive, offers *Set up
this phone again*. It asks first (*Set up this phone again?*): the phone gets a new device key and
is added to the archive again with the archive key from your password manager. The sign-in,
Signal's recovery key and the phone's memory of the device list stay; what the phone had not yet
uploaded is discarded and imported again from Signal's backup.

If Inkluse cannot read what it keeps on the phone, it erases nothing. Android then shows *Inkluse
cannot read what it keeps on this phone. Nothing was erased.* with *Try again* (for a phone just
restarted, once it is unlocked) and *Set up this phone again*.

## Things to know

The iPhone app shows a short version of this list under the question mark at the top left, with
*Licence, source and third-party notices* at its end; the two lines about iOS stand on its status
screen too.

- Deleting the Inkluse app deletes Signal's backup folder with it (on the iPhone, where that
  folder lives inside Inkluse). Signal's backup is a second copy of all media on the phone, shown
  as Inkluse's storage.
- iPhone: never swipe Inkluse away in the app switcher. During an import that stops it, and iOS
  then starts no nightly run until you open Inkluse again, so the archive falls behind.
- iPhone: turn off *Offload Unused Apps* (Settings → Apps → App Store). Once set up, Inkluse is
  rarely opened, and iOS may otherwise remove it when storage runs low; the archive then stops.
- Changed Signal's recovery key? Paste the new one under Keys.
- Redacting and purging are commands you run yourself in a terminal; the archive key never goes
  to anyone else.
- The archive key lives in the password manager you saved it in; move it before that account
  ends.
- While a screen shows or takes the archive key (setup, the paste-back, the device list under
  Keys), the app holds it as ordinary text. Inkluse drops it when you leave that screen or the
  app, but copies may stay in the app's memory until the system reuses it; the import library
  erases its own copy.
