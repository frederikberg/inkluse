# Development

How the repository is laid out, how to build and test each part, how CI checks a pull request,
and how a release is made.

## Layout

- [`spec/`](../spec/): the contract between the implementations, normative.
  [`format.md`](../spec/format.md) (every byte), [`field-table.md`](../spec/field-table.md) (what
  of Signal's backup is kept and how a message is recognised again),
  [`signal-backup.md`](../spec/signal-backup.md) (how Signal's backup folder is read), the protobuf
  schemas in [`proto/`](../spec/proto/), the vault API in
  [`api/openapi.yaml`](../spec/api/openapi.yaml), the [folder vault](../spec/api/folder-vault.md),
  and the test vectors in [`vectors/`](../spec/vectors/). A change to a byte layout, a label, a
  proto field or an API route is a change here first, then in the code.
- [`crates/`](../crates/), the Rust workspace:
  - `core`: the format, with no I/O;
  - `model`: Signal's backup frames into observations;
  - `signal-backup`: Signal's backup folder, read with none of Signal's code;
  - `replica`: the local store, a plain index on a phone and a full SQLCipher copy on a computer;
  - `client`: vaults (HTTP and folder), the writer, the reader, status, the owner's acts;
  - `import`: one import run, the same on every platform;
  - `mobile`: the library the phone apps link, through UniFFI;
  - `cli`: the `inkluse` command.
- [`apps/ios`](../apps/ios/) and [`apps/android`](../apps/android/): the phone apps. The phone
  apps link one library, `crates/mobile`, which carries the import configuration, all
  cryptography and all requests to the vault; an app supplies the sign-in, Signal's folder and a
  state directory, and stores the keys it is handed.
- [`server/`](../server/): the vault, with its image in [`docker/`](../docker/) and its chart in
  [`charts/inkluse-vault`](../charts/inkluse-vault/).
- [`tools/refdecrypt`](../tools/refdecrypt/): an independent Python reader of the format, written
  from `spec/format.md` alone and sharing no code with the Rust core. Its agreement with the test
  vectors is the proof that the specification suffices.
- [`tools/fixtures`](../tools/fixtures/): a deterministic synthetic archive, and (feature
  `signal-folder`) a synthetic Signal backup folder written with invented contacts and messages.
- [`config/`](../config/): every default of the vault (`vault.yaml`), the import (`import.json5`)
  and the command line (`cli.toml`).

## Building and testing

The Rust workspace needs a C compiler, `make` and `perl` (SQLCipher and OpenSSL are built from
source). Protobuf types are generated at build time without `protoc`.

```bash
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
cargo test --workspace
```

The test vectors are rebuilt and compared by `cargo test -p inkluse-core`; after a deliberate
format change, `INKLUSE_WRITE_VECTORS=1 cargo test -p inkluse-core vectors` rewrites them, and the
reference reader and the vault's unit tests must agree. Tests of `signal-backup` and `fixtures`
with the `signal-folder` feature build libsignal as a test-only dependency, to check the reader
against Signal's own code in both directions.

The reference reader and the vault, each in its own virtual environment:

```bash
cd tools/refdecrypt && uv venv && uv pip install -e ".[dev]"
.venv/bin/ruff check . && .venv/bin/mypy src/ tests/ && .venv/bin/pytest

cd server && uv venv && uv pip install -e ".[dev]"
.venv/bin/ruff check . ../scripts && .venv/bin/mypy src/
.venv/bin/pytest tests/unit
.venv/bin/pytest tests/pg        # needs Docker: Postgres runs in a test container
```

The Python protobuf modules under `server/src/inkluse/` are generated from `spec/proto/` and
committed; after a `.proto` change, regenerate them with
`server/.venv/bin/python scripts/generate_python_proto.py` (`--check` says whether they are
current).

## The phone library and the apps

- `scripts/mobile/build-host.sh` builds the library for this computer and generates its Kotlin
  and Swift bindings, for the tests that run them off a phone:
  `(cd crates/mobile/kotlin && ./gradlew test)` drives a whole import of two nights with a cancel
  through the generated Kotlin against a mock vault.
- `scripts/mobile/build-android.sh` builds it for Android (arm64-v8a and x86_64, minimum API 26)
  with `cargo-ndk`. `apps/android` builds against it: `cd apps/android && ./gradlew :app:assembleDebug`.
- `scripts/mobile/build-xcframework.sh` builds the xcframework for iPhones and the Apple-silicon
  simulator, on macOS with Xcode only.
- `apps/ios/InkluseKit`, the iPhone app's logic, builds and tests on Linux as well:
  `swift test --package-path apps/ios/InkluseKit`. The app target builds only on macOS.

[`crates/mobile/examples/fixture-vault.rs`](../crates/mobile/examples/fixture-vault.rs) writes a
synthetic Signal backup folder night by night and serves a mock vault for an app to import from
and into; its header describes the protocol, and `--epoch-ms` dates the history from a time of
your choice, so a walk's backups are fresh. Both apps have a debug build that runs on a fake
engine and invented data, driven through a debug server, and a walk that drives the real library
against `fixture-vault`: `apps/ios/Tooling/sim/walk.py` in the simulator, and
`apps/android/tooling/emulator_e2e.py` on an emulator (arguments in each file's header).

## CI

Every pull request runs what its changes touch, on GitHub-hosted runners:

- `ci.yaml`: Rust (format, lints, tests), the vault and its contract check, the vault against
  Postgres, the container image, the Helm chart, the reference reader, the iPhone app's package on
  Linux with a self-test of the release check below, the Android app, the phone library's bindings
  on the JVM, the Android emulator (`android-e2e.yaml`), the iPhone app in the simulator
  (`mac.yaml`), the phone library on a Mac (`mobile-mac.yaml`), and the repository's own checks.
  `CI ok` sums them up, the Mac jobs included. The Android app's job runs lint, the unit tests,
  the screen tests against the approved pictures in `apps/android/app/src/test/screenshots`
  (`:app:recordRoborazziDebug` records them anew after a deliberate change), a check that the
  app's logic uses only what Android 8 offers, and a debug build that `tooling/check-apk.sh`
  checks.
- `mac.yaml`, called from `ci.yaml` on pull requests: builds the phone library's xcframework,
  then the app unsigned, and walks it in a simulator: the fake engine's scripts, and one walk on
  the import library against `fixture-vault`. Screenshots and the walk's measurements are kept as
  artifacts.
- `mobile-mac.yaml`, called from `ci.yaml` on pull requests: the phone library for iPhones and
  the simulator, its Swift bindings in Swift 6 language mode, and their tests on a simulator.
- `android-e2e.yaml`, called from `ci.yaml`: the Android app's instrumented tests, and the emulator
  walk on API 26, the app's minimum, and on API 36.
- The repository's own checks, in `ci.yaml`: `actionlint` over every workflow, the tests in
  `scripts/tests` (the release workflow's gate run as written, and every screen text
  `docs/phone-apps.md` quotes, which must stand in one of the apps or in
  `spec/phone-states.json`), and that the files vendored from libsignal are those of the commit
  their README names. Locally: `actionlint` and
  `uv run --no-project --with pytest --with pyyaml pytest scripts/tests`.

What both phones say and offer in every state is one table,
[`spec/phone-states.json`](../spec/phone-states.json) ([`phone-states.md`](../spec/phone-states.md)
explains it). Both apps' tests compare their text with it, and a test in `crates/import` checks
that it covers every reason a run can end with.

`.github/workflows/e2e.yaml`, run by every release and by hand, proves the whole product on
invented data with no Signal account. `scripts/e2e/proof.py` drives a Signal folder from `tools/fixtures` through the
phone library into a vault whose image is built from the commit, with Postgres and a test issuer;
then come `inkluse` configured by nothing but the read key, the reference reader, the owner's acts,
`inkluse import` of the same folder, and a second person whom the vault's operator invites. The run's summary names every check, and for a failing
one the code it points at. The same workflow walks the Android app on an emulator against such a
vault and the iPhone app on the simulator.

## Releasing

One tag `vX.Y.Z` releases everything through `release.yaml`: the vault image and its chart to
GHCR, `inkluse` for Linux x86_64 and arm64, the signed Android APK, the iPhone app to TestFlight,
and a GitHub Release whose notes are that version's section of [CHANGELOG.md](../CHANGELOG.md),
with `SHA256SUMS` over the tarballs and the APK. The end-to-end proof runs beside the builds. No
tester gets a build before the proof passed, and the GitHub Release, the image's version and
`latest` tags and the chart are published only when every job succeeded, the chart last. The
tarballs, the APK and the image carry build attestations (`gh attestation verify`). `inkluse` is
built in an Ubuntu 22.04 container, and the release refuses a binary that needs a glibc newer
than 2.35. Its first job refuses a tag unless the version stands in every
place a version is kept: `Cargo.toml`, `server/pyproject.toml`, the chart's `version` and
`appVersion`, `apps/android/gradle.properties`, `apps/ios/Config/Version.xcconfig`, the install
examples in the README and `docs/command-line.md`, and a `## [X.Y.Z]` section in the changelog. On the release builds, `apps/android/tooling/check-apk.sh`
refuses an APK with debug code or with native code for any ABI but arm64-v8a and x86_64, and
`apps/ios/Tooling/check_app.py` refuses a signed iPhone app holding debug code or a build date
that is not a number.

Dispatched by hand, `release.yaml` builds everything from a branch and publishes nothing
(`dry_run=true`; with `upload_ios=true` the iPhone build goes to TestFlight all the same), or
rebuilds the iPhone app of an existing tag under a new build number (`refresh_tag=vX.Y.Z`), so an
installed TestFlight build does not expire between releases. The workflow's header names the
secrets it needs. `android-release.yaml`, dispatched by hand on a tag, builds and checks the APK
and delivers it nowhere; delivery to testers is the release workflow's.

Both apps carry the licence texts of what they link. `scripts/third_party_notices.py` writes the
iPhone app's `apps/ios/Inkluse/ThirdPartyNotices.json` from `cargo metadata`, and
`apps/android/tooling/third_party_notices.py` the Android app's
`app/src/main/assets/third-party-notices.txt`, from the crates and the release build's Java and
Kotlin libraries. Run them after a dependency change and commit the result; CI runs both with
`--check`.

## Signal's format

`signal-format.yaml` checks the reader weekly against libsignal's newest release and opens an
issue when it fails. A newer libsignal arrives as one Renovate pull request;
`scripts/vendor_libsignal.py` copies the vendored files for it, and `--check` fails in CI until
they match.

## Shipping your own iPhone build

The iPhone app is signed for the bundle id `com.frederikberg.inkluse`. A build from your own
Apple developer account needs a bundle id of your own wherever that one stands:
`apps/ios/Config/Version.xcconfig`, `apps/ios/fastlane/Appfile` and `Fastfile`,
`apps/ios/Config/Info.plist` and `RunController.swift` (the background task identifiers),
`OidcClient.swift` (the sign-in redirect, which your identity provider's client then lists), and
`apps/ios/Tooling/distribute-build.py`. `git grep com.frederikberg.inkluse -- apps/ios` lists them.

Then create the app in App Store Connect, and once a TestFlight group named `Internal`: the
release workflow attaches every uploaded build to that group and invites its testers, and stops
with *no beta group named 'Internal'* while it does not exist. An external group named `Friends`
is optional; when it exists, builds also go to Beta App Review and to its testers.

## Screenshots

The phone screenshots in [`images/`](images/) come from the simulator and emulator walks above,
which run on invented data: `scripts/screenshots/phones.sh` puts the shots of a `mac.yaml` walk and
of the emulator walk side by side, and names which shot goes into which picture. The terminal
pictures come from `scripts/screenshots/terminal.py`, which builds `inkluse` and `fixture-vault`,
imports one synthetic night that Signal backed up an hour ago on a computer of its own in a
temporary directory, and writes each shot as an SVG. A change to a pictured screen or command
output runs them again. The repository's social preview, `images/social-preview.png`, is the
header rendered at 1280×640: `magick docs/images/header.svg -strip -depth 8
docs/images/social-preview.png`.
