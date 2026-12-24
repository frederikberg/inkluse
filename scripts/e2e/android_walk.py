"""
The Android app's emulator walk (apps/android/tooling/emulator_e2e.py, unchanged) against a vault
from the release image instead of the mock vault: the vault, Postgres and the test issuer start
here, and the walk's host side is `inkluse-e2e walk-vault`, fixture-vault's protocol against that
vault, so the app signs in with the issuer's token, creates the archive on the vault and imports
into it, and the walk compares that archive with the import library's own run of the same nights.

    python android_walk.py --image <vault image> --e2e <inkluse-e2e> --apk <app.apk> --out <dir>

Run inside a booted emulator (adb on the path); the exit code is the walk's. A line for the run's
summary goes to $GITHUB_STEP_SUMMARY.
"""

import argparse
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from vault import OWNER, Vault  # noqa: E402

HERE = Path(__file__).resolve().parent
WALK = HERE.parents[1] / "apps" / "android" / "tooling" / "emulator_e2e.py"


def main() -> int:
    """Starts the vault, runs the walk against it, stops the vault."""
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--image", required=True)
    parser.add_argument("--e2e", type=Path, required=True)
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    vault = Vault(args.image, args.out / "vault")
    code = 1
    try:
        vault.start()
        env = {
            **os.environ,
            "INKLUSE_E2E_BIN": str(args.e2e.resolve()),
            "INKLUSE_E2E_VAULT_URL": vault.url,
            "INKLUSE_E2E_TOKEN_FILE": str(vault.token(OWNER)),
        }
        code = subprocess.run(
            [sys.executable, str(WALK), "--fixture-vault", str(HERE / "walk_vault.sh"),
             "--apk", str(args.apk), "--out", str(args.out / "walk")],
            env=env, check=False,
        ).returncode  # fmt: skip
    finally:
        vault.stop()
        line = (
            "The Android app on the emulator against a vault from the release image (Postgres, "
            "test issuer): setup with paste-back, check and first look, the app ended in the "
            "middle of media and continued, night 2 through the nightly job while Signal still "
            "writes it and once it finished, the archive equal to the import library's own: "
            + (
                "**pass**"
                if code == 0
                else f"**fail** (walk exit {code}; failing code: apps/android or the vault, "
                "see the walk's log and artifacts)"
            )
        )
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
                f.write(f"## Step 3, Android\n\n{line}\n")
        print(line)
    return code


if __name__ == "__main__":
    sys.exit(main())
