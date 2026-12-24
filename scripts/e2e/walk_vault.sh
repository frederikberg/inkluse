#!/bin/sh
# The emulator walk's --fixture-vault: inkluse-e2e walk-vault, which speaks fixture-vault's
# protocol against the vault android_walk.py started. INKLUSE_E2E_BIN names the binary.
exec "$INKLUSE_E2E_BIN" walk-vault "$@"
