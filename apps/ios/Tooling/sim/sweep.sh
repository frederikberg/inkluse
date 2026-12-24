#!/usr/bin/env bash
# The plain launch, then the fixture walks of walk.py. Every walk is attempted even after one
# fails, and the script fails once at the end.
#
# The debug bridge and fixture mode are `#if DEBUG`, so a Release build has none of this.
#
# Environment:
#   SIM_UDID   the booted simulator
#   ONLY       comma-separated walk names (walk.py lists them); empty runs all, `none` only the
#              plain launch
#   PROBE      a script sourced at the end; $udid and $bundle are in scope
set -o pipefail
# shellcheck source=lib.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"

mkdir -p artifacts
udid="${SIM_UDID:?SIM_UDID is required}"
bundle=$BUNDLE
fail=0

# A plain launch, not in fixture mode: the server screen, since nothing is stored on a fresh
# simulator. Proof the real launch path reaches it.
xcrun simctl launch "$udid" "$bundle" > /dev/null
ok=0
for attempt in $(seq 1 15); do
  if curl -sS --max-time 3 "$BRIDGE/screen/current" -o artifacts/plain-screen.json; then
    ok=1
    break
  fi
  sleep 2
done
if [ "$ok" -ne 1 ]; then
  echo "::error::debug bridge never answered the plain launch"
  fail=1
else
  grep -q '"server"' artifacts/plain-screen.json \
    || { echo "::error::the plain launch is not on the server screen: $(cat artifacts/plain-screen.json)"; fail=1; }
  curl -sS --max-time 3 "$BRIDGE/folder" -o artifacts/plain-folder.json || true
fi
sleep 3
sim_screenshot "$udid" artifacts/plain-launch.png
xcrun simctl terminate "$udid" "$bundle" || true

if [ "${ONLY:-}" != none ]; then
  # shellcheck disable=SC2086
  python3 "$SIM_DIR/walk.py" "$udid" $(echo "${ONLY:-}" | tr ',' ' ') || fail=1
fi

curl -sS --max-time 3 "$BRIDGE/logs?limit=500" -o artifacts/logs.json 2>/dev/null || true

if [ -n "${PROBE:-}" ]; then
  # shellcheck source=/dev/null
  . "$PROBE"
fi

[ "$fail" -eq 0 ] || { echo 'one or more checks failed: see the lines marked FAIL above and artifacts/walk.json'; exit 1; }
