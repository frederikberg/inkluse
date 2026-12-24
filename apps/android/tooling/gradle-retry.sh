#!/usr/bin/env bash
# Runs a Gradle command and runs it again when it failed because a dependency download did: a
# repository answering 429 or 5xx, a timeout, or the "Plugin ... was not found" Gradle reports once it
# has stopped asking a repository that errored. Any other failure (a compile error, a red test) ends
# the run at once, so a flaky repository is absorbed and a real defect is not retried.
#
# Usage: tooling/gradle-retry.sh <command> [args...]
# GRADLE_RETRY_PAUSE_S is the pause before the second attempt; the third waits three times as long.

set -uo pipefail

attempts=3
pause="${GRADLE_RETRY_PAUSE_S:-20}"
network_failure='Received status code (429|5[0-9][0-9]) from server|Could not (GET|HEAD|download) |Plugin .* was not found in any of the following sources|(Read|Connect) timed out|Connection reset|Premature end of Content-Length|Remote host terminated the handshake'

log="$(mktemp)"
trap 'rm -f "$log"' EXIT

for attempt in $(seq 1 "$attempts"); do
    "$@" 2>&1 | tee "$log"
    status="${PIPESTATUS[0]}"
    [ "$status" -eq 0 ] && exit 0
    if [ "$attempt" -eq "$attempts" ] || ! grep -Eq "$network_failure" "$log"; then
        exit "$status"
    fi
    wait_s=$((pause * (attempt == 1 ? 1 : 3)))
    echo "::warning::attempt $attempt failed on a dependency download; trying again in ${wait_s}s"
    sleep "$wait_s"
done
