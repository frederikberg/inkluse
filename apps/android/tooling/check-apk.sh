#!/usr/bin/env bash
# check-apk.sh <apk> <debug|release>: the APK carries the import library and JNA's native part for
# exactly the ABIs the app supports (64-bit phones and the x86_64 emulator; 32-bit phones are not
# supported), and a release APK carries none of the debug source set (debug server, test seams,
# documents provider), which exists only in debug builds.
set -euo pipefail
apk=$1
kind=$2
abis="arm64-v8a x86_64"
listing=$(unzip -l "$apk")
for abi in $abis; do
    for lib in libinkluse_mobile.so libjnidispatch.so; do
        if ! grep -q "lib/$abi/$lib" <<< "$listing"; then
            echo "::error::$apk has no lib/$abi/$lib"
            exit 1
        fi
    done
done
held=$(grep -oE 'lib/[^/]+/' <<< "$listing" | sort -u | sed 's#lib/##; s#/##' | tr '\n' ' ' | sed 's/ $//')
if [ "$held" != "$abis" ]; then
    echo "::error::$apk carries native code for '$held', not exactly '$abis'"
    exit 1
fi
if [ "$kind" = release ]; then
    # Counted over the whole stream: a reader that stops at the first match would end unzip early,
    # and under pipefail that broken pipe would read as "not found".
    found=$(unzip -p "$apk" 'classes*.dex' | grep -ac -e 'Lcom/frederikberg/inkluse/debug/' -e 'Lfi/iki/elonen/' || true)
    if [ "${found:-0}" -ne 0 ]; then
        echo "::error::$apk contains debug code"
        exit 1
    fi
fi
echo "$apk: the import library for $abis only$([ "$kind" = release ] && echo ', no debug code')"
