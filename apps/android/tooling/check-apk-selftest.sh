#!/usr/bin/env bash
# check-apk-selftest.sh: check-apk.sh refuses a release APK that carries debug code wherever in its
# dex files that code sits, refuses native code for an ABI the app does not promise, and passes a
# clean one. Run by the android job of ci.yaml.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT

# An APK of a real build's size: two dex files, the libraries for both ABIs; the debug class's name,
# when planted, near the start of the first dex.
make_apk() {
    local name=$1 marker=$2 extra_abi=${3:-}
    local dir="$work/$name"
    mkdir -p "$dir/lib/arm64-v8a" "$dir/lib/x86_64"
    for abi in arm64-v8a x86_64 $extra_abi; do
        mkdir -p "$dir/lib/$abi"
        : > "$dir/lib/$abi/libinkluse_mobile.so"
        : > "$dir/lib/$abi/libjnidispatch.so"
    done
    python3 - "$dir" "$marker" << 'PY'
import os, sys
out, marker = sys.argv[1], sys.argv[2].encode()
megabyte = os.urandom(1 << 20)
with open(os.path.join(out, "classes.dex"), "wb") as f:
    f.write(b"dex\n035\0" + megabyte[:4096] + marker + megabyte * 12)
with open(os.path.join(out, "classes2.dex"), "wb") as f:
    f.write(megabyte * 18)
PY
    (cd "$dir" && zip -q -r "../$name.apk" .)
}

make_apk with-debug "Lcom/frederikberg/inkluse/debug/DebugInstaller;"
make_apk clean ""
make_apk extra-abi "" armeabi-v7a

refused() {
    if "$here/check-apk.sh" "$work/$1.apk" release > /dev/null; then
        echo "check-apk.sh passed $1.apk: $2" >&2
        exit 1
    fi
}
refused with-debug "a release APK that carries debug code"
refused extra-abi "an APK with native code for an ABI the app does not promise"
"$here/check-apk.sh" "$work/clean.apk" release
echo "check-apk.sh refuses debug code and other ABIs, and passes a clean APK"
