#!/usr/bin/env bash
# Builds the phone library for Android into crates/mobile/kotlin/jniLibs/<abi>/
# and generates the Kotlin bindings into crates/mobile/kotlin/generated/.
#
# Needs cargo-ndk and an NDK, taken from ANDROID_NDK_HOME or the newest one under
# $ANDROID_HOME/ndk. The ABIs default to arm64-v8a (phones) and x86_64 (the
# emulator); ANDROID_ABIS="x86_64" builds one. Minimum API level 26, the app's.
# The libraries need no libc++_shared.so beside them.
set -euo pipefail
source "$(dirname "$0")/common.sh"
cd "$root"

read -r -a abis <<< "${ANDROID_ABIS:-arm64-v8a x86_64}"
ndk_args=()
for abi in "${abis[@]}"; do
    case $abi in
        arm64-v8a) rustup target add aarch64-linux-android ;;
        x86_64) rustup target add x86_64-linux-android ;;
        *) echo "unsupported ABI: $abi" >&2; exit 2 ;;
    esac
    ndk_args+=(-t "$abi")
done

cargo ndk "${ndk_args[@]}" -P 26 -o "$kotlin_dir/jniLibs" \
    build --release --locked -p "$crate" --lib

# Any of the built libraries carries the same metadata.
built=$(find "$kotlin_dir/jniLibs" -name "lib$lib.so" | head -1)
bindgen "$built" kotlin "$kotlin_dir/generated"
ls -l "$kotlin_dir"/jniLibs/*/"lib$lib.so"
