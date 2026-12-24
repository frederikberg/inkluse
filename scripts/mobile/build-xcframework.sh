#!/usr/bin/env bash
# Builds the phone library for iPhones (aarch64-apple-ios) and for the
# simulator on Apple silicon (aarch64-apple-ios-sim), wraps both static
# libraries in crates/mobile/swift/InkluseMobileFFI.xcframework, and generates
# the Swift bindings into the Swift package crates/mobile/swift. macOS with
# Xcode only.
set -euo pipefail
source "$(dirname "$0")/common.sh"
cd "$root"

# The app's deployment target. rustc and the C builds of the dependencies both
# read it; left unset, the C objects target the SDK's own version, rustc links
# for its old default, and the link misses symbols such as ___chkstk_darwin.
export IPHONEOS_DEPLOYMENT_TARGET=26.0

targets=(aarch64-apple-ios aarch64-apple-ios-sim)
rustup target add "${targets[@]}"
for t in "${targets[@]}"; do
    cargo build --release --locked -p "$crate" --lib --target "$t"
done

gen=target/mobile/swift
bindgen "target/aarch64-apple-ios-sim/release/lib$lib.a" swift "$gen"
swift_sources "$gen"

# An xcframework's headers carry the module map under its standard name.
mkdir -p "$gen/include"
cp "$gen/InkluseMobileFFI.h" "$gen/include/"
cp "$gen/InkluseMobileFFI.modulemap" "$gen/include/module.modulemap"

out=$swift_dir/InkluseMobileFFI.xcframework
if [ -d "$out" ]; then rm -r -- "$out"; fi
xcodebuild -create-xcframework \
    -library "target/aarch64-apple-ios/release/lib$lib.a" -headers "$gen/include" \
    -library "target/aarch64-apple-ios-sim/release/lib$lib.a" -headers "$gen/include" \
    -output "$out"
