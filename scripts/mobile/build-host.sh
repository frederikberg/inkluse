#!/usr/bin/env bash
# Builds the library for this computer (dev profile) and generates the Kotlin
# and Swift bindings from it, for the tests that run them off a phone: the JVM
# test in crates/mobile/kotlin and the Swift package on Linux. The JVM test
# also runs the fixture-vault example built here.
#
#   scripts/mobile/build-host.sh
#   (cd crates/mobile/kotlin && ./gradlew test)
#   L=$PWD/target/debug; (cd crates/mobile/swift && LD_LIBRARY_PATH=$L swift test -Xlinker -L$L)
set -euo pipefail
source "$(dirname "$0")/common.sh"
cd "$root"

cargo build --locked -p "$crate" --lib --example fixture-vault
host_lib=target/debug/lib$lib.so
[ "$(uname)" = Darwin ] && host_lib=target/debug/lib$lib.dylib

bindgen "$host_lib" kotlin "$kotlin_dir/generated"
bindgen "$host_lib" swift target/mobile/swift
swift_sources target/mobile/swift
