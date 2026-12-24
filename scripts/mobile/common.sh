# Shared by the build scripts in this folder: where things go, the release
# profile of the phone libraries, and the bindings generator. Sourced, not run.

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
crate=inkluse-mobile
lib=inkluse_mobile
# The Gradle project that runs the Kotlin bindings on the JVM. The app consumes
# generated/ (sources) and jniLibs/<abi>/ (libraries) from here.
kotlin_dir=$root/crates/mobile/kotlin
# The Swift package of the bindings, which the app adds as a local package.
swift_dir=$root/crates/mobile/swift

# Smaller and faster phone libraries; the apps strip symbols when packaging.
export CARGO_PROFILE_RELEASE_LTO=true
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
export CARGO_PROFILE_RELEASE_STRIP=debuginfo

# bindgen <library file> <kotlin|swift> <out dir>
#
# Library mode: the bindings come from the metadata the built library carries,
# so they match it exactly. The generator is built unoptimised: the workspace
# optimises dependencies in the dev profile, and uniffi_bindgen optimised is by
# far the slowest crate of the build.
bindgen() {
    cargo run --quiet --locked -p "$crate" --features bindgen --bin uniffi-bindgen \
        --config 'profile.dev.package.uniffi_bindgen.opt-level=0' -- \
        generate --library "$1" --language "$2" --no-format --out-dir "$3"
}

# swift_sources <generated dir>: the generated Swift into the package, and the
# header beside the module map the package uses on Linux.
swift_sources() {
    # The first holds only generated code, so a checkout does not have it.
    mkdir -p "$swift_dir/Sources/InkluseMobile"
    cp "$1/InkluseMobile.swift" "$swift_dir/Sources/InkluseMobile/"
    cp "$1/InkluseMobileFFI.h" "$swift_dir/Sources/InkluseMobileFFI/"
}
