//! Generates the protobuf types from spec/proto with a pure-Rust compiler, so
//! building needs no protoc.

use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/proto");
    let files: Vec<PathBuf> = std::fs::read_dir(proto_root.join("inkluse/v1"))?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<Result<_, _>>()?;
    println!("cargo:rerun-if-changed={}", proto_root.display());
    let descriptors = protox::compile(&files, [&proto_root])?;
    // Messages holding keys or plaintext get a Debug impl in lib.rs that
    // prints the type name only.
    prost_build::Config::new()
        .bytes(["."])
        .skip_debug([
            ".inkluse.v1.ReadKey",
            ".inkluse.v1.GenerationKey",
            ".inkluse.v1.BlobRef",
            ".inkluse.v1.Media",
            ".inkluse.v1.Entry",
            ".inkluse.v1.Observation",
            ".inkluse.v1.ImportReport",
            ".inkluse.v1.RedactionNote",
        ])
        .compile_fds(descriptors)?;
    Ok(())
}
