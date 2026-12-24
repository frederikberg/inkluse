//! Loading libsignal's backup test cases (crates/model/libsignal).

#![allow(dead_code)]

use std::path::PathBuf;

use inkluse_model::descriptor;
use prost::Message;
use prost_reflect::DynamicMessage;

pub fn libsignal() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("libsignal")
}

/// Every `.jsonproto` case: its name, then `BackupInfo` and each `Frame` encoded.
pub fn cases() -> Vec<(String, Vec<Vec<u8>>)> {
    let mut out = Vec::new();
    for dir in ["test-cases/valid", "test-cases/valid-encrypted"] {
        let mut paths: Vec<_> = std::fs::read_dir(libsignal().join(dir))
            .expect("vendored test cases")
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_string_lossy().ends_with(".jsonproto"))
            .collect();
        paths.sort();
        for p in paths {
            let text = std::fs::read_to_string(&p).unwrap();
            out.push((
                p.file_name().unwrap().to_string_lossy().into_owned(),
                from_json(&text),
            ));
        }
    }
    assert!(out.len() >= 20, "found {} test cases", out.len());
    out
}

/// A JSON5 array in the protobuf JSON mapping, encoded the way libsignal's
/// `convert_from_json` does.
pub fn from_json(text: &str) -> Vec<Vec<u8>> {
    let values: Vec<serde_json::Value> = serde_json5::from_str(text).expect("JSON5");
    values
        .into_iter()
        .enumerate()
        .map(|(i, v)| {
            let md = descriptor::message(if i == 0 { "BackupInfo" } else { "Frame" });
            DynamicMessage::deserialize(md, v)
                .expect("protobuf JSON")
                .encode_to_vec()
        })
        .collect()
}

/// libsignal's binary canonical backup: varint-delimited, `BackupInfo` first.
pub fn canonical_backup() -> Vec<Vec<u8>> {
    let bytes = std::fs::read(libsignal().join("canonical-backup.binproto")).unwrap();
    let mut b = bytes.as_slice();
    let mut out = Vec::new();
    while !b.is_empty() {
        let (len, n) = inkluse_model::wire::read_varint(b).unwrap();
        out.push(b[n..n + len as usize].to_vec());
        b = &b[n + len as usize..];
    }
    out
}
