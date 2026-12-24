//! Builds the test vectors of `spec/vectors/` from fixed inputs, checks that
//! this crate refuses every negative case, and compares the result with the
//! frozen files. `INKLUSE_WRITE_VECTORS=1 cargo test -p inkluse-core vectors`
//! rewrites them.

use std::path::PathBuf;

use prost::Message;
use serde_json::{Value, json};
use sha2::{Digest, Sha512};

use crate::blob::{chunk_count, open_blob, seal_blob_with};
use crate::chain::{ChainKey, EpochKey, t_next, u_next};
use crate::directory::{VerifiedDirectory, check_candidate, verify_chain};
use crate::entry::{derive_salt, open_entry, record_keys, seal_entry_with};
use crate::health::{self, DeviceState, Health, Level, NewestCheckpoint, Thresholds};
use crate::keys::{ArchiveKey, KeySet, ReaderKey, genesis, tenant_id};
use crate::pad::{frame, padded_len, unframe};
use crate::primitives::{Key, Label, kdf2, prf2, seal_layers};
use crate::proto;
use crate::record::{Header, Kind, Pin, Record, Tombstone, build_clear, rh};
use crate::sig::{Signer, verify_ed25519};
use crate::statement::{open_note, seal_note_with, sign_statement, verify_statement};
use crate::stream::{Head, Rules, SignatureCheck, Stored, apply_batch};
use crate::text::{self, TextKind, b64url_decode, b64url_encode, hex_decode, hex_encode};
use crate::writer::{RunEnd, check_run};
use crate::{Error, h2, h2t};

/// Deterministic bytes for vector inputs: SHA-512 in counter mode over a tag.
fn det(tag: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    let mut i = 0u32;
    while out.len() < n {
        let mut h = Sha512::new();
        h.update(b"inkluse test vector/");
        h.update(tag.as_bytes());
        h.update(i.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        i += 1;
    }
    out.truncate(n);
    out
}

fn det_arr<const N: usize>(tag: &str) -> [u8; N] {
    det(tag, N).try_into().unwrap()
}

fn hx(b: impl AsRef<[u8]>) -> Value {
    Value::String(hex_encode(b.as_ref()))
}

fn keyset_json(k: &KeySet) -> Value {
    json!({
        "ed25519": hx(k.ed25519),
        "slh_dsa_sha2_192s": hx(k.slh_dsa_sha2_192s),
        "slh_dsa_shake_192s": hx(k.slh_dsa_shake_192s),
    })
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors")
}

/// Compares a built vector file with the frozen one, or writes it.
fn freeze(name: &str, v: Value) {
    let path = vectors_dir().join(name);
    if std::env::var_os("INKLUSE_WRITE_VECTORS").is_some() {
        std::fs::create_dir_all(vectors_dir()).unwrap();
        let mut s = serde_json::to_string_pretty(&v).unwrap();
        s.push('\n');
        std::fs::write(&path, s).unwrap();
        return;
    }
    let frozen: Value = serde_json::from_str(
        &std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())),
    )
    .unwrap();
    assert!(frozen == v, "{name} differs from what this crate builds");
}

fn label_from(name: &'static str, fields: &[Vec<u8>]) -> Label {
    fields.iter().fold(Label::new(name), |l, f| l.field(f))
}

fn derivation(key: &Key, ikm: &[u8], name: &'static str, fields: Vec<Vec<u8>>, n: usize) -> Value {
    let out = kdf2(key, ikm, &label_from(name, &fields), n);
    json!({
        "key": hx(key.as_bytes()),
        "ikm": hx(ikm),
        "label": {"name": name, "fields": fields.iter().map(hx).collect::<Vec<_>>()},
        "n": n,
        "output": hx(out),
    })
}

#[test]
fn primitives() {
    let inputs: Vec<Vec<u8>> = vec![vec![], b"abc".to_vec(), det("h2 input", 200)];
    let h2s: Vec<Value> = inputs
        .iter()
        .map(|x| json!({"input": hx(x), "output": hx(h2(x))}))
        .collect();
    let x = b"abc";
    let h2ts = vec![
        json!({"input": hx(x), "n": 4, "output": hx(h2t::<4>(x))}),
        json!({"input": hx(x), "n": 16, "output": hx(h2t::<16>(x))}),
        json!({"input": hx(x), "n": 32, "output": hx(h2t::<32>(x))}),
        json!({"input": hx(x), "n": 64, "output": hx(h2t::<64>(x))}),
    ];
    let labels = vec![
        json!({"name": "authority", "fields": [], "output": hx(Label::new("authority").as_bytes())}),
        json!({"name": "reader", "fields": [hx(1u32.to_be_bytes())],
               "output": hx(Label::new("reader").u32(1).as_bytes())}),
        json!({"name": "chain", "fields": [hx(b""), hx(b"\x01\x02")],
               "output": hx(Label::new("chain").field(b"").field(b"\x01\x02").as_bytes())}),
    ];
    let k = Key::from_bytes(det_arr("kdf key"));
    let u32b = |v: u32| v.to_be_bytes().to_vec();
    let derivations = vec![
        derivation(&k, b"", "authority", vec![], 64),
        derivation(&k, b"", "owner-sign", vec![], 64),
        derivation(&k, b"", "owner-ed25519", vec![], 32),
        derivation(
            &k,
            b"",
            "owner-slh",
            vec![b"sha2-192s".to_vec(), b"pk-seed".to_vec()],
            24,
        ),
        derivation(&k, b"", "reader", vec![u32b(1)], 64),
        derivation(&k, b"", "writer", vec![det("device", 16)], 64),
        derivation(&k, b"", "local", vec![det("install salt", 32)], 32),
        derivation(&k, b"", "next", vec![], 64),
        derivation(
            &k,
            b"",
            "epoch",
            vec![
                det("tenant", 16),
                det("device", 16),
                u32b(1),
                u32b(0),
                vec![0],
            ],
            64,
        ),
        derivation(&k, b"", "salt-key", vec![], 64),
        derivation(&k, &det("salt ikm", 300), "salt", vec![], 32),
        derivation(&k, b"", "rec", vec![det("salt", 32)], 88),
        derivation(
            &k,
            &det("h", 128),
            "chunk",
            vec![det("blob id", 16), u32b(0), u32b(2), vec![0]],
            88,
        ),
        derivation(&k, b"", "redaction-note", vec![b"1".to_vec()], 64),
        derivation(&k, b"", "local-seal", vec![b"blob-secret".to_vec()], 64),
    ];
    let lens: Vec<Value> = [
        0u64,
        1,
        256,
        257,
        300,
        1024,
        1025,
        4096,
        4097,
        5000,
        65_537,
        1 << 20,
        (1 << 20) + 1,
        16_777_216,
        16_777_217,
        1 << 40,
    ]
    .iter()
    .map(|&l| json!([l, padded_len(l)]))
    .collect();
    let frames = vec![
        json!({"message": hx(b""), "padded": hx(frame(b"").unwrap())}),
        json!({"message": hx(b"hello"), "padded": hx(frame(b"hello").unwrap())}),
    ];
    let mut bad_pad = frame(b"hello").unwrap();
    bad_pad[100] = 1;
    let mut bad_len = frame(b"hello").unwrap();
    bad_len[3] = 253;
    let mut long = frame(b"hello").unwrap();
    long.resize(1024, 0);
    let unframe_invalid = vec![
        json!({"padded": hx(&bad_pad), "reason": "non-zero padding"}),
        json!({"padded": hx(&bad_len), "reason": "length prefix outside the bucket"}),
        json!({"padded": hx(&long), "reason": "padded beyond its bucket"}),
        json!({"padded": hx([0u8, 0, 1]), "reason": "shorter than the prefix"}),
    ];
    for c in &unframe_invalid {
        let p = hex_decode(c["padded"].as_str().unwrap()).unwrap();
        assert!(unframe(&p).is_err(), "{c}");
    }
    let b64: Vec<Value> = [
        vec![],
        vec![0xfb],
        vec![0xfb, 0xff],
        vec![0xfb, 0xff, 0xbf],
        det("b64", 10),
    ]
    .iter()
    .map(|b| json!({"bytes": hx(b), "text": b64url_encode(b)}))
    .collect();
    let b64_invalid = ["-_8=", "-_9", "+/8", "A", "AA==", "AB", "ab c"];
    for s in b64_invalid {
        assert!(b64url_decode(s).is_err(), "{s}");
    }
    let hex_invalid = ["00FF", "0", "0g"];
    for s in hex_invalid {
        assert!(hex_decode(s).is_err(), "{s}");
    }
    freeze(
        "primitives.json",
        json!({
            "description": "H2, H2t, Label, KDF2/PRF2 for every registered derivation label, padded_len, the length-prefixed frame, base64url and hex (spec/format.md §1, §2).",
            "h2": h2s,
            "h2t": h2ts,
            "label": labels,
            "kdf2": derivations,
            "padded_len": lens,
            "frame": frames,
            "unframe_invalid": unframe_invalid,
            "base64url": b64,
            "base64url_invalid": b64_invalid,
            "hex_invalid": hex_invalid,
        }),
    );
}

/// The archive key of every scenario vector.
const ARCHIVE_KEY: &str = "505909435b1af790db0e891209288711a6a6a25925ce2fb38ea4989f604f259815540e0ca50460414693ed2d6e095844b35b4ead45b01eb3052b279353aba8a2";
/// The archive key of a foreign owner, for a directory signed by other keys.
const OTHER_ARCHIVE_KEY: &str = "1073b328130a66ee3ee2617e241307d02fb0a71571c7c62d44e97fbe9a12d3d43d3559d59209f7bd30c3bb1fe1feb7e09cbcb1c39a0b3f94f30aadd5e0b66ba7";

fn archive_key(hex: &str) -> [u8; 64] {
    hex_decode(hex).unwrap().try_into().unwrap()
}

/// The owner and device of every scenario vector.
struct Fixture {
    k: [u8; 64],
    root: ArchiveKey,
    owner: Signer,
    oa: [u8; 64],
    tenant: [u8; 16],
    device: Signer,
    device_id: [u8; 16],
    other_device: Signer,
}

fn fixture() -> Fixture {
    let archive = archive_key(ARCHIVE_KEY);
    let root = ArchiveKey::from_bytes(archive);
    let owner = root.authority().owner_signer();
    let oa = owner.key_set().owner_anchor();
    let seeds = |tag: &str| -> ([u8; 32], [[u8; 24]; 3], [[u8; 24]; 3]) {
        (
            det_arr(&format!("{tag} ed25519")),
            [0, 1, 2].map(|i| det_arr(&format!("{tag} sha2 {i}"))),
            [0, 1, 2].map(|i| det_arr(&format!("{tag} shake {i}"))),
        )
    };
    let (e, s, k) = seeds("device");
    let device = Signer::from_seeds(&e, &s, &k);
    let (e, s, k) = seeds("other device");
    let other_device = Signer::from_seeds(&e, &s, &k);
    Fixture {
        k: archive,
        tenant: tenant_id(&oa),
        oa,
        device_id: device.key_set().device_id(),
        root,
        owner,
        device,
        other_device,
    }
}

#[test]
fn keys() {
    let f = fixture();
    let ak = prf2(&Key::from_bytes(f.k), &Label::new("authority"), 64);
    let os = prf2(
        &Key::from_bytes(ak.clone().try_into().unwrap()),
        &Label::new("owner-sign"),
        64,
    );
    let osk = Key::from_bytes(os.clone().try_into().unwrap());
    let ed_seed = prf2(&osk, &Label::new("owner-ed25519"), 32);
    let mut slh = serde_json::Map::new();
    for scheme in ["sha2-192s", "shake-192s"] {
        let mut parts = serde_json::Map::new();
        for part in ["sk-seed", "sk-prf", "pk-seed"] {
            let v = prf2(
                &osk,
                &Label::new("owner-slh")
                    .field(scheme.as_bytes())
                    .field(part.as_bytes()),
                24,
            );
            parts.insert(part.into(), hx(v));
        }
        slh.insert(scheme.into(), Value::Object(parts));
    }
    let owner_keys = f.owner.key_set();
    let rk: Vec<ReaderKey> = (1..=2).map(|g| f.root.reader_key(g).unwrap()).collect();
    let install_salt: [u8; 32] = det_arr("install salt");
    let mut writers = Vec::new();
    let mut chains = Vec::new();
    for k in &rk {
        let w = k.writer_key(&f.device_id);
        writers.push(
            json!({"generation": k.generation(), "device": hx(f.device_id), "w": hx(w.as_bytes())}),
        );
        let mut c = ChainKey::start(w);
        for e in 0..3u32 {
            let ek = c.epoch_key(&f.tenant, &f.device_id, k.generation());
            chains.push(json!({
                "generation": k.generation(), "epoch": e,
                "c": hx(c.key_bytes()), "ek": hx(ek.key.as_bytes()),
            }));
            c.advance();
        }
    }
    freeze(
        "keys.json",
        json!({
            "description": "The derivation tree from the archive key to owner keys, the owner anchor, reader, writer, chain, epoch and local keys, device ids and the genesis u (spec/format.md §3, §4.4, §4.5).",
            "archive_key": hx(f.k),
            "authority": hx(&ak),
            "owner_sign": hx(&os),
            "owner_ed25519_seed": hx(&ed_seed),
            "owner_slh_seeds": slh,
            "owner_keys": keyset_json(&owner_keys),
            "owner_anchor": hx(f.oa),
            "tenant": hx(f.tenant),
            "reader_keys": rk.iter().map(|k| json!({"generation": k.generation(), "rk": hx(k.as_bytes())})).collect::<Vec<_>>(),
            "writer_keys": writers,
            "chain": chains,
            "local_key": {"generation": 1, "install_salt": hx(install_salt), "lc": hx(*rk[0].local_key(&install_salt))},
            "devices": [
                {"keys": keyset_json(&f.device.key_set()), "device_id": hx(f.device_id)},
                {"keys": keyset_json(&f.other_device.key_set()), "device_id": hx(f.other_device.key_set().device_id())},
            ],
            "genesis": {"tenant": hx(f.tenant), "device": hx(f.device_id), "u": hx(genesis(&f.tenant, &f.device_id))},
        }),
    );
}

#[test]
fn ed25519_strictness() {
    let s = Signer::from_seeds(&det_arr("ed strict"), &[[1; 24]; 3], &[[2; 24]; 3]);
    let pk = s.key_set().ed25519;
    let msg = b"inkluse ed25519 strictness".to_vec();
    let sig = s.sign_ed25519(&msg);
    let mut s_plus_l = sig;
    crate::sig::tests::add_l(&mut s_plus_l[32..]);
    let mut identity = [0u8; 32];
    identity[0] = 1;
    // A small-order key of order 8; with R = identity and S = 0 the
    // cofactorless equation holds whenever 8 divides k.
    let order8 = hex_decode("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa")
        .unwrap()
        .try_into()
        .unwrap();
    let p8 = curve25519_dalek::edwards::CompressedEdwardsY(order8)
        .decompress()
        .unwrap();
    assert!(
        p8.is_small_order()
            && !curve25519_dalek::traits::IsIdentity::is_identity(
                &(p8 * curve25519_dalek::Scalar::from(4u8))
            ),
        "order 8"
    );
    let mut forgery = [0u8; 64];
    forgery[0] = 1;
    let mut m8 = Vec::new();
    for i in 0u32.. {
        let m = format!("small-order key {i}").into_bytes();
        let mut h = Sha512::new();
        h.update(identity);
        h.update(order8);
        h.update(&m);
        let k = curve25519_dalek::Scalar::from_bytes_mod_order_wide(&h.finalize().into());
        if k.as_bytes()[0] % 8 == 0 {
            m8 = m;
            break;
        }
    }
    let mut non_canonical_identity = [0xffu8; 32];
    non_canonical_identity[0] = 0xee; // y = p + 1
    non_canonical_identity[31] = 0x7f;
    let mut negative_zero_x = identity;
    negative_zero_x[31] |= 0x80; // y = 1 with the sign bit of x = 0 set
    type Case = (Vec<u8>, [u8; 32], Vec<u8>, bool, &'static str);
    let cases: Vec<Case> = vec![
        (msg.clone(), pk, sig.to_vec(), true, "valid"),
        (
            b"another message".to_vec(),
            pk,
            sig.to_vec(),
            false,
            "wrong message",
        ),
        (
            msg.clone(),
            pk,
            s_plus_l.to_vec(),
            false,
            "non-canonical S (S + L)",
        ),
        (
            msg.clone(),
            identity,
            forgery.to_vec(),
            false,
            "small-order A and R (identity), S = 0",
        ),
        (
            m8,
            order8,
            forgery.to_vec(),
            false,
            "A of order 8, R identity, S = 0, 8 | k",
        ),
        (
            msg.clone(),
            non_canonical_identity,
            forgery.to_vec(),
            false,
            "non-canonical A (y = p + 1)",
        ),
        (
            msg.clone(),
            negative_zero_x,
            forgery.to_vec(),
            false,
            "non-canonical A (x = 0 with sign bit)",
        ),
        (
            msg.clone(),
            pk,
            [&non_canonical_identity[..], &sig[32..]].concat(),
            false,
            "non-canonical R",
        ),
    ];
    let mut out = Vec::new();
    for (m, k, sg, valid, reason) in cases {
        assert_eq!(verify_ed25519(&k, &m, &sg).is_ok(), valid, "{reason}");
        out.push(json!({"public_key": hx(k), "message": hx(&m), "signature": hx(&sg), "valid": valid, "reason": reason}));
    }
    freeze(
        "ed25519.json",
        json!({
            "description": "Ed25519 verification with the strict checks of spec/format.md §2.6. The small-order and non-canonical-A cases satisfy the verification equation once the point is decoded permissively; only the strict checks refuse them.",
            "cases": out,
        }),
    );
}

#[test]
fn blobs() {
    let blob_json = |r: &crate::blob::BlobRef| -> serde_json::Map<String, Value> {
        let v = json!({
            "secret": hx(r.secret().as_bytes()), "id": hx(r.id()), "size": r.size(),
            "chunk_count": r.chunk_count(), "h": hx(r.plaintext_hash()), "hc": hx(r.ciphertext_hash()),
        });
        v.as_object().unwrap().clone()
    };
    let small = det("attachment", 1000);
    let mut out = Vec::new();
    for (tag, file) in [("small", small.clone()), ("empty", Vec::new())] {
        let bs = Key::from_bytes(det_arr(&format!("blob secret {tag}")));
        let id: [u8; 16] = det_arr(&format!("blob id {tag}"));
        let (r, blob) = seal_blob_with(bs, id, &file).unwrap();
        assert_eq!(open_blob(&r, &blob).unwrap(), file);
        let mut m = blob_json(&r);
        m.insert("file".into(), hx(&file));
        m.insert("blob".into(), hx(&blob));
        out.push(Value::Object(m));
    }
    // Two chunks, given by a pattern so the file stays small: byte i is i mod 251.
    let pattern = |size: u64| -> Vec<u8> { (0..size).map(|i| (i % 251) as u8).collect() };
    let size = (1u64 << 20) + 1;
    let file = pattern(size);
    let bs = Key::from_bytes(det_arr("blob secret two chunks"));
    let id: [u8; 16] = det_arr("blob id two chunks");
    let (r, blob) = seal_blob_with(bs.clone(), id, &file).unwrap();
    assert_eq!(r.chunk_count(), 2);
    assert_eq!(open_blob(&r, &blob).unwrap(), file);
    let first = (1usize << 20) + 32;
    let mut two = blob_json(&r);
    two.insert("file_pattern".into(), json!("byte i is i mod 251"));
    two.insert(
        "sealed_chunk_hashes".into(),
        json!([hx(h2(&blob[..first])), hx(h2(&blob[first..]))]),
    );
    two.insert("blob_len".into(), json!(blob.len()));

    // Two chunks of equal length, so they can be swapped: a reader refuses
    // the swapped blob even under a ciphertext hash of the swapped bytes.
    let size = 1u64 << 21;
    let file = pattern(size);
    let bs = Key::from_bytes(det_arr("blob secret equal chunks"));
    let id: [u8; 16] = det_arr("blob id equal chunks");
    let (r, blob) = seal_blob_with(bs, id, &file).unwrap();
    let half = blob.len() / 2;
    let swapped = [&blob[half..], &blob[..half]].concat();
    let r_swapped = crate::blob::BlobRef::new(
        *r.id(),
        r.secret().clone(),
        *r.plaintext_hash(),
        h2(&swapped),
        r.size(),
        r.chunk_count(),
    )
    .unwrap();
    assert!(open_blob(&r_swapped, &swapped).is_err());
    let mut equal = blob_json(&r);
    equal.insert("file_pattern".into(), json!("byte i is i mod 251"));
    equal.insert("swapped_hc".into(), hx(h2(&swapped)));

    // Invalid: each is a blob and the reference a reader holds for it.
    let mut invalid = Vec::new();
    let bs = Key::from_bytes(det_arr("blob secret small"));
    let id: [u8; 16] = det_arr("blob id small");
    let (r, blob) = seal_blob_with(bs.clone(), id, &small).unwrap();
    let with = |r: &crate::blob::BlobRef, h: [u8; 128], hc: [u8; 128], id: [u8; 16]| {
        crate::blob::BlobRef::new(id, r.secret().clone(), h, hc, r.size(), r.chunk_count()).unwrap()
    };
    let h = *r.plaintext_hash();
    let mut flipped = blob.clone();
    flipped[500] ^= 1;
    let r_flipped = with(&r, h, h2(&flipped), id);
    let mut m = small.clone();
    m.resize(1024, 0);
    // Non-zero padding sealed under keys of the honest h.
    let mut bad_pad = m.clone();
    bad_pad[1020] = 1;
    let padded_bad = crate::blob::seal_chunk(&bs, &id, &h, 0, 1, &bad_pad).unwrap();
    let r_pad = with(&r, h, h2(&padded_bad), id);
    // Sealed under an h that is not H2(file).
    let wrong_h = h2(b"not the file");
    let wrong_h_blob = crate::blob::seal_chunk(&bs, &id, &wrong_h, 0, 1, &m).unwrap();
    let r_h = with(&r, wrong_h, h2(&wrong_h_blob), id);
    // Sealed as chunk 0 of 2, referenced as a blob of one chunk.
    let two_of = crate::blob::seal_chunk(&bs, &id, &h, 0, 2, &m).unwrap();
    let r_n = with(&r, h, h2(&two_of), id);
    // Sealed under another blob id, referenced under this one.
    let other_id: [u8; 16] = det_arr("blob id other");
    let other_id_blob = crate::blob::seal_chunk(&bs, &other_id, &h, 0, 1, &m).unwrap();
    let r_id = with(&r, h, h2(&other_id_blob), id);
    for (rr, b, reason) in [
        (&r, &flipped, "flipped byte, hc of the original"),
        (&r_flipped, &flipped, "flipped byte, hc of the flipped blob"),
        (&r_pad, &padded_bad, "non-zero padding"),
        (&r_h, &wrong_h_blob, "file does not hash to h"),
        (&r, &blob[..blob.len() - 1].to_vec(), "truncated"),
        (&r_n, &two_of, "a chunk sealed for another chunk count"),
        (
            &r_id,
            &other_id_blob,
            "a chunk sealed under another blob id",
        ),
    ] {
        assert!(open_blob(rr, b).is_err(), "{reason}");
        let mut m = blob_json(rr);
        m.insert("blob".into(), hx(b));
        m.insert("reason".into(), json!(reason));
        invalid.push(Value::Object(m));
    }
    // References refused before any blob is read.
    let refs_invalid = [
        (u64::MAX, 0u32, "size near 2^64"),
        ((1 << 40) + 1, 1 << 20, "size above 2^40"),
        (1000, 2, "chunk count that does not follow from the size"),
    ];
    let mut ref_invalid = Vec::new();
    for (size, n, reason) in refs_invalid {
        let p = proto::BlobRef {
            size,
            chunk_count: n,
            ..r.to_proto()
        };
        assert!(crate::blob::BlobRef::from_proto(&p).is_err(), "{reason}");
        let mut m = blob_json(&r);
        m.insert("size".into(), json!(size));
        m.insert("chunk_count".into(), json!(n));
        m.insert("reason".into(), json!(reason));
        ref_invalid.push(Value::Object(m));
    }
    assert!(chunk_count(1 << 40).is_ok() && chunk_count((1 << 40) + 1).is_err());
    freeze(
        "blobs.json",
        json!({
            "description": "Blob sealing (spec/format.md §7): whole small blobs, two-chunk blobs given by a pattern, blobs a reader must refuse, and references it refuses before reading a blob.",
            "blobs": out,
            "two_chunks": two,
            "two_equal_chunks": equal,
            "invalid": invalid,
            "references_invalid": ref_invalid,
        }),
    );
}

/// The whole stream scenario: directory versions, one device's stream over
/// two generations, redaction and revocation.
struct Scenario {
    f: Fixture,
    rk: [ReaderKey; 2],
    directories: Vec<proto::Statement>,
    records: Vec<Vec<u8>>,
    batches: Vec<(usize, usize)>,
    entries: Vec<Value>,
}

const WALL: i64 = 1_766_000_000_000;

fn pin(st: &proto::Statement) -> Pin {
    crate::statement::pin_of(st)
}

fn directory_body(
    f: &Fixture,
    generations: &[(u32, proto::GenerationStatus)],
    devices: Vec<proto::Device>,
    issued: i64,
    prev_hash: Option<[u8; 128]>,
) -> Vec<u8> {
    proto::Directory {
        owner: Some(f.owner.key_set().to_proto()),
        generations: generations
            .iter()
            .map(|(n, s)| proto::Generation {
                number: *n,
                status: *s as i32,
            })
            .collect(),
        devices,
        issued_at_ms: issued,
        prev_hash: prev_hash.map(|h| h.to_vec()).unwrap_or_default().into(),
    }
    .encode_to_vec()
}

fn device_entry(s: &Signer, revoked: Option<proto::device::RevokedAt>) -> proto::Device {
    let ks = s.key_set();
    proto::Device {
        id: ks.device_id().to_vec().into(),
        role: proto::Role::Importer as i32,
        keys: Some(ks.to_proto()),
        watched: true,
        status: if revoked.is_some() {
            proto::DeviceStatus::Revoked
        } else {
            proto::DeviceStatus::Active
        } as i32,
        revoked_at: revoked,
        enrolled_at_ms: WALL - 86_400_000,
    }
}

fn directory(f: &Fixture, version: u64, body: Vec<u8>) -> proto::Statement {
    sign_statement(
        &f.owner,
        &f.tenant,
        "directory",
        "main",
        version,
        body,
        true,
    )
    .unwrap()
}

fn header(f: &Fixture, kind: Kind, generation: u32, epoch: u32, seq: u32) -> Header {
    Header {
        kind,
        tenant: f.tenant,
        device: f.device_id,
        generation,
        epoch,
        seq,
        salt: [0; 32],
    }
}

fn open_msg(u_prev: &[u8; 128], p: Option<Pin>, wall: i64) -> proto::Open {
    proto::Open {
        wall_time_ms: wall,
        software: "inkluse-vectors 1".into(),
        directory: p.map(|p| p.to_proto()),
        u_prev: u_prev.to_vec().into(),
    }
}

fn open_record(f: &Fixture, h: Header, u_prev: &[u8; 128], p: Pin, wall: i64) -> Vec<u8> {
    build_clear(
        &h,
        &open_msg(u_prev, Some(p), wall).encode_to_vec(),
        &f.device,
        true,
    )
    .unwrap()
}

fn checkpoint_msg(
    t_prev: &[u8; 128],
    u_prev: &[u8; 128],
    is_final: bool,
    p: Pin,
    wall: i64,
) -> proto::Checkpoint {
    proto::Checkpoint {
        wall_time_ms: wall,
        directory: Some(p.to_proto()),
        t_prev: t_prev.to_vec().into(),
        u_prev: u_prev.to_vec().into(),
        r#final: is_final,
        source_as_of_ms: wall - 3_600_000,
        last_import: proto::ImportResult::Ok as i32,
    }
}

#[allow(clippy::too_many_arguments)]
fn checkpoint_record(
    f: &Fixture,
    h: Header,
    t_prev: &[u8; 128],
    u_prev: &[u8; 128],
    is_final: bool,
    p: Pin,
    wall: i64,
) -> Vec<u8> {
    let msg = checkpoint_msg(t_prev, u_prev, is_final, p, wall).encode_to_vec();
    build_clear(&h, &msg, &f.device, true).unwrap()
}

fn entry_bytes(i: usize, len: usize) -> Vec<u8> {
    proto::Entry {
        kind: Some(proto::entry::Kind::Observation(proto::Observation {
            source: proto::Source::SignalBackup as i32,
            raw_kind: proto::RawKind::BackupFrame as i32,
            raw: det(&format!("frame {i}"), len).into(),
            observed_at_ms: WALL + i as i64,
            ..Default::default()
        })),
    }
    .encode_to_vec()
}

fn epoch_key(f: &Fixture, rk: &[ReaderKey; 2], generation: u32, epoch: u32) -> EpochKey {
    ChainKey::at(rk[generation as usize - 1].writer_key(&f.device_id), epoch).epoch_key(
        &f.tenant,
        &f.device_id,
        generation,
    )
}

/// An entry outside the honest stream, for an invalid batch.
fn extra_entry(s: &Scenario, generation: u32, epoch: u32, seq: u32, tag: &str) -> Vec<u8> {
    let ek = epoch_key(&s.f, &s.rk, generation, epoch);
    let i = 1000 + tag.len();
    seal_entry_with(
        &ek,
        seq,
        &entry_bytes(i, 10),
        &det_arr(&format!("extra r {tag}")),
    )
    .unwrap()
}

/// `t` after `records`, continuing `t` (`None` when they start at an open).
fn t_over<B: AsRef<[u8]>>(t: Option<[u8; 128]>, records: &[B]) -> [u8; 128] {
    let mut t = t;
    for r in records {
        let r = rh(r.as_ref()).unwrap();
        t = Some(t.map_or(r, |prev| t_next(&prev, &r)));
    }
    t.expect("at least one record")
}

fn scenario() -> Scenario {
    let f = fixture();
    let rk = [f.root.reader_key(1).unwrap(), f.root.reader_key(2).unwrap()];
    use proto::GenerationStatus::{Active, Retired};
    let d1 = directory(
        &f,
        1,
        directory_body(
            &f,
            &[(1, Active)],
            vec![device_entry(&f.device, None)],
            WALL - 1000,
            None,
        ),
    );
    let d2 = directory(
        &f,
        2,
        directory_body(
            &f,
            &[(1, Retired), (2, Active)],
            vec![
                device_entry(&f.device, None),
                device_entry(
                    &f.other_device,
                    Some(proto::device::RevokedAt::NoValidSeal(true)),
                ),
            ],
            WALL + 50_000,
            Some(h2(&d1.body)),
        ),
    );
    let (p1, p2) = (pin(&d1), pin(&d2));

    let mut records: Vec<Vec<u8>> = Vec::new();
    let mut entries = Vec::new();
    let mut add_entry = |records: &mut Vec<Vec<u8>>, generation: u32, epoch: u32, len: usize| {
        let n_entry = entries.len();
        let seq = records
            .iter()
            .rev()
            .take_while(|r| {
                let h = Header::parse(r).unwrap();
                (h.generation, h.epoch) == (generation, epoch)
            })
            .count() as u32;
        let ek = epoch_key(&f, &rk, generation, epoch);
        let plain = entry_bytes(n_entry, len);
        let r: [u8; 32] = det_arr(&format!("entry r {n_entry}"));
        let rec = seal_entry_with(&ek, seq, &plain, &r).unwrap();
        let h = Header::parse(&rec).unwrap();
        let mut h0 = h;
        h0.salt = [0; 32];
        let p = frame(&plain).unwrap();
        assert_eq!(derive_salt(&ek.key, &r, &h0.to_bytes(), &p), h.salt);
        let keys = record_keys(&ek.key, &h.salt);
        assert_eq!(open_entry(&ek, &rec).unwrap(), plain);
        entries.push(json!({
            "index": records.len(), "epoch_key": hx(ek.key.as_bytes()), "r": hx(r),
            "entry": hx(&plain), "padded": hx(&p), "salt": hx(h.salt), "keys": hx(keys.0),
        }));
        records.push(rec);
    };
    let t_here = |records: &[Vec<u8>]| -> [u8; 128] {
        let start = records
            .iter()
            .rposition(|r| Header::parse(r).unwrap().kind == Kind::Open)
            .unwrap();
        let refs: Vec<&[u8]> = records[start..].iter().map(|r| r.as_slice()).collect();
        t_over(None, &refs)
    };

    // Generation 1, epoch 0: open, two entries, a mark, an entry, a final seal.
    let u0 = genesis(&f.tenant, &f.device_id);
    records.push(open_record(
        &f,
        header(&f, Kind::Open, 1, 0, 0),
        &u0,
        p1,
        WALL,
    ));
    add_entry(&mut records, 1, 0, 40);
    add_entry(&mut records, 1, 0, 600);
    let tp = t_here(&records);
    records.push(checkpoint_record(
        &f,
        header(&f, Kind::Mark, 1, 0, 3),
        &tp,
        &u0,
        false,
        p1,
        WALL + 10,
    ));
    add_entry(&mut records, 1, 0, 5000);
    let tp = t_here(&records);
    records.push(checkpoint_record(
        &f,
        header(&f, Kind::Seal, 1, 0, 5),
        &tp,
        &u0,
        true,
        p1,
        WALL + 20,
    ));
    let u1 = u_next(&u0, &rh(&records[5]).unwrap());
    // Generation 1, epoch 1: open, an entry, a final seal (closing the
    // generation, as a writer does); its checkpoint pins version 2.
    records.push(open_record(
        &f,
        header(&f, Kind::Open, 1, 1, 0),
        &u1,
        p1,
        WALL + 30,
    ));
    add_entry(&mut records, 1, 1, 10);
    let tp = t_here(&records);
    records.push(checkpoint_record(
        &f,
        header(&f, Kind::Seal, 1, 1, 2),
        &tp,
        &u1,
        true,
        p2,
        WALL + 60_000,
    ));
    let u2 = u_next(&u1, &rh(&records[8]).unwrap());
    // Generation 2, epoch 0 in one batch: open, an entry, a seal in the
    // middle of the batch, an entry, a final mark.
    records.push(open_record(
        &f,
        header(&f, Kind::Open, 2, 0, 0),
        &u2,
        p2,
        WALL + 70_000,
    ));
    add_entry(&mut records, 2, 0, 2000);
    let tp = t_here(&records);
    records.push(checkpoint_record(
        &f,
        header(&f, Kind::Seal, 2, 0, 2),
        &tp,
        &u2,
        false,
        p2,
        WALL + 70_010,
    ));
    add_entry(&mut records, 2, 0, 100);
    let tp = t_here(&records);
    records.push(checkpoint_record(
        &f,
        header(&f, Kind::Mark, 2, 0, 4),
        &tp,
        &u2,
        true,
        p2,
        WALL + 70_020,
    ));

    Scenario {
        f,
        rk,
        directories: vec![d1, d2],
        records,
        batches: vec![(0, 4), (4, 6), (6, 9), (9, 14)],
        entries,
    }
}

type Redacted<'a> = &'a dyn Fn(&crate::record::Position, &[u8; 128]) -> bool;

fn judge<'a>(
    f: &Fixture,
    keys: KeySet,
    signatures: SignatureCheck,
    generation_listed: &'a dyn Fn(u32) -> bool,
    pin_known: &'a dyn Fn(&Pin) -> bool,
    redacted: Redacted<'a>,
) -> Rules<'a> {
    Rules {
        tenant: f.tenant,
        device: f.device_id,
        keys,
        signatures,
        generation_listed,
        pin_known,
        redacted,
        revoked: None,
    }
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Open => "open",
        Kind::Entry => "entry",
        Kind::Mark => "mark",
        Kind::Seal => "seal",
    }
}

fn head_json(h: &Head) -> Value {
    json!({
        "position": [h.pos.generation, h.pos.epoch, h.pos.seq], "t": hx(h.t), "u_prev": hx(h.u_prev),
        "final": h.is_final, "sealed": h.sealed, "epoch_bytes": h.epoch_bytes,
    })
}

/// The records of a batch vector: `record`, `tombstone`, or `record_zeros`
/// (a header followed by zero bytes up to `len`, for batches too large to
/// write out).
fn batch_bytes(items: &[Value]) -> Vec<(bool, Vec<u8>)> {
    items
        .iter()
        .map(|v| {
            if let Some(r) = v.get("record") {
                (false, hex_decode(r.as_str().unwrap()).unwrap())
            } else if let Some(t) = v.get("tombstone") {
                (true, hex_decode(t.as_str().unwrap()).unwrap())
            } else {
                let z = &v["record_zeros"];
                let mut b = hex_decode(z["header"].as_str().unwrap()).unwrap();
                b.resize(z["len"].as_u64().unwrap() as usize, 0);
                (false, b)
            }
        })
        .collect()
}

fn apply_items(
    head: Option<&Head>,
    items: &[Value],
    rules: &Rules,
) -> Result<crate::stream::Outcome, Error> {
    let bytes = batch_bytes(items);
    let tombs: Vec<Tombstone> = bytes
        .iter()
        .filter(|(t, _)| *t)
        .map(|(_, b)| Tombstone::from_parts(&b[..84], &b[84..]).unwrap())
        .collect();
    let mut ti = tombs.iter();
    let batch: Vec<Stored> = bytes
        .iter()
        .map(|(t, b)| {
            if *t {
                Stored::Tombstone(ti.next().unwrap())
            } else {
                Stored::Record(b)
            }
        })
        .collect();
    apply_batch(head, &batch, rules)
}

fn enc(v: &[&Vec<u8>]) -> Vec<Value> {
    v.iter().map(|r| json!({"record": hx(r)})).collect()
}

/// One field of a message, encoded on its own (each `Checkpoint` field set
/// alone encodes to exactly that field's bytes).
fn checkpoint_fields(c: &proto::Checkpoint) -> Vec<Vec<u8>> {
    let d = proto::Checkpoint::default;
    vec![
        proto::Checkpoint {
            wall_time_ms: c.wall_time_ms,
            ..d()
        }
        .encode_to_vec(),
        proto::Checkpoint {
            directory: c.directory.clone(),
            ..d()
        }
        .encode_to_vec(),
        proto::Checkpoint {
            t_prev: c.t_prev.clone(),
            ..d()
        }
        .encode_to_vec(),
        proto::Checkpoint {
            u_prev: c.u_prev.clone(),
            ..d()
        }
        .encode_to_vec(),
        proto::Checkpoint {
            r#final: c.r#final,
            ..d()
        }
        .encode_to_vec(),
        proto::Checkpoint {
            source_as_of_ms: c.source_as_of_ms,
            ..d()
        }
        .encode_to_vec(),
        proto::Checkpoint {
            last_import: c.last_import,
            ..d()
        }
        .encode_to_vec(),
    ]
}

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

/// A length-delimited field.
fn ld(field: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = varint(field << 3 | 2);
    out.extend(varint(payload.len() as u64));
    out.extend_from_slice(payload);
    out
}

#[test]
fn scenario_vectors() {
    let s = scenario();
    let f = &s.f;
    let oa = f.oa;
    let dirs = verify_chain(&s.directories, &oa).unwrap();
    let latest = dirs.last().unwrap();
    let pins: Vec<Pin> = dirs.iter().map(|d| d.pin).collect();
    let (p1, p2) = (pins[0], pins[1]);
    let device_keys = f.device.key_set();
    let r = &s.records;
    use proto::GenerationStatus::{Active, Retired};

    // Redaction 1 names the entry at (1, 0, 2), and in its note a file.
    let target = &r[2];
    let note = proto::RedactionNote {
        messages: vec![],
        identities: vec![det("identity", 64).into()],
        file_hashes: vec![det("file hash", 32).into()],
    }
    .encode_to_vec();
    let note_r: [u8; 32] = det_arr("note r");
    let sealed_note = seal_note_with(&s.rk[0], &f.tenant, "1", &note, &note_r).unwrap();
    assert_eq!(
        open_note(&s.rk[0], &f.tenant, "1", &sealed_note).unwrap(),
        note
    );
    let other_tenant_id = [0xee; 16];
    let note_invalid = vec![
        (
            "2",
            f.tenant,
            "opened under another redaction statement's name",
        ),
        ("1", other_tenant_id, "opened under another tenant"),
    ];
    let mut n_invalid = Vec::new();
    for (name, tenant, reason) in note_invalid {
        assert!(open_note(&s.rk[0], &tenant, name, &sealed_note).is_err());
        n_invalid.push(json!({"name": name, "tenant": hx(tenant), "reason": reason}));
    }
    let redaction_body = proto::Redaction {
        targets: vec![proto::RedactionTarget {
            device: f.device_id.to_vec().into(),
            r#gen: 1,
            epoch: 0,
            seq: 2,
            body_hash: h2(&target[84..]).to_vec().into(),
        }],
        blob_ids: vec![],
        wall_time_ms: WALL + 80_000,
        note_gen: 1,
        sealed_note: sealed_note.clone().into(),
    }
    .encode_to_vec();
    let redaction = sign_statement(
        &f.owner,
        &f.tenant,
        "redaction",
        "1",
        1,
        redaction_body,
        true,
    )
    .unwrap();
    verify_statement(&redaction, &f.owner.key_set(), &f.tenant, false).unwrap();
    let redacted_pos = crate::record::Position {
        generation: 1,
        epoch: 0,
        seq: 2,
    };
    let redacted_hash = h2(&target[84..]);
    let tombstone = Tombstone::of(target).unwrap();
    assert_eq!(tombstone.rh(), rh(target).unwrap());

    let known = |p: &Pin| pins.contains(p);
    let listed = |g: u32| latest.lists_generation(g);
    let named =
        move |p: &crate::record::Position, h: &[u8; 128]| *p == redacted_pos && *h == redacted_hash;
    let nothing = |_: &crate::record::Position, _: &[u8; 128]| false;
    let reader = judge(
        f,
        device_keys,
        SignatureCheck::Full,
        &listed,
        &known,
        &named,
    );
    let vault = judge(
        f,
        device_keys,
        SignatureCheck::Ed25519Only,
        &listed,
        &known,
        &nothing,
    );

    // The honest stream verifies batch by batch under both judges; only the
    // reader, which checks all three signatures, calls a seal's records
    // class full.
    let mut heads = Vec::new();
    let mut head: Option<Head> = None;
    let mut vhead: Option<Head> = None;
    for (a, b) in &s.batches {
        let batch: Vec<Stored> = r[*a..*b].iter().map(|r| Stored::Record(r)).collect();
        let out = apply_batch(head.as_ref(), &batch, &reader).unwrap();
        let vout = apply_batch(vhead.as_ref(), &batch, &vault).unwrap();
        assert_eq!(
            (out.head.pos, out.head.t, out.head.epoch_bytes),
            (vout.head.pos, vout.head.t, vout.head.epoch_bytes)
        );
        assert!(!vout.head.sealed && vout.head.newest_seal_wall_ms.is_none());
        assert_eq!(out.head.signatures, SignatureCheck::Full);
        heads.push(head_json(&out.head));
        head = Some(out.head);
        vhead = Some(vout.head);
    }
    // Served with the redacted entry as its tombstone, batch 0 still verifies.
    let mut served: Vec<Stored> = r[0..4].iter().map(|r| Stored::Record(r)).collect();
    served[2] = Stored::Tombstone(&tombstone);
    let with_tombstone = apply_batch(None, &served, &reader).unwrap();
    assert!(with_tombstone.records[2].redacted);

    let after = |k: usize, judge: &Rules| -> Option<Head> {
        let mut h: Option<Head> = None;
        for (a, b) in &s.batches[..k] {
            let batch: Vec<Stored> = r[*a..*b].iter().map(|r| Stored::Record(r)).collect();
            h = Some(apply_batch(h.as_ref(), &batch, judge).unwrap().head);
        }
        h
    };
    let t_at = |i: usize| -> [u8; 128] {
        let start = r[..=i]
            .iter()
            .rposition(|x| Header::parse(x).unwrap().seq == 0)
            .unwrap();
        let refs: Vec<&[u8]> = r[start..=i].iter().map(|x| x.as_slice()).collect();
        t_over(None, &refs)
    };
    let u0 = genesis(&f.tenant, &f.device_id);
    let u1 = u_next(&u0, &rh(&r[5]).unwrap());
    let u2 = u_next(&u1, &rh(&r[8]).unwrap());
    let u3 = u_next(&u2, &rh(&r[13]).unwrap());
    let mark = |g: u32, e: u32, seq: u32, t: &[u8; 128], u: &[u8; 128], fin: bool, p: Pin| {
        checkpoint_record(
            f,
            header(f, Kind::Mark, g, e, seq),
            t,
            u,
            fin,
            p,
            WALL + 100 + i64::from(seq),
        )
    };
    let open = |g: u32, e: u32, u: &[u8; 128], p: Pin| {
        open_record(f, header(f, Kind::Open, g, e, 0), u, p, WALL + 90)
    };
    // An open with a fresh mark after it, chained correctly.
    let open_and_mark = |g: u32, e: u32, u: &[u8; 128], p: Pin| -> Vec<Value> {
        let o = open(g, e, u, p);
        let m = mark(g, e, 1, &rh(&o).unwrap(), u, false, p);
        enc(&[&o, &m])
    };
    let flip = |b: &[u8], i: usize| {
        let mut b = b.to_vec();
        b[i] ^= 1;
        b
    };
    let with_bytes = |b: &[u8], at: usize, v: &[u8]| {
        let mut b = b.to_vec();
        b[at..at + v.len()].copy_from_slice(v);
        b
    };
    // Batch 0 with its open and records 1 and 2 replaced and the mark chained
    // over them.
    let batch0_with = |o: &Vec<u8>, e1: &Vec<u8>, e2: &Value| -> Vec<Value> {
        let e2b = &batch_bytes(std::slice::from_ref(e2))[0];
        let e2_rh = if e2b.0 {
            Tombstone::from_parts(&e2b.1[..84], &e2b.1[84..])
                .unwrap()
                .rh()
        } else {
            rh(&e2b.1).unwrap()
        };
        let t = t_next(&t_over(None, &[o, e1]), &e2_rh);
        let m = mark(1, 0, 3, &t, &u0, false, p1);
        vec![
            json!({"record": hx(o)}),
            json!({"record": hx(e1)}),
            e2.clone(),
            json!({"record": hx(&m)}),
        ]
    };
    let unknown_pin = Pin {
        version: 7,
        body_hash: [7; 128],
    };
    let sig_start = |rec: &[u8]| rec.len() - crate::sig::TRIPLE_LEN;

    // Records the invalid batches share.
    let other_device_id = f.other_device.key_set().device_id();
    let e1_other_device = with_bytes(&r[1], 24, &other_device_id);
    let e1_other_tenant = with_bytes(&r[1], 8, &other_tenant_id);
    let e5 = extra_entry(&s, 1, 0, 5, "gap");
    let e6 = extra_entry(&s, 1, 0, 6, "after final");
    let m7 = mark(
        1,
        0,
        7,
        &t_next(&t_at(5), &rh(&e6).unwrap()),
        &u0,
        false,
        p1,
    );
    let e_other_epoch = extra_entry(&s, 1, 1, 4, "other epoch");
    let open_bad_sig = flip(&r[0], r[0].len() - 10);
    let open_no_pin = build_clear(
        &header(f, Kind::Open, 1, 0, 0),
        &open_msg(&u0, None, WALL).encode_to_vec(),
        &f.device,
        true,
    )
    .unwrap();
    let mid_mark = mark(1, 0, 3, &t_at(2), &u0, false, unknown_pin);
    let tombstone_other_hash = {
        let mut b = r[2][..84].to_vec();
        b.extend_from_slice(&[0x22; 128]);
        b
    };

    // Clear messages that are not canonical protobuf, each in a mark (or an
    // open) that is otherwise the honest one, signed by the device.
    let honest_mark = checkpoint_msg(&t_at(2), &u0, false, p1, WALL + 10);
    let fields = checkpoint_fields(&honest_mark);
    let wall_field = &fields[0];
    let rest = |skip: usize| -> Vec<u8> {
        fields
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != skip)
            .flat_map(|(_, b)| b.clone())
            .collect()
    };
    let canonical = fields.concat();
    assert_eq!(canonical, honest_mark.encode_to_vec());
    let wall = honest_mark.wall_time_ms as u64;
    let mut ten_bytes = vec![0x08];
    for i in 0..9 {
        ten_bytes.push(((wall >> (7 * i)) & 0x7f) as u8 | 0x80);
    }
    ten_bytes.push(0x7f);
    let mut padded_wall = vec![0x08];
    let mut wv = varint(wall);
    *wv.last_mut().unwrap() |= 0x80;
    wv.push(0);
    padded_wall.extend(wv);
    let mut long_len_t = vec![0x1a, 0x80, 0x81, 0x00];
    long_len_t.extend_from_slice(&honest_mark.t_prev);
    let insert_final = |v: u8| -> Vec<u8> {
        [
            &fields[..4].concat()[..],
            &[0x28, v][..],
            &fields[5..].concat()[..],
        ]
        .concat()
    };
    let noncanonical_marks: Vec<(Vec<u8>, &str)> = vec![
        (
            [&canonical[..], &[0xa3, 0x01, 0xa4, 0x01][..]].concat(),
            "a checkpoint field sent as a group",
        ),
        (
            [&ten_bytes[..], &rest(0)[..]].concat(),
            "a 10-byte varint whose last byte is above 1",
        ),
        (
            [&fields[..6].concat()[..], &ld(7, &[1])[..]].concat(),
            "a varint field sent length-delimited",
        ),
        (
            [
                &canonical[..],
                &varint(((1u64 << 29) + 5) << 3)[..],
                &[1u8][..],
            ]
            .concat(),
            "field number 2^29 + 5",
        ),
        (
            [&fields[1][..], &fields[0][..], &fields[2..].concat()[..]].concat(),
            "fields out of order",
        ),
        (
            [&wall_field[..], &canonical[..]].concat(),
            "a field sent twice",
        ),
        (
            [&padded_wall[..], &rest(0)[..]].concat(),
            "a varint longer than its shortest form",
        ),
        (
            [
                &fields[..2].concat()[..],
                &long_len_t[..],
                &fields[3..].concat()[..],
            ]
            .concat(),
            "a length longer than its shortest form",
        ),
        (insert_final(0), "a field with its default value encoded"),
        (insert_final(2), "a bool encoded as 2"),
        (
            [&canonical[..], &[0xa0, 0x01, 0x01][..]].concat(),
            "an unknown field",
        ),
    ];
    let mut proto_cases: Vec<(usize, Vec<Value>, bool, String)> = Vec::new();
    for (msg, reason) in noncanonical_marks {
        assert_ne!(msg, canonical, "{reason}");
        let m = build_clear(&header(f, Kind::Mark, 1, 0, 3), &msg, &f.device, true).unwrap();
        proto_cases.push((
            0,
            enc(&[&r[0], &r[1], &r[2], &m]),
            true,
            format!("checkpoint is not canonical protobuf: {reason}"),
        ));
    }
    {
        let mut msg = proto::Open {
            software: "AB".into(),
            ..open_msg(&u0, Some(p1), WALL)
        }
        .encode_to_vec();
        let at = msg.windows(4).position(|w| w == b"\x12\x02AB").unwrap();
        msg[at + 2..at + 4].copy_from_slice(&[0xff, 0xfe]);
        let o = build_clear(&header(f, Kind::Open, 1, 0, 0), &msg, &f.device, true).unwrap();
        let m = mark(1, 0, 1, &rh(&o).unwrap(), &u0, false, p1);
        proto_cases.push((
            0,
            enc(&[&o, &m]),
            true,
            "open is not canonical protobuf: a string that is not UTF-8".into(),
        ));
    }

    // Zero-filled entries of the largest padded length push an epoch over
    // its record bytes.
    let big = {
        let mut items = vec![json!({"record": hx(&r[0])})];
        let mut t = rh(&r[0]).unwrap();
        let len = 84 + crate::pad::MAX_PADDED + 32;
        for seq in 1..=4u32 {
            let hb = header(f, Kind::Entry, 1, 0, seq).to_bytes();
            let mut rec = hb.to_vec();
            rec.resize(len, 0);
            t = t_next(&t, &rh(&rec).unwrap());
            items.push(json!({"record_zeros": {"header": hx(hb), "len": len}}));
        }
        items.push(json!({"record": hx(mark(1, 0, 5, &t, &u0, false, p1))}));
        items
    };

    // Invalid batches: (batches applied before, records, vault refuses,
    // reason). Each is valid but for the one rule its reason names.
    let mut cases: Vec<(usize, Vec<Value>, bool, String)> = vec![
        (
            2,
            {
                // The open names u0; its mark carries the epoch's right u.
                let o = open(1, 1, &u0, p1);
                enc(&[&o, &mark(1, 1, 1, &rh(&o).unwrap(), &u1, false, p1)])
            },
            true,
            "open u_prev is not the u after the preceding epoch".into(),
        ),
        (
            0,
            enc(&[
                &r[0],
                &r[1],
                &r[2],
                &mark(1, 0, 3, &t_at(2), &u1, false, p1),
            ]),
            true,
            "checkpoint u_prev is not the epoch's".into(),
        ),
        (
            0,
            batch0_with(&open_bad_sig, &r[1], &json!({"record": hx(&r[2])})),
            true,
            "open's Ed25519 signature altered".into(),
        ),
        (
            0,
            enc(&[&r[0], &r[1], &r[2], &flip(&r[3], r[3].len() - 10)]),
            true,
            "mark's Ed25519 signature altered".into(),
        ),
        (
            1,
            enc(&[&r[4], &flip(&r[5], sig_start(&r[5]) + 10)]),
            true,
            "Ed25519 part of the seal's triple signature altered".into(),
        ),
        (
            1,
            enc(&[&r[4], &flip(&r[5], sig_start(&r[5]) + 64 + 100)]),
            false,
            "SLH-DSA-SHA2 part of the seal's triple signature altered".into(),
        ),
        (
            1,
            enc(&[&r[4], &flip(&r[5], r[5].len() - 100)]),
            false,
            "SLH-DSA-SHAKE part of the seal's triple signature altered".into(),
        ),
        (
            0,
            batch0_with(&r[0], &e1_other_device, &json!({"record": hx(&r[2])})),
            true,
            "record names another device".into(),
        ),
        (
            0,
            batch0_with(&r[0], &e1_other_tenant, &json!({"record": hx(&r[2])})),
            true,
            "record names another tenant".into(),
        ),
        (
            1,
            enc(&[
                &r[4],
                &checkpoint_record(
                    f,
                    header(f, Kind::Mark, 1, 1, 5),
                    &t_next(&t_at(3), &rh(&r[4]).unwrap()),
                    &u0,
                    false,
                    p1,
                    WALL + 105,
                ),
            ]),
            true,
            "a batch is one (gen, epoch)".into(),
        ),
        (
            1,
            enc(&[
                &r[4],
                &mark(
                    1,
                    0,
                    6,
                    &t_next(&t_at(3), &rh(&r[4]).unwrap()),
                    &u0,
                    false,
                    p1,
                ),
            ]),
            true,
            "sequence numbers inside a batch are contiguous".into(),
        ),
        (
            1,
            enc(&[
                &e5,
                &mark(
                    1,
                    0,
                    6,
                    &t_next(&t_at(3), &rh(&e5).unwrap()),
                    &u0,
                    false,
                    p1,
                ),
            ]),
            true,
            "gap: seq 5 after the head at seq 3".into(),
        ),
        (
            1,
            enc(&[&r[4], &r[5], &e6, &m7]),
            true,
            "a record follows a final checkpoint".into(),
        ),
        (
            2,
            enc(&[&e6, &m7]),
            true,
            "a batch continues an epoch that ended in a final checkpoint".into(),
        ),
        (
            1,
            enc(&[
                &e_other_epoch,
                &checkpoint_record(
                    f,
                    header(f, Kind::Mark, 1, 1, 5),
                    &t_next(&t_at(3), &rh(&e_other_epoch).unwrap()),
                    &u0,
                    false,
                    p1,
                    WALL + 105,
                ),
            ]),
            true,
            "a batch continues another epoch's sequence".into(),
        ),
        (
            3,
            enc(&[&checkpoint_record(
                f,
                header(f, Kind::Mark, 2, 0, 1),
                &t_at(8),
                &u1,
                false,
                p2,
                WALL + 70_000,
            )]),
            true,
            "a later generation starts with an open".into(),
        ),
        (
            2,
            open_and_mark(1, 2, &u1, p1),
            true,
            "epoch boundary: epoch 2 after epoch 0".into(),
        ),
        (
            0,
            open_and_mark(1, 1, &u0, p1),
            true,
            "a device's first epoch is epoch 0".into(),
        ),
        (
            0,
            open_and_mark(3, 0, &u0, p1),
            true,
            "a device's first epoch is in a listed generation".into(),
        ),
        (
            4,
            open_and_mark(3, 0, &u3, p2),
            true,
            "generation 3 is not listed".into(),
        ),
        (
            3,
            open_and_mark(2, 1, &u2, p2),
            true,
            "a later generation starts at epoch 0".into(),
        ),
        (
            1,
            open_and_mark(1, 1, &u_next(&u0, &rh(&r[3]).unwrap()), p1),
            true,
            "the preceding epoch has no final checkpoint".into(),
        ),
        (
            0,
            enc(&[
                &r[0],
                &r[1],
                &r[2],
                &mark(1, 0, 3, &[0; 128], &u0, false, p1),
            ]),
            true,
            "checkpoint t_prev does not match the chain".into(),
        ),
        (
            0,
            vec![
                json!({"record": hx(&r[0])}),
                json!({"tombstone": hx(Tombstone::of(&r[1]).unwrap().to_bytes())}),
                json!({"record": hx(&r[2])}),
                json!({"record": hx(&r[3])}),
            ],
            true,
            "tombstone at a position no redaction names".into(),
        ),
        (
            0,
            batch0_with(
                &r[0],
                &r[1],
                &json!({"tombstone": hx(&tombstone_other_hash)}),
            ),
            true,
            "tombstone at a named position with another body hash".into(),
        ),
        (
            0,
            enc(&[&r[0], &r[1], &r[2]]),
            true,
            "batch does not end in a mark or seal".into(),
        ),
        (
            0,
            enc(&[
                &r[0],
                &r[1],
                &r[2],
                &mid_mark,
                &r[4],
                &mark(
                    1,
                    0,
                    5,
                    &t_over(None, &[&r[0], &r[1], &r[2], &mid_mark, &r[4]]),
                    &u0,
                    false,
                    p1,
                ),
            ]),
            true,
            "a checkpoint inside the batch pins a directory the judge does not hold".into(),
        ),
        (
            0,
            enc(&[
                &r[0],
                &r[1],
                &r[2],
                &mark(1, 0, 3, &t_at(2), &u0, false, unknown_pin),
            ]),
            true,
            "the closing checkpoint pins a directory the judge does not hold".into(),
        ),
        (
            0,
            enc(&[
                &open_no_pin,
                &mark(1, 0, 1, &rh(&open_no_pin).unwrap(), &u0, false, p1),
            ]),
            true,
            "open without a directory pin".into(),
        ),
        (0, big, true, "epoch above 64 MiB of record bytes".into()),
    ];
    cases.extend(proto_cases);
    let mut invalid = Vec::new();
    for (k, recs, vault_refuses, reason) in &cases {
        assert!(
            apply_items(after(*k, &reader).as_ref(), recs, &reader).is_err(),
            "reader accepted: {reason}"
        );
        let v = apply_items(after(*k, &vault).as_ref(), recs, &vault);
        assert_eq!(v.is_err(), *vault_refuses, "vault: {reason}: {v:?}");
        invalid.push(json!({"after_batches": k, "batch": recs, "vault_refuses": vault_refuses, "reader_refuses": true, "reason": reason}));
    }

    // Valid batches outside the honest stream: a generation change after a
    // final mark, which writers avoid (they seal) and judges accept.
    let final_mark = mark(
        1,
        0,
        5,
        &t_next(&t_at(3), &rh(&r[4]).unwrap()),
        &u0,
        true,
        p1,
    );
    let u_fm = u_next(&u0, &rh(&final_mark).unwrap());
    let valid_cases: Vec<(usize, Vec<Vec<Value>>, &str)> = vec![(
        1,
        vec![enc(&[&r[4], &final_mark]), open_and_mark(2, 0, &u_fm, p2)],
        "a generation change after a final mark",
    )];
    let mut valid = Vec::new();
    for (k, batches, reason) in &valid_cases {
        for judge in [&reader, &vault] {
            let mut h = after(*k, judge);
            for b in batches {
                h = Some(apply_items(h.as_ref(), b, judge).unwrap().head);
            }
        }
        valid.push(json!({"after_batches": k, "batches": batches, "reason": reason}));
    }

    // Revocation: a third directory revokes the device with its last valid
    // seal at (2, 0, 2), in the middle of the last batch; the stream counts up
    // to there.
    let cut = &r[11];
    let d3_body = |revoked: proto::device::RevokedAt| {
        directory_body(
            f,
            &[(1, Retired), (2, Active)],
            vec![
                device_entry(&f.device, Some(revoked)),
                device_entry(
                    &f.other_device,
                    Some(proto::device::RevokedAt::NoValidSeal(true)),
                ),
            ],
            WALL + 90_000,
            Some(h2(&s.directories[1].body)),
        )
    };
    let seal_ref = |g: u32, e: u32, seq: u32, rh: [u8; 128]| {
        proto::device::RevokedAt::LastValidSeal(proto::RecordRef {
            r#gen: g,
            epoch: e,
            seq,
            record_hash: rh.to_vec().into(),
        })
    };
    let d3 = directory(f, 3, d3_body(seal_ref(2, 0, 2, rh(cut).unwrap())));
    let mut all_dirs = s.directories.clone();
    all_dirs.push(d3.clone());
    let revoked_judge = |d: &proto::Statement| {
        let chain = [
            s.directories[0].clone(),
            s.directories[1].clone(),
            d.clone(),
        ];
        let v = verify_chain(&chain, &oa).unwrap();
        v[2].device(&f.device_id).unwrap().revoked.unwrap()
    };
    // Applies the honest batches under a revocation: the index of the first
    // refused batch, and the head after the accepted ones.
    let under = |rev: crate::directory::Revocation| -> (Option<usize>, Option<Head>, bool) {
        let mut rules = judge(
            f,
            device_keys,
            SignatureCheck::Full,
            &listed,
            &known,
            &named,
        );
        rules.revoked = Some(rev);
        let mut h: Option<Head> = None;
        let mut cut = false;
        for (i, (a, b)) in s.batches.iter().enumerate() {
            let batch: Vec<Stored> = r[*a..*b].iter().map(|r| Stored::Record(r)).collect();
            match apply_batch(h.as_ref(), &batch, &rules) {
                Ok(o) => {
                    cut |= o.cut_at_revocation;
                    h = Some(o.head);
                }
                Err(_) => return (Some(i), h, cut),
            }
        }
        (None, h, cut)
    };
    let rev = revoked_judge(&d3);
    let (refused, h, was_cut) = under(rev);
    assert_eq!(refused, None);
    assert!(was_cut);
    let h = h.unwrap();
    assert_eq!(
        [h.pos.generation, h.pos.epoch, h.pos.seq],
        [2, 0, 2],
        "the head stops at the cut"
    );
    assert!(crate::stream::reaches_revocation(Some(&h), &rev));
    let revocations_invalid = vec![
        (
            seal_ref(2, 0, 2, [0x11; 128]),
            3,
            "the revocation names the seal's position with another rh",
        ),
        (
            seal_ref(1, 0, 3, rh(&r[3]).unwrap()),
            0,
            "the revocation names a mark",
        ),
        (
            proto::device::RevokedAt::NoValidSeal(true),
            0,
            "revoked with no valid seal",
        ),
    ];
    let mut rev_invalid = Vec::new();
    for (revoked, at, reason) in revocations_invalid {
        let d = directory(f, 3, d3_body(revoked));
        let (refused, _, _) = under(revoked_judge(&d));
        assert_eq!(refused, Some(at), "{reason}");
        rev_invalid.push(
            // The vault refuses every batch of a revoked device.
            json!({"directory": hx(d.encode_to_vec()), "refused_batch": at, "vault_refuses": true, "reason": reason}),
        );
    }

    // Directory chains a reader must refuse, each valid but for one rule.
    let d1 = &s.directories[0];
    let d2 = &s.directories[1];
    let alter_sig = |st: &proto::Statement, i: usize| {
        let mut st = st.clone();
        let mut sig = st.signature.to_vec();
        sig[i] ^= 1;
        st.signature = sig.into();
        st
    };
    let mut other = d1.clone();
    other.tenant = other_tenant_id.to_vec().into();
    let v1 = |devices: Vec<proto::Device>| {
        directory(
            f,
            1,
            directory_body(f, &[(1, Active)], devices, WALL - 1000, None),
        )
    };
    let v1_gens = |gens: &[(u32, proto::GenerationStatus)]| {
        directory(
            f,
            1,
            directory_body(
                f,
                gens,
                vec![device_entry(&f.device, None)],
                WALL - 1000,
                None,
            ),
        )
    };
    let v2 =
        |gens: &[(u32, proto::GenerationStatus)], devices: Vec<proto::Device>, prev: [u8; 128]| {
            directory(
                f,
                2,
                directory_body(f, gens, devices, WALL + 50_000, Some(prev)),
            )
        };
    let other_revoked = || {
        device_entry(
            &f.other_device,
            Some(proto::device::RevokedAt::NoValidSeal(true)),
        )
    };
    let other_owner = ArchiveKey::from_bytes(archive_key(OTHER_ARCHIVE_KEY))
        .authority()
        .owner_signer();
    let foreign = {
        let body = proto::Directory {
            owner: Some(other_owner.key_set().to_proto()),
            ..proto::Directory::decode(d1.body.as_ref()).unwrap()
        }
        .encode_to_vec();
        sign_statement(&other_owner, &f.tenant, "directory", "main", 1, body, true).unwrap()
    };
    let wrong_id = proto::Device {
        id: other_device_id.to_vec().into(),
        ..device_entry(&f.device, None)
    };
    let role_0 = proto::Device {
        role: 0,
        ..device_entry(&f.device, None)
    };
    let role_2 = proto::Device {
        role: 2,
        ..device_entry(&f.device, None)
    };
    let revoked_without_ref = proto::Device {
        status: proto::DeviceStatus::Revoked as i32,
        ..device_entry(&f.device, None)
    };
    let active_with_ref = proto::Device {
        status: proto::DeviceStatus::Active as i32,
        ..device_entry(&f.device, Some(seal_ref(1, 0, 5, rh(&r[5]).unwrap())))
    };
    // A device with both arms of its revocation oneof, in field order: a
    // decoder that keeps the last arm sees a valid revoked device.
    let both_arms = {
        let dev = device_entry(&f.device, Some(seal_ref(1, 0, 5, rh(&r[5]).unwrap())));
        let head_part = proto::Device {
            enrolled_at_ms: 0,
            ..dev.clone()
        }
        .encode_to_vec();
        let tail_part = proto::Device {
            enrolled_at_ms: dev.enrolled_at_ms,
            ..Default::default()
        }
        .encode_to_vec();
        let device = [&head_part[..], &[0x38, 0x01][..], &tail_part[..]].concat();
        let base = proto::Directory {
            devices: vec![],
            issued_at_ms: 0,
            ..proto::Directory::decode(d1.body.as_ref()).unwrap()
        }
        .encode_to_vec();
        let issued = proto::Directory {
            issued_at_ms: WALL - 1000,
            ..Default::default()
        }
        .encode_to_vec();
        directory(f, 1, [&base[..], &ld(3, &device)[..], &issued[..]].concat())
    };
    let purge_class = sign_statement(
        &f.owner,
        &f.tenant,
        "purge",
        "main",
        1,
        d1.body.to_vec(),
        true,
    )
    .unwrap();
    let statements_invalid: Vec<(Vec<proto::Statement>, &str)> = vec![
        (
            vec![d1.clone(), alter_sig(d2, 64 + 16_224 + 5)],
            "SLH-DSA-SHAKE part of the owner's triple signature altered",
        ),
        (
            vec![d1.clone(), alter_sig(d2, 5)],
            "Ed25519 part of the owner's triple signature altered",
        ),
        (
            vec![d1.clone(), alter_sig(d2, 64 + 50)],
            "SLH-DSA-SHA2 part of the owner's triple signature altered",
        ),
        (vec![other], "statement names another tenant"),
        (
            vec![
                d1.clone(),
                directory(
                    f,
                    3,
                    directory_body(
                        f,
                        &[(1, Active)],
                        vec![device_entry(&f.device, None)],
                        WALL,
                        Some(h2(&d1.body)),
                    ),
                ),
            ],
            "version 3 after version 1",
        ),
        (
            vec![foreign],
            "owner keys that do not yield the owner anchor, signed by them",
        ),
        (
            vec![v1(vec![wrong_id])],
            "device id does not follow from its keys",
        ),
        (
            vec![v1(vec![
                device_entry(&f.device, None),
                device_entry(&f.device, None),
            ])],
            "device ids are unique",
        ),
        (
            vec![v1_gens(&[(1, Active), (2, Active)])],
            "exactly one generation is active",
        ),
        (
            vec![v1_gens(&[(0, Retired), (1, Active)])],
            "generation numbers start at 1",
        ),
        (
            vec![v1_gens(&[(1, Active), (1, Retired)])],
            "generation numbers are unique",
        ),
        (
            vec![v1(vec![role_0])],
            "device role 0: the role is IMPORTER",
        ),
        (
            vec![v1(vec![revoked_without_ref])],
            "a revoked device without its last valid seal or none",
        ),
        (
            vec![v1(vec![active_with_ref])],
            "an active device with a last valid seal",
        ),
        (
            vec![both_arms],
            "directory is not canonical protobuf: both arms of a oneof",
        ),
        (
            vec![directory(
                f,
                1,
                directory_body(
                    f,
                    &[(1, Active)],
                    vec![device_entry(&f.device, None)],
                    WALL - 1000,
                    Some([0x33; 128]),
                ),
            )],
            "version 1 carries a previous hash",
        ),
        (
            vec![
                d1.clone(),
                v2(
                    &[(1, Retired), (2, Active)],
                    vec![other_revoked()],
                    h2(&d1.body),
                ),
            ],
            "a device removed in the next version",
        ),
        (
            vec![
                d1.clone(),
                v2(
                    &[(2, Active)],
                    vec![device_entry(&f.device, None), other_revoked()],
                    h2(&d1.body),
                ),
            ],
            "a generation removed in the next version",
        ),
        (
            vec![
                d1.clone(),
                v2(
                    &[(1, Retired), (2, Active)],
                    vec![device_entry(&f.device, None), other_revoked()],
                    [0x33; 128],
                ),
            ],
            "previous hash does not match",
        ),
        (vec![purge_class], "a purge statement is not a directory"),
        (
            vec![v1(vec![role_2])],
            "device role 2: the role is IMPORTER",
        ),
    ];
    let mut st_invalid = Vec::new();
    for (chain, reason) in &statements_invalid {
        let parsed: Vec<proto::Statement> = chain
            .iter()
            .map(|c| crate::statement::parse_statement(&c.encode_to_vec()).unwrap())
            .collect();
        assert!(verify_chain(&parsed, &oa).is_err(), "{reason}");
        // The vault checks Ed25519 only, so an altered SLH-DSA part passes it.
        let vault_refuses = !reason.starts_with("SLH-DSA");
        st_invalid.push(json!({"chain": chain.iter().map(|c| hx(c.encode_to_vec())).collect::<Vec<_>>(), "vault_refuses": vault_refuses, "reason": reason}));
    }
    // A candidate below the floor, rollback and fork (§10.3).
    let fork_pin = Pin {
        version: 1,
        body_hash: [1; 128],
    };
    assert!(check_candidate(&dirs[0], 1, [pins[1]], |_| None).is_err());
    assert!(
        check_candidate(&dirs[1], 1, [fork_pin], |v| (v == 1)
            .then_some(pins[0].body_hash))
        .is_err()
    );
    assert!(
        check_candidate(&dirs[1], 1, [pins[0], pins[1]], |v| (v == 1)
            .then_some(pins[0].body_hash))
        .is_ok()
    );
    assert!(check_candidate(&dirs[0], 2, [], |_| None).is_err());

    let purge = sign_statement(
        &f.owner,
        &f.tenant,
        "purge",
        "main",
        1,
        proto::Purge {
            vault: "https://vault.example".into(),
            not_after_ms: WALL + 86_400_000,
            wall_time_ms: WALL,
            nonce: det("purge nonce", 16).into(),
        }
        .encode_to_vec(),
        true,
    )
    .unwrap();
    let claim = sign_statement(
        &f.owner,
        &f.tenant,
        "claim",
        "main",
        0,
        proto::Claim {
            vault: "https://vault.example".into(),
            oidc_issuer: "https://id.example".into(),
            oidc_subject: "subject-1".into(),
            not_after_ms: WALL + 600_000,
            nonce: det("claim nonce", 16).into(),
        }
        .encode_to_vec(),
        true,
    )
    .unwrap();
    for st in [&purge, &claim] {
        verify_statement(st, &f.owner.key_set(), &f.tenant, false).unwrap();
    }

    // Single statements a verifier must refuse under the owner's keys: a
    // signature replayed under another name, version or class, an envelope
    // rule, and an envelope that is not canonical.
    let renamed = proto::Statement {
        name: "2".into(),
        ..redaction.clone()
    };
    let reversioned = proto::Statement {
        version: 3,
        ..d2.clone()
    };
    let reclassed = proto::Statement {
        statement_class: "directory".into(),
        ..purge.clone()
    };
    let leading_zero = {
        let m = crate::statement::statement_input(&f.tenant, "redaction", "01", 1, &redaction.body);
        proto::Statement {
            name: "01".into(),
            signature: f.owner.sign_triple_deterministic(m.as_bytes()).into(),
            ..redaction.clone()
        }
    };
    let envelope_fields = |st: &proto::Statement| -> Vec<Vec<u8>> {
        let d = proto::Statement::default;
        vec![
            proto::Statement {
                tenant: st.tenant.clone(),
                ..d()
            }
            .encode_to_vec(),
            proto::Statement {
                statement_class: st.statement_class.clone(),
                ..d()
            }
            .encode_to_vec(),
            proto::Statement {
                name: st.name.clone(),
                ..d()
            }
            .encode_to_vec(),
            proto::Statement {
                version: st.version,
                ..d()
            }
            .encode_to_vec(),
            proto::Statement {
                body: st.body.clone(),
                ..d()
            }
            .encode_to_vec(),
            proto::Statement {
                signature: st.signature.clone(),
                ..d()
            }
            .encode_to_vec(),
        ]
    };
    let ef = envelope_fields(d1);
    assert_eq!(ef.concat(), d1.encode_to_vec());
    let reordered = [&ef[1][..], &ef[0][..], &ef[2..].concat()[..]].concat();
    let statements_one_invalid: Vec<(Vec<u8>, &str)> = vec![
        (
            renamed.encode_to_vec(),
            "a redaction's signature under another name",
        ),
        (
            reversioned.encode_to_vec(),
            "a directory's signature under another version",
        ),
        (
            reclassed.encode_to_vec(),
            "a purge's signature under another class",
        ),
        (
            leading_zero.encode_to_vec(),
            "a redaction name with a leading zero",
        ),
        (
            reordered,
            "statement is not canonical protobuf: fields out of order",
        ),
    ];
    let mut one_invalid = Vec::new();
    for (b, reason) in &statements_one_invalid {
        let ok = crate::statement::parse_statement(b)
            .and_then(|st| verify_statement(&st, &f.owner.key_set(), &f.tenant, false));
        assert!(ok.is_err(), "{reason}");
        one_invalid.push(json!({"statement": hx(b), "vault_refuses": true, "reason": reason}));
    }

    // Records a reader and the vault refuse when parsing them.
    let r1 = &r[1];
    let r3 = &r[3];
    let big_msg = {
        let mut b = r3[..84].to_vec();
        b.extend_from_slice(&(65_537u32).to_be_bytes());
        b.resize(84 + 4 + 65_537 + 64, 0);
        b
    };
    let records_invalid: Vec<(&str, Vec<u8>, bool, &str)> = vec![
        ("record", with_bytes(r1, 0, b"J"), true, "unknown magic"),
        ("record", with_bytes(r1, 4, &[4]), true, "unknown kind"),
        ("record", with_bytes(r1, 5, &[1]), true, "unknown suite"),
        ("record", with_bytes(r1, 7, &[1]), true, "unknown flags"),
        (
            "record",
            with_bytes(&r[0], 40, &[0; 4]),
            true,
            "generation 0",
        ),
        (
            "record",
            with_bytes(r1, 48, &4096u32.to_be_bytes()),
            true,
            "seq above 4095",
        ),
        (
            "record",
            with_bytes(r3, 60, &[1]),
            true,
            "a salt on a clear record",
        ),
        (
            "record",
            with_bytes(&r[0], 48, &1u32.to_be_bytes()),
            true,
            "an open at seq 1",
        ),
        (
            "record",
            with_bytes(r1, 48, &0u32.to_be_bytes()),
            true,
            "an entry at seq 0",
        ),
        (
            "record",
            r1[..r1.len() - 1].to_vec(),
            true,
            "an entry whose length is not a padded length",
        ),
        (
            "record",
            [&r3[..], &[0u8][..]].concat(),
            true,
            "a clear record with a trailing byte",
        ),
        ("record", big_msg, true, "a clear message above 64 KiB"),
        ("record", r1[..83].to_vec(), true, "shorter than its header"),
        (
            "tombstone",
            [&r3[..84], &h2(&r3[84..])[..]].concat(),
            true,
            "a tombstone of a clear record",
        ),
    ];
    let mut rec_invalid = Vec::new();
    for (what, b, vault_refuses, reason) in &records_invalid {
        let refused = if *what == "record" {
            Record::parse(b).is_err()
        } else {
            Tombstone::from_parts(&b[..84], &b[84..]).is_err()
        };
        assert!(refused, "{reason}");
        let mut m = serde_json::Map::new();
        m.insert((*what).into(), hx(b));
        m.insert("vault_refuses".into(), json!(vault_refuses));
        m.insert("reason".into(), json!(reason));
        rec_invalid.push(Value::Object(m));
    }

    // Entries a reader must refuse: (epoch key, record, reason).
    let ek = epoch_key(f, &s.rk, 1, 0);
    let ek_next = epoch_key(f, &s.rk, 1, 1);
    let good = &r[1];
    let seal_p = |p: &[u8], seq: u32| -> Vec<u8> {
        let mut h = header(f, Kind::Entry, 1, 0, seq);
        let h0 = h.to_bytes();
        let rr: [u8; 32] = det_arr("bad p r");
        h.salt = derive_salt(&ek.key, &rr, &h0, p);
        let hb = h.to_bytes();
        let mut out = hb.to_vec();
        out.extend_from_slice(&seal_layers(&record_keys(&ek.key, &h.salt), &hb, p));
        out
    };
    let mut nonzero_pad = frame(b"padding").unwrap();
    nonzero_pad[255] = 1;
    let mut long_prefix = frame(b"prefix").unwrap();
    long_prefix[2] = 1;
    let mut wrong_bucket = frame(b"bucket").unwrap();
    wrong_bucket.resize(1024, 0);
    let entries_invalid: Vec<(Vec<u8>, &EpochKey, &str)> = vec![
        (flip(good, 60), &ek, "salt byte flipped"),
        (flip(good, 30), &ek, "device byte flipped"),
        (flip(good, 84), &ek, "first ciphertext byte flipped"),
        (flip(good, good.len() - 1), &ek, "last tag byte flipped"),
        (good.clone(), &ek_next, "epoch key of another epoch"),
        (
            seal_p(&nonzero_pad, 1),
            &ek,
            "non-zero padding inside the ciphertext",
        ),
        (
            seal_p(&long_prefix, 1),
            &ek,
            "length prefix beyond the plaintext",
        ),
        (
            seal_p(&wrong_bucket, 1),
            &ek,
            "plaintext padded beyond its bucket",
        ),
    ];
    let mut e_invalid = Vec::new();
    for (rec, k, reason) in entries_invalid {
        assert!(open_entry(k, &rec).is_err(), "{reason}");
        e_invalid
            .push(json!({"epoch_key": hx(k.key.as_bytes()), "record": hx(&rec), "reason": reason}));
    }

    // Text forms.
    let read_key = proto::ReadKey {
        owner_anchor: oa.to_vec().into(),
        vault: "https://vault.example".into(),
        keys: s
            .rk
            .iter()
            .map(|k| proto::GenerationKey {
                generation: k.generation(),
                reader_key: k.as_bytes().to_vec().into(),
            })
            .collect(),
        floor: Some(pins[0].to_proto()),
        issued_at_ms: WALL,
    }
    .encode_to_vec();
    let signal_key: [u8; 32] = det_arr("signal backup key");
    let forms: Vec<(TextKind, Vec<u8>)> = vec![
        (TextKind::ArchiveKey, f.k.to_vec()),
        (TextKind::ReadKey, read_key.clone()),
        (TextKind::SignalBackupKey, signal_key.to_vec()),
        (TextKind::OwnerAnchor, oa.to_vec()),
    ];
    let forms_json: Vec<Value> = forms
        .iter()
        .map(|(k, p)| json!({"prefix": k.prefix(), "payload": hx(p), "text": text::encode(*k, p).unwrap()}))
        .collect();
    let anchor_text = text::encode(TextKind::OwnerAnchor, &oa).unwrap();
    let short_payload = &oa[..63];
    let short = format!(
        "inkluse-anchor-1.{}.{}",
        b64url_encode(short_payload),
        b64url_encode(&h2t::<4>(
            Label::new("text-check")
                .field(b"inkluse-anchor-1")
                .field(short_payload)
                .as_bytes()
        ))
    );
    let mut bad_check: Vec<char> = anchor_text.chars().collect();
    let last = bad_check.len() - 2;
    bad_check[last] = if bad_check[last] == 'A' { 'B' } else { 'A' };
    let text_invalid: Vec<(String, &str, &str)> = vec![
        (
            anchor_text.replacen("inkluse-anchor-1", "inkluse-archive-key-1", 1),
            "inkluse-anchor-1",
            "wrong prefix",
        ),
        (
            bad_check.iter().collect(),
            "inkluse-anchor-1",
            "wrong check",
        ),
        (short, "inkluse-anchor-1", "payload of the wrong length"),
        (
            format!("{anchor_text}="),
            "inkluse-anchor-1",
            "padding character",
        ),
        (format!("{anchor_text}.x"), "inkluse-anchor-1", "four parts"),
        (
            hex_encode(&signal_key),
            "inkluse-signal-backup-key-1",
            "a bare key is not a text form",
        ),
    ];
    let mut t_invalid = Vec::new();
    for (txt, prefix, reason) in &text_invalid {
        let kind = forms
            .iter()
            .map(|(k, _)| *k)
            .find(|k| k.prefix() == *prefix)
            .unwrap();
        assert!(text::decode(kind, txt).is_err(), "{reason}");
        t_invalid.push(json!({"text": txt, "prefix": prefix, "reason": reason}));
    }

    // The device switched to not watched in a third directory version: it
    // stays enrolled and active, and judges stop judging it (§9.3).
    let not_watched = directory(
        f,
        3,
        directory_body(
            f,
            &[(1, Retired), (2, Active)],
            vec![
                proto::Device {
                    watched: false,
                    ..device_entry(&f.device, None)
                },
                other_revoked(),
            ],
            WALL + 95_000,
            Some(h2(&s.directories[1].body)),
        ),
    );
    {
        let chain = [
            s.directories[0].clone(),
            s.directories[1].clone(),
            not_watched.clone(),
        ];
        let v = verify_chain(&chain, &oa).unwrap();
        let d = v[2].device(&f.device_id).unwrap();
        assert!(!d.watched && d.revoked.is_none());
    }
    let not_watched_json = json!({
        "statement": hx(not_watched.encode_to_vec()), "version": 3,
        "body_hash": hx(h2(&not_watched.body)), "device": hx(f.device_id), "watched": false,
    });

    // Runs and the writer rule (§6.3). The honest stream's epochs are three
    // runs; two more follow it: one that opens with a seal over the entry
    // the cancelled run before it left unsealed, and one that writes nothing
    // and closes with a mark.
    let run_wall = WALL + 80_000;
    let at = |kind: Kind, e: u32, seq: u32| header(f, kind, 2, e, seq);
    let o_a = open_record(f, at(Kind::Open, 1, 0), &u3, p2, run_wall);
    let s_a = checkpoint_record(
        f,
        at(Kind::Seal, 1, 1),
        &rh(&o_a).unwrap(),
        &u3,
        false,
        p2,
        run_wall + 10,
    );
    let e_a = seal_entry_with(
        &epoch_key(f, &s.rk, 2, 1),
        2,
        &entry_bytes(100, 50),
        &det_arr("run entry r"),
    )
    .unwrap();
    let close_a = |kind: Kind, first: &Vec<u8>| {
        checkpoint_record(
            f,
            at(kind, 1, 3),
            &t_over(None, &[&o_a, first, &e_a]),
            &u3,
            true,
            p2,
            run_wall + 20,
        )
    };
    let f_a = close_a(Kind::Seal, &s_a);
    let u4 = u_next(&u3, &rh(&f_a).unwrap());
    let o_b = open_record(f, at(Kind::Open, 2, 0), &u4, p2, run_wall + 10_000);
    let close_b = |kind: Kind| {
        checkpoint_record(
            f,
            at(kind, 2, 1),
            &rh(&o_b).unwrap(),
            &u4,
            true,
            p2,
            run_wall + 10_010,
        )
    };
    let m_b = close_b(Kind::Mark);
    let new_batches: Vec<Vec<Value>> =
        vec![enc(&[&o_a, &s_a]), enc(&[&e_a, &f_a]), enc(&[&o_b, &m_b])];
    let mut run_heads = Vec::new();
    for judge in [&reader, &vault] {
        let mut h = after(4, judge);
        for b in &new_batches {
            h = Some(apply_items(h.as_ref(), b, judge).unwrap().head);
            if std::ptr::eq(judge, &reader) {
                run_heads.push(head_json(h.as_ref().unwrap()));
            }
        }
    }
    let end_name = |e: RunEnd| match e {
        RunEnd::Finished => "finished",
        RunEnd::Cancelled => "cancelled",
    };
    let honest_runs: Vec<(Vec<&[u8]>, RunEnd)> = vec![
        (
            r[0..6].iter().map(|x| x.as_slice()).collect(),
            RunEnd::Finished,
        ),
        (
            r[6..9].iter().map(|x| x.as_slice()).collect(),
            RunEnd::Finished,
        ),
        (
            r[9..14].iter().map(|x| x.as_slice()).collect(),
            RunEnd::Cancelled,
        ),
        (vec![&o_a, &s_a, &e_a, &f_a], RunEnd::Finished),
        (vec![&o_b, &m_b], RunEnd::Finished),
    ];
    let mut unsealed = false;
    let mut runs_json = Vec::new();
    for (recs, end) in &honest_runs {
        let after_run = check_run(unsealed, false, recs, *end).unwrap();
        let h = Header::parse(recs[0]).unwrap();
        runs_json.push(json!({
            "epoch": [h.generation, h.epoch], "records": recs.iter().map(hx).collect::<Vec<_>>(),
            "end": end_name(*end), "unsealed_before": unsealed, "seal_due": false,
            "unsealed_after": after_run,
        }));
        unsealed = after_run;
    }
    assert_eq!(
        runs_json
            .iter()
            .map(|v| v["unsealed_after"] == true)
            .collect::<Vec<_>>(),
        [false, false, true, false, false]
    );
    valid.push(json!({
        "after_batches": 4, "batches": new_batches,
        "heads": run_heads,
        "reason": "two runs after the honest stream (the runs of the writer rule)",
    }));

    // Runs every judge accepts that break the writer rule: (batches applied
    // before, as honest batches and then batches of the runs above; the run;
    // whether a seal was due; how it ended; reason).
    let m_a1 = checkpoint_record(
        f,
        at(Kind::Mark, 1, 1),
        &rh(&o_a).unwrap(),
        &u3,
        false,
        p2,
        run_wall + 10,
    );
    let f_a_after_mark = close_a(Kind::Seal, &m_a1);
    let m_a_final = close_a(Kind::Mark, &s_a);
    let s_b_final = close_b(Kind::Seal);
    type InvalidRun<'a> = (usize, Vec<&'a Vec<u8>>, bool, RunEnd, &'static str);
    let runs_invalid: Vec<InvalidRun> = vec![
        (
            0,
            vec![&o_a, &s_a, &e_a, &m_a_final],
            false,
            RunEnd::Finished,
            "a run closes with a mark while an entry stands unsealed",
        ),
        (
            0,
            vec![&o_a, &m_a1, &e_a, &f_a_after_mark],
            false,
            RunEnd::Finished,
            "a run that begins while an entry stands unsealed opens with a mark",
        ),
        (
            0,
            vec![&o_a, &s_a, &e_a, &f_a],
            false,
            RunEnd::Cancelled,
            "a cancelled run closes with a seal",
        ),
        (
            2,
            vec![&o_b, &s_b_final],
            false,
            RunEnd::Finished,
            "a run closes with a seal while no entry stands unsealed",
        ),
        (
            2,
            vec![&o_b, &m_b],
            true,
            RunEnd::Finished,
            "a run closes with a mark while a seal is due",
        ),
    ];
    // The same idle run when a seal is due by the writer's interval: it
    // closes with a seal, and a cancelled one still with a mark.
    let runs_seal_due: Vec<(Vec<&Vec<u8>>, RunEnd)> = vec![
        (vec![&o_b, &s_b_final], RunEnd::Finished),
        (vec![&o_b, &m_b], RunEnd::Cancelled),
    ];
    let mut runs_seal_due_json = Vec::new();
    for (recs, end) in &runs_seal_due {
        assert_eq!(check_run(false, true, recs, *end), Ok(false));
        runs_seal_due_json.push(json!({
            "after_runs": 4, "unsealed_before": false, "seal_due": true,
            "records": recs.iter().map(hx).collect::<Vec<_>>(), "end": end_name(*end),
            "unsealed_after": false,
        }));
    }
    let mut runs_invalid_json = Vec::new();
    for (k, recs, due, end, reason) in &runs_invalid {
        let before = *k == 0;
        let err = check_run(before, *due, recs, *end).unwrap_err();
        assert_eq!(err, Error::Rule(reason), "{reason}");
        for judge in [&reader, &vault] {
            let mut h = after(4, judge);
            for b in &new_batches[..*k] {
                h = Some(apply_items(h.as_ref(), b, judge).unwrap().head);
            }
            apply_items(h.as_ref(), &enc(recs), judge).unwrap_or_else(|e| panic!("{reason}: {e}"));
        }
        runs_invalid_json.push(json!({
            "after_runs": if *k == 0 { 3 } else { 4 }, "unsealed_before": before,
            "seal_due": due, "records": recs.iter().map(hx).collect::<Vec<_>>(), "end": end_name(*end),
            "vault_refuses": false, "reader_refuses": false, "reason": reason,
        }));
    }

    // The judge rule (§6.3) at the configured thresholds.
    const HOUR: i64 = 3_600_000;
    let reference = Thresholds {
        warning_ms: 48 * HOUR,
        alarm_ms: 72 * HOUR,
        seal_warning_ms: 240 * HOUR,
        seal_alarm_ms: 336 * HOUR,
        skew_ms: 300_000,
    };
    let tight = Thresholds {
        warning_ms: 12 * HOUR,
        alarm_ms: 24 * HOUR,
        seal_warning_ms: 36 * HOUR,
        seal_alarm_ms: 48 * HOUR,
        skew_ms: 300_000,
    };
    let newest_msg = Record::parse(&r[13]).unwrap().checkpoint_msg().unwrap();
    let newest = NewestCheckpoint {
        generation: Header::parse(&r[13]).unwrap().generation,
        wall_time_ms: newest_msg.wall_time_ms,
        source_as_of_ms: newest_msg.raw.source_as_of_ms,
        last_import: proto::ImportResult::try_from(newest_msg.raw.last_import).unwrap(),
    };
    let w = newest.wall_time_ms;
    let enrolled = WALL - 86_400_000;
    let state = |newest: Option<NewestCheckpoint>| DeviceState {
        watched: true,
        revoked: false,
        enrolled_at_ms: enrolled,
        newest,
        newest_seal_ms: newest.map(|c| c.wall_time_ms),
        generation_retired_at_ms: None,
    };
    let judged = |device: Level, source: Level, failed: bool| Health::Judged {
        device,
        source,
        seal: Fresh,
        failed,
        behind_rotation: false,
    };
    use Level::{Alarm, Fresh, Warning};
    let judge_cases: Vec<(DeviceState, Thresholds, i64, Health, &str)> = vec![
        (
            state(Some(newest)),
            reference,
            w + 47 * HOUR,
            judged(Fresh, Fresh, false),
            "both clocks within the warning threshold",
        ),
        (
            state(Some(newest)),
            reference,
            w + 48 * HOUR,
            judged(Fresh, Warning, false),
            "the device clock exactly at the warning threshold is fresh",
        ),
        (
            state(Some(newest)),
            reference,
            w + 48 * HOUR + 1,
            judged(Warning, Warning, false),
            "the device clock past the warning threshold",
        ),
        (
            state(Some(newest)),
            reference,
            w + 72 * HOUR,
            judged(Warning, Alarm, false),
            "the device clock exactly at the alarm threshold is a warning",
        ),
        (
            state(Some(newest)),
            reference,
            w + 72 * HOUR + 1,
            judged(Alarm, Alarm, false),
            "the device clock past the alarm threshold",
        ),
        (
            state(Some(newest)),
            tight,
            w + 13 * HOUR,
            judged(Warning, Warning, false),
            "the thresholds come from the configuration",
        ),
        (
            state(Some(newest)),
            tight,
            w + 25 * HOUR,
            judged(Alarm, Alarm, false),
            "the thresholds come from the configuration: alarm",
        ),
        (
            DeviceState {
                watched: false,
                ..state(Some(newest))
            },
            reference,
            w + 1000 * HOUR,
            Health::NotJudged,
            "a device that is not watched is not judged",
        ),
        (
            DeviceState {
                revoked: true,
                ..state(Some(newest))
            },
            reference,
            w + 1000 * HOUR,
            Health::NotJudged,
            "a revoked device is not judged",
        ),
        (
            state(Some(newest)),
            reference,
            w - 300_001,
            Health::Unverified,
            "the newest checkpoint ahead of the judge's clock beyond the skew",
        ),
        (
            state(Some(newest)),
            reference,
            w - 300_000,
            judged(Fresh, Fresh, false),
            "the newest checkpoint ahead of the judge's clock within the skew",
        ),
        (
            state(None),
            reference,
            enrolled + 48 * HOUR + 1,
            judged(Warning, Warning, false),
            "no checkpoint: both clocks are the enrolment time",
        ),
        (
            state(Some(NewestCheckpoint {
                source_as_of_ms: 0,
                ..newest
            })),
            reference,
            enrolled + 72 * HOUR + 1,
            judged(Fresh, Alarm, false),
            "nothing imported: the source clock is the enrolment time",
        ),
        (
            state(Some(NewestCheckpoint {
                last_import: proto::ImportResult::Failed,
                ..newest
            })),
            reference,
            w + HOUR,
            judged(Fresh, Fresh, true),
            "the last import failed",
        ),
        (
            DeviceState {
                newest_seal_ms: Some(w - 192 * HOUR - 1),
                ..state(Some(newest))
            },
            reference,
            w + 48 * HOUR,
            Health::Judged {
                device: Fresh,
                source: Warning,
                seal: Warning,
                failed: false,
                behind_rotation: false,
            },
            "the seal clock past its warning threshold",
        ),
        (
            DeviceState {
                newest_seal_ms: Some(w - 336 * HOUR - 1),
                ..state(Some(newest))
            },
            reference,
            w,
            Health::Judged {
                device: Fresh,
                source: Fresh,
                seal: Alarm,
                failed: false,
                behind_rotation: false,
            },
            "fresh marks and no seal for longer than the seal alarm threshold",
        ),
        (
            DeviceState {
                newest_seal_ms: None,
                ..state(Some(newest))
            },
            reference,
            enrolled + 336 * HOUR + 1,
            Health::Judged {
                device: Alarm,
                source: Alarm,
                seal: Alarm,
                failed: false,
                behind_rotation: false,
            },
            "no seal: the seal clock is the enrolment time",
        ),
        (
            DeviceState {
                generation_retired_at_ms: Some(w - 48 * HOUR - 1),
                ..state(Some(newest))
            },
            reference,
            w + HOUR,
            Health::Judged {
                device: Fresh,
                source: Fresh,
                seal: Fresh,
                failed: false,
                behind_rotation: true,
            },
            "a checkpoint in a retired generation, written later than the warning threshold after the retirement",
        ),
        (
            DeviceState {
                generation_retired_at_ms: Some(w - 48 * HOUR),
                ..state(Some(newest))
            },
            reference,
            w + HOUR,
            judged(Fresh, Fresh, false),
            "a checkpoint in a retired generation within the warning threshold after the retirement",
        ),
        (
            DeviceState {
                generation_retired_at_ms: Some(w - 100 * HOUR),
                ..state(Some(NewestCheckpoint {
                    last_import: proto::ImportResult::Failed,
                    ..newest
                }))
            },
            reference,
            w + HOUR,
            judged(Fresh, Fresh, true),
            "the one failed seal of a writer without the new generation's key is not behind a rotation",
        ),
    ];
    let level_name = |l: Level| match l {
        Fresh => "fresh",
        Warning => "warning",
        Alarm => "alarm",
    };
    let thresholds_json = |t: &Thresholds| {
        json!({
            "warning_ms": t.warning_ms, "alarm_ms": t.alarm_ms,
            "seal_warning_ms": t.seal_warning_ms, "seal_alarm_ms": t.seal_alarm_ms,
            "skew_ms": t.skew_ms,
        })
    };
    let mut judge_json = Vec::new();
    for (d, t, now, want, reason) in &judge_cases {
        assert_eq!(health::judge(d, t, *now), *want, "{reason}");
        let health = match want {
            Health::NotJudged => json!({"verdict": "not_judged"}),
            Health::Unverified => json!({"verdict": "unverified"}),
            Health::Judged {
                device,
                source,
                seal,
                failed,
                behind_rotation,
            } => json!({
                "verdict": "judged", "device": level_name(*device), "source": level_name(*source),
                "seal": level_name(*seal), "failed": failed, "behind_rotation": behind_rotation,
            }),
        };
        judge_json.push(json!({
            "thresholds": thresholds_json(t),
            "device": {
                "watched": d.watched, "revoked": d.revoked, "enrolled_at_ms": d.enrolled_at_ms,
                "newest": d.newest.map(|c| json!({
                    "generation": c.generation, "wall_time_ms": c.wall_time_ms,
                    "source_as_of_ms": c.source_as_of_ms, "last_import": c.last_import as i32,
                })),
                "newest_seal_ms": d.newest_seal_ms,
                "generation_retired_at_ms": d.generation_retired_at_ms,
            },
            "now_ms": now, "health": health, "reason": reason,
        }));
    }

    let records_json: Vec<Value> = r
        .iter()
        .enumerate()
        .map(|(i, rec)| {
            let h = Header::parse(rec).unwrap();
            let p = Record::parse(rec).unwrap();
            assert_eq!(p.header, h);
            json!({
                "position": [h.generation, h.epoch, h.seq], "kind": kind_name(h.kind),
                "record": hx(rec), "body_hash": hx(h2(&rec[84..])), "rh": hx(rh(rec).unwrap()), "t": hx(t_at(i)),
            })
        })
        .collect();
    let us: Vec<Value> = [u0, u1, u2, u3].iter().map(hx).collect();
    freeze(
        "scenario.json",
        json!({
            "description": "One tenant: three directory versions, one device's stream over two generations in four batches, a redaction with its sealed note and tombstone, a revocation, a directory version that switches the device to not watched, purge and claim statements, the stream's epochs as runs under the writer rule with two more runs after it and the last of them again with a seal due, and the judge rule at two threshold pairs; and, each valid but for the one rule its reason names, batches, records, entries, directory chains, statements, revocations, text forms and runs a reader must refuse (spec/format.md §1, §4–§6, §8–§11). Byte strings are hex; positions are [gen, epoch, seq]. A batch item is a record, a tombstone, or record_zeros (a header followed by zero bytes up to len).",
            "owner_keys": keyset_json(&f.owner.key_set()),
            "owner_anchor": hx(oa),
            "tenant": hx(f.tenant),
            "device": {"keys": keyset_json(&device_keys), "device_id": hx(f.device_id)},
            "read_key": text::encode(TextKind::ReadKey, &read_key).unwrap(),
            "directories": all_dirs.iter().map(|d| json!({
                "statement": hx(d.encode_to_vec()), "version": d.version, "body_hash": hx(h2(&d.body)),
            })).collect::<Vec<_>>(),
            "records": records_json,
            "u": us,
            "batches": s.batches.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
            "heads": heads,
            "entries": s.entries,
            "entries_invalid": e_invalid,
            "batches_invalid": invalid,
            "batches_valid": valid,
            "records_invalid": rec_invalid,
            "redaction": {
                "statement": hx(redaction.encode_to_vec()),
                "note": hx(&note), "note_r": hx(note_r), "sealed_note": hx(&sealed_note),
                "note_invalid": n_invalid,
                "target": {"position": [1, 0, 2], "body_hash": hx(redacted_hash)},
                "tombstone": hx(tombstone.to_bytes()),
            },
            "revocation": {"directory_version": 3, "counted_batches": 4, "head": [2, 0, 2], "cut_at_revocation": true},
            "revocations_invalid": rev_invalid,
            "purge": hx(purge.encode_to_vec()),
            "claim": hx(claim.encode_to_vec()),
            "statements_invalid": st_invalid,
            "statements_one_invalid": one_invalid,
            "text_forms": forms_json,
            "text_invalid": t_invalid,
            "directory_not_watched": not_watched_json,
            "runs": runs_json,
            "runs_invalid": runs_invalid_json,
            "runs_seal_due": runs_seal_due_json,
            "judge_cases": judge_json,
        }),
    );
    let _ = (
        VerifiedDirectory::verify(&s.directories[0], &oa).unwrap(),
        Error::Unreadable,
    );
}

#[test]
fn nist() {
    use fips205::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
    use fips205::{slh_dsa_sha2_192s as sha2s, slh_dsa_shake_192s as shakes};
    let v: Value =
        serde_json::from_str(&std::fs::read_to_string(vectors_dir().join("nist.json")).unwrap())
            .unwrap();
    let b = |c: &Value, k: &str| hex_decode(c[k].as_str().unwrap()).unwrap();
    let cases = |path: &[&str]| -> Vec<Value> {
        path.iter()
            .fold(&v, |acc, k| &acc[*k])
            .as_array()
            .unwrap()
            .clone()
    };
    let hmacs = cases(&["hmac_sha3_512", "cases"]);
    assert!(hmacs.len() >= 6);
    for c in &hmacs {
        let mac = crate::primitives::hmac_sha3_512(&b(c, "key"), &b(c, "message"));
        let bits = c["mac_bits"].as_u64().unwrap() as usize;
        assert_eq!(mac[..bits / 8], b(c, "mac")[..], "tcId {}", c["tcId"]);
    }
    for c in cases(&["slh_dsa", "keygen", "cases"]) {
        let seeds: [[u8; 24]; 3] =
            ["sk_seed", "sk_prf", "pk_seed"].map(|k| b(&c, k).try_into().unwrap());
        let (pk, sk) = match c["parameter_set"].as_str().unwrap() {
            "SLH-DSA-SHA2-192s" => {
                let (p, s) = sha2s::KG::keygen_from_seed(&seeds[0], &seeds[1], &seeds[2]);
                (p.into_bytes().to_vec(), s.into_bytes().to_vec())
            }
            _ => {
                let (p, s) = shakes::KG::keygen_from_seed(&seeds[0], &seeds[1], &seeds[2]);
                (p.into_bytes().to_vec(), s.into_bytes().to_vec())
            }
        };
        assert_eq!((pk, sk), (b(&c, "pk"), b(&c, "sk")), "tcId {}", c["tcId"]);
    }
    for c in cases(&["slh_dsa", "siggen", "cases"]) {
        let (msg, ctx) = (b(&c, "message"), b(&c, "context"));
        let sig = match c["parameter_set"].as_str().unwrap() {
            "SLH-DSA-SHA2-192s" => {
                sha2s::PrivateKey::try_from_bytes(b(&c, "sk").try_into().unwrap())
                    .unwrap()
                    .try_sign(&msg, &ctx, false)
                    .unwrap()
                    .to_vec()
            }
            _ => shakes::PrivateKey::try_from_bytes(b(&c, "sk").try_into().unwrap())
                .unwrap()
                .try_sign(&msg, &ctx, false)
                .unwrap()
                .to_vec(),
        };
        assert_eq!(sig, b(&c, "signature"), "tcId {}", c["tcId"]);
    }
    for c in cases(&["slh_dsa", "sigver", "cases"]) {
        let (msg, ctx, sig) = (b(&c, "message"), b(&c, "context"), b(&c, "signature"));
        let pk: [u8; 48] = b(&c, "pk").try_into().unwrap();
        let ok = match c["parameter_set"].as_str().unwrap() {
            "SLH-DSA-SHA2-192s" => sig.as_slice().try_into().is_ok_and(|s: &[u8; 16_224]| {
                sha2s::PublicKey::try_from_bytes(pk)
                    .unwrap()
                    .verify(&msg, s, &ctx)
            }),
            _ => sig.as_slice().try_into().is_ok_and(|s: &[u8; 16_224]| {
                shakes::PublicKey::try_from_bytes(pk)
                    .unwrap()
                    .verify(&msg, s, &ctx)
            }),
        };
        assert_eq!(ok, c["valid"].as_bool().unwrap(), "tcId {}", c["tcId"]);
    }
}
