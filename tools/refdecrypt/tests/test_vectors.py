"""The reference reader against every vector in spec/vectors."""

import json
from functools import cache
from pathlib import Path
from typing import Any

import pytest

from inkluse_refdecrypt import ed25519, slhdsa
from inkluse_refdecrypt import reader as r
from inkluse_refdecrypt.crypto import (
    DERIVATION_LENGTHS,
    FormatError,
    b64url_decode,
    b64url_encode,
    frame,
    h2,
    h2t,
    hex_decode,
    hmac_sha3_512,
    kdf2,
    label,
    padded_len,
    u32,
    unframe,
)
from inkluse_refdecrypt.wire import Message, parse

VECTORS = Path(__file__).resolve().parents[3] / "spec" / "vectors"


@cache
def load(name: str) -> Any:
    """One vector file."""
    return json.loads((VECTORS / name).read_text())


def x(s: str) -> bytes:
    """Hex in a vector."""
    return hex_decode(s)


def keyset(v: dict[str, str]) -> r.KeySet:
    """A key set in a vector."""
    return r.KeySet(x(v["ed25519"]), x(v["slh_dsa_sha2_192s"]), x(v["slh_dsa_shake_192s"]))


# primitives.json


def test_hashes_and_labels() -> None:
    v = load("primitives.json")
    for c in v["h2"]:
        assert h2(x(c["input"])).hex() == c["output"]
    for c in v["h2t"]:
        assert h2t(x(c["input"]), c["n"]).hex() == c["output"]
    for c in v["label"]:
        assert label(c["name"], *map(x, c["fields"])).hex() == c["output"]


def test_derivations() -> None:
    v = load("primitives.json")
    names = set()
    for c in v["kdf2"]:
        lab = c["label"]
        out = kdf2(x(c["key"]), x(c["ikm"]), lab["name"], tuple(map(x, lab["fields"])), c["n"])
        assert out.hex() == c["output"], lab["name"]
        names.add(lab["name"])
    assert names == set(DERIVATION_LENGTHS)


def test_padding_and_frames() -> None:
    v = load("primitives.json")
    for length, padded in v["padded_len"]:
        assert padded_len(length) == padded
    for c in v["frame"]:
        assert frame(x(c["message"])).hex() == c["padded"]
        assert unframe(x(c["padded"])).hex() == c["message"]
    for c in v["unframe_invalid"]:
        with pytest.raises(FormatError):
            unframe(x(c["padded"]))


def test_text_encodings() -> None:
    v = load("primitives.json")
    for c in v["base64url"]:
        assert b64url_encode(x(c["bytes"])) == c["text"]
        assert b64url_decode(c["text"]).hex() == c["bytes"]
    for s in v["base64url_invalid"]:
        with pytest.raises(FormatError):
            b64url_decode(s)
    for s in v["hex_invalid"]:
        with pytest.raises(FormatError):
            hex_decode(s)


# nist.json


def test_nist_hmac_sha3_512() -> None:
    cases = load("nist.json")["hmac_sha3_512"]["cases"]
    assert len(cases) >= 6
    for c in cases:
        mac = hmac_sha3_512(x(c["key"]), x(c["message"]))
        assert mac[: c["mac_bits"] // 8].hex() == c["mac"], c["tcId"]


def _scheme(name: str) -> slhdsa.Hashes:
    """The parameter set a NIST case names."""
    return {"SLH-DSA-SHA2-192s": slhdsa.SHA2_192S, "SLH-DSA-SHAKE-192s": slhdsa.SHAKE_192S}[name]


def test_nist_slh_dsa_keygen() -> None:
    for c in load("nist.json")["slh_dsa"]["keygen"]["cases"][::2]:
        pk, sk = slhdsa.keygen(
            _scheme(c["parameter_set"]), x(c["sk_seed"]), x(c["sk_prf"]), x(c["pk_seed"])
        )
        assert (pk.hex(), sk.hex()) == (c["pk"], c["sk"]), c["tcId"]


def test_nist_slh_dsa_signatures() -> None:
    v = load("nist.json")["slh_dsa"]
    for c in v["siggen"]["cases"]:
        ok = slhdsa.verify(
            _scheme(c["parameter_set"]),
            x(c["pk"]),
            x(c["message"]),
            x(c["signature"]),
            x(c["context"]),
        )
        assert ok, c["tcId"]
    for c in v["sigver"]["cases"]:
        ok = slhdsa.verify(
            _scheme(c["parameter_set"]),
            x(c["pk"]),
            x(c["message"]),
            x(c["signature"]),
            x(c["context"]),
        )
        assert ok == c["valid"], (c["tcId"], c["reason"])


# ed25519.json


def test_ed25519_strictness() -> None:
    for c in load("ed25519.json")["cases"]:
        ok = ed25519.verify(x(c["public_key"]), x(c["message"]), x(c["signature"]))
        assert ok == c["valid"], c["reason"]


# keys.json


@cache
def owner_keys() -> r.KeySet:
    """The owner keys derived from the archive key of keys.json (two SLH-DSA
    key generations, the slow part of this suite)."""
    v = load("keys.json")
    return r.owner_keys(r.authority(x(v["archive_key"])))


def test_key_tree() -> None:
    v = load("keys.json")
    k = x(v["archive_key"])
    ak = r.authority(k)
    assert ak.hex() == v["authority"]
    ed, slh = r.owner_seeds(ak)
    assert ed.hex() == v["owner_ed25519_seed"]
    for scheme, parts in v["owner_slh_seeds"].items():
        assert tuple(p.hex() for p in slh[scheme]) == (
            parts["sk-seed"],
            parts["sk-prf"],
            parts["pk-seed"],
        )
    for c in v["reader_keys"]:
        assert r.reader_key(k, c["generation"]).hex() == c["rk"]
    rks = {c["generation"]: x(c["rk"]) for c in v["reader_keys"]}
    for c in v["writer_keys"]:
        assert r.writer_key(rks[c["generation"]], x(c["device"])).hex() == c["w"]
    tenant = x(v["tenant"])
    device = x(v["devices"][0]["device_id"])
    for c in v["chain"]:
        w = r.writer_key(rks[c["generation"]], device)
        ck = r.chain_key(w, c["epoch"])
        assert ck.hex() == c["c"]
        assert r.epoch_key(ck, tenant, device, c["generation"], c["epoch"]).hex() == c["ek"]
    lk = v["local_key"]
    assert r.local_key(rks[1], x(lk["install_salt"])).hex() == lk["lc"]
    for d in v["devices"]:
        assert r.device_id(keyset(d["keys"])).hex() == d["device_id"]
    g = v["genesis"]
    assert r.genesis(x(g["tenant"]), x(g["device"])).hex() == g["u"]


def test_owner_keys_and_anchor() -> None:
    v = load("keys.json")
    assert owner_keys() == keyset(v["owner_keys"])
    oa = r.owner_anchor(owner_keys())
    assert oa.hex() == v["owner_anchor"]
    assert r.tenant_id(oa).hex() == v["tenant"]
    assert r.tenant_id(oa) == h2t(label("owner", *owner_keys().fields()), 16)


# blobs.json


def test_blobs() -> None:
    v = load("blobs.json")
    for c in v["blobs"]:
        file = r.open_blob(
            x(c["secret"]),
            x(c["id"]),
            c["size"],
            c["chunk_count"],
            x(c["h"]),
            x(c["hc"]),
            x(c["blob"]),
        )
        assert file.hex() == c["file"]
        assert h2(file).hex() == c["h"]
    for c in v["invalid"]:
        with pytest.raises(FormatError):
            r.open_blob(
                x(c["secret"]),
                x(c["id"]),
                c["size"],
                c["chunk_count"],
                x(c["h"]),
                x(c["hc"]),
                x(c["blob"]),
            )
    for c in v["references_invalid"]:
        with pytest.raises(FormatError, match="2\\^40|chunk count"):
            r.open_blob(
                x(c["secret"]), x(c["id"]), c["size"], c["chunk_count"], x(c["h"]), x(c["hc"]), b""
            )


def test_two_chunk_blob_seals_to_the_same_bytes() -> None:
    c = load("blobs.json")["two_chunks"]
    assert c["file_pattern"] == "byte i is i mod 251"
    size = c["size"]
    file = bytes(i % 251 for i in range(size))
    assert h2(file).hex() == c["h"]
    n = r.chunk_count(size)
    assert n == c["chunk_count"] == 2
    m = file + bytes(padded_len(size) - size)
    sealed = [
        r.seal_chunk(
            x(c["secret"]), x(c["id"]), x(c["h"]), i, n, m[i * r.CHUNK : (i + 1) * r.CHUNK]
        )
        for i in range(n)
    ]
    assert [h2(s).hex() for s in sealed] == c["sealed_chunk_hashes"]
    blob = b"".join(sealed)
    assert len(blob) == c["blob_len"] and h2(blob).hex() == c["hc"]
    assert r.open_blob(x(c["secret"]), x(c["id"]), size, n, x(c["h"]), x(c["hc"]), blob) == file


def test_swapped_chunks_are_refused() -> None:
    c = load("blobs.json")["two_equal_chunks"]
    assert c["file_pattern"] == "byte i is i mod 251"
    size, n = c["size"], c["chunk_count"]
    file = bytes(i % 251 for i in range(size))
    assert len(file) == 2 * r.CHUNK and n == 2
    sealed = [
        r.seal_chunk(
            x(c["secret"]), x(c["id"]), x(c["h"]), i, n, file[i * r.CHUNK : (i + 1) * r.CHUNK]
        )
        for i in range(n)
    ]
    assert h2(b"".join(sealed)).hex() == c["hc"]
    swapped = sealed[1] + sealed[0]
    assert h2(swapped).hex() == c["swapped_hc"]
    with pytest.raises(FormatError):
        r.open_blob(x(c["secret"]), x(c["id"]), size, n, x(c["h"]), x(c["swapped_hc"]), swapped)


# scenario.json


@cache
def bundle() -> tuple[bytes, dict[int, bytes], r.Pin]:
    """Owner anchor, reader keys and floor from the scenario's read key."""
    m = Message(r.text_decode("inkluse-read-key-1", load("scenario.json")["read_key"]))
    keys = {}
    for g in m.repeated(3):
        gk = Message(g)
        keys[gk.uint(1)] = gk.bytes_(2)
    return m.bytes_(1), keys, r.Pin.parse(m.message(4))


@cache
def directories() -> list[r.Directory]:
    """The scenario's directory versions, verified against the read key's anchor."""
    v = load("scenario.json")
    oa = bundle()[0]
    sts = [r.Statement.parse(x(d["statement"])) for d in v["directories"]]
    return r.verify_directory_chain(sts, oa)


def test_scenario_identity_and_directories() -> None:
    v = load("scenario.json")
    oa, _, floor = bundle()
    assert oa.hex() == v["owner_anchor"]
    assert r.tenant_id(oa).hex() == v["tenant"]
    ds = directories()
    assert [d.pin.version for d in ds] == [1, 2, 3]
    assert floor == ds[0].pin
    for d, c in zip(ds, v["directories"], strict=True):
        assert d.pin.body_hash.hex() == c["body_hash"]
    assert ds[0].owner == keyset(v["owner_keys"])
    did = x(v["device"]["device_id"])
    assert ds[0].devices[did].keys == keyset(v["device"]["keys"])
    assert all(d.devices[did].watched for d in ds)
    for c in v["statements_invalid"]:
        with pytest.raises(FormatError):
            r.verify_directory_chain([r.Statement.parse(x(s)) for s in c["chain"]], oa)


def _judge(full: bool = True) -> r.Judge:
    """The reader's judge over the scenario, with the version-2 directory."""
    v = load("scenario.json")
    d2 = directories()[1]
    target = v["redaction"]["target"]
    pins = [d.pin for d in directories()]
    return r.Judge(
        tenant=x(v["tenant"]),
        device=x(v["device"]["device_id"]),
        keys=keyset(v["device"]["keys"]),
        generation_listed=lambda g: g in d2.generations,
        pin_known=lambda p: p in pins,
        redacted=lambda pos, bh: (
            list(pos) == target["position"] and bh.hex() == target["body_hash"]
        ),
        full_signatures=full,
    )


def _batches(v: Any, upto: int) -> list[list[tuple[str, bytes]]]:
    """The scenario's first `upto` batches."""
    return [
        [("record", x(rec["record"])) for rec in v["records"][a:b]] for a, b in v["batches"][:upto]
    ]


def _apply(batches: list[list[tuple[str, bytes]]], j: r.Judge) -> r.Head | None:
    """Applies batches in order."""
    head = None
    for b in batches:
        head = r.apply_batch(head, b, j)
    return head


def test_scenario_records_and_chains() -> None:
    v = load("scenario.json")
    for rec in v["records"]:
        b = x(rec["record"])
        p = r.parse_record(b)
        assert list(p.header.position) == rec["position"]
        assert p.header.kind == rec["kind"]
        assert h2(p.body).hex() == rec["body_hash"]
        assert r.rh(b).hex() == rec["rh"]
    t = b""
    for rec in v["records"]:
        rr = x(rec["rh"])
        t = rr if rec["position"][2] == 0 else r.chain_next(t, rr)
        assert t.hex() == rec["t"]
    u = [x(s) for s in v["u"]]
    assert u[0] == r.genesis(x(v["tenant"]), x(v["device"]["device_id"]))
    last: dict[tuple[int, int], Any] = {}
    for rec in v["records"]:
        last[(rec["position"][0], rec["position"][1])] = rec
    finals = list(last.values())
    assert len(finals) == len(u) - 1
    for k, f in enumerate(finals):
        assert r.epoch_chain_next(u[k], x(f["rh"])) == u[k + 1]


def test_scenario_stream_verifies() -> None:
    v = load("scenario.json")
    for full in (True, False):
        j = _judge(full)
        head = None
        for b, want in zip(_batches(v, len(v["batches"])), v["heads"], strict=True):
            head = r.apply_batch(head, b, j)
            assert list(head.position) == want["position"]
            assert head.t.hex() == want["t"] and head.u_prev.hex() == want["u_prev"]
            assert (head.final, head.sealed) == (want["final"], want["sealed"] and full)
            assert head.epoch_bytes == want["epoch_bytes"] and head.full == full


def _items(items: list[Any]) -> list[tuple[str, bytes]]:
    """A batch vector's records: record, tombstone or record_zeros."""
    out = []
    for i in items:
        if "record" in i:
            out.append(("record", x(i["record"])))
        elif "tombstone" in i:
            out.append(("tombstone", x(i["tombstone"])))
        else:
            z = i["record_zeros"]
            h = x(z["header"])
            out.append(("record", h + bytes(z["len"] - len(h))))
    return out


def test_scenario_invalid_batches() -> None:
    v = load("scenario.json")
    for c in v["batches_invalid"]:
        batch = _items(c["batch"])
        for full, refuses in ((True, c["reader_refuses"]), (False, c["vault_refuses"])):
            j = _judge(full)
            head = _apply(_batches(v, c["after_batches"]), j)
            if refuses:
                with pytest.raises(FormatError):
                    r.apply_batch(head, batch, j)
            else:
                r.apply_batch(head, batch, j)


def test_scenario_valid_batches() -> None:
    v = load("scenario.json")
    for c in v["batches_valid"]:
        for full in (True, False):
            j = _judge(full)
            head = _apply(_batches(v, c["after_batches"]), j)
            for i, b in enumerate(c["batches"]):
                head = r.apply_batch(head, _items(b), j)
                if "heads" in c:
                    want = c["heads"][i]
                    assert list(head.position) == want["position"] and head.t.hex() == want["t"]


def test_scenario_invalid_records() -> None:
    for c in load("scenario.json")["records_invalid"]:
        with pytest.raises(FormatError):
            if "record" in c:
                r.parse_record(x(c["record"]))
            else:
                r.parse_tombstone(x(c["tombstone"]))


def test_scenario_entries() -> None:
    v = load("scenario.json")
    _, rks, _ = bundle()
    tenant, device = x(v["tenant"]), x(v["device"]["device_id"])
    for c in v["entries"]:
        rec = x(v["records"][c["index"]]["record"])
        h = r.parse_header(rec)
        ek = r.epoch_key(
            r.chain_key(r.writer_key(rks[h.generation], device), h.epoch),
            tenant,
            device,
            h.generation,
            h.epoch,
        )
        assert ek.hex() == c["epoch_key"]
        assert r.open_entry(ek, rec).hex() == c["entry"]
        header0 = h.raw[:52] + bytes(32)
        assert r.seal_entry(ek, header0, x(c["padded"]), x(c["r"])) == rec
        assert h.salt.hex() == c["salt"]
        assert r.prf2(ek, "rec", h.salt).hex() == c["keys"]
    for c in v["entries_invalid"]:
        with pytest.raises(FormatError):
            r.open_entry(x(c["epoch_key"]), x(c["record"]))


def test_scenario_redaction() -> None:
    v = load("scenario.json")
    oa, rks, _ = bundle()
    red = v["redaction"]
    st = r.Statement.parse(x(red["statement"]))
    r.verify_statement(st, directories()[0].owner, r.tenant_id(oa))
    body = Message(st.body)
    target = Message(body.repeated(1)[0])
    pos = [target.uint(2), target.uint(3), target.uint(4)]
    assert pos == red["target"]["position"]
    assert target.bytes_(5).hex() == red["target"]["body_hash"]
    assert body.bytes_(5).hex() == red["sealed_note"]
    note = r.open_note(rks[body.uint(4)], r.tenant_id(oa), st.name, body.bytes_(5))
    assert note.hex() == red["note"]
    # canonical, naming an observation and a file by its plaintext hash
    named = parse("RedactionNote", note)
    assert [len(i) for i in named.repeated(2)] == [64]
    assert [len(h) for h in named.repeated(3)] == [32]
    for c in red["note_invalid"]:
        with pytest.raises(FormatError):
            r.open_note(rks[body.uint(4)], x(c["tenant"]), c["name"], body.bytes_(5))
    # Served as its tombstone, the redacted entry keeps the stream verifiable.
    batch = _batches(v, 1)[0]
    batch[2] = ("tombstone", x(red["tombstone"]))
    tomb = x(red["tombstone"])
    assert r.record_hash(tomb[:84], tomb[84:]).hex() == v["records"][2]["rh"]
    r.apply_batch(None, batch, _judge())


def test_scenario_revocation() -> None:
    v = load("scenario.json")
    d3 = directories()[v["revocation"]["directory_version"] - 1]
    dev = d3.devices[x(v["device"]["device_id"])]
    assert dev.revoked and dev.last_valid_seal is not None
    j = _judge()
    j.last_valid_seal = dev.last_valid_seal
    head = None
    counted = 0
    for b in _batches(v, len(v["batches"])):
        try:
            head = r.apply_batch(head, b, j)
        except FormatError:
            break
        counted += 1
    assert counted == v["revocation"]["counted_batches"]
    assert head is not None and (head.position, head.last_rh) == dev.last_valid_seal
    assert list(head.position) == v["revocation"]["head"]


def test_scenario_revocations_refused() -> None:
    v = load("scenario.json")
    oa = bundle()[0]
    sts = [r.Statement.parse(x(d["statement"])) for d in v["directories"][:2]]
    for c in v["revocations_invalid"]:
        d = r.verify_directory_chain([*sts, r.Statement.parse(x(c["directory"]))], oa)[2]
        dev = d.devices[x(v["device"]["device_id"])]
        assert dev.revoked
        j = _judge()
        j.last_valid_seal = dev.last_valid_seal
        j.revoked_without_seal = dev.last_valid_seal is None
        head = None
        refused = None
        for i, b in enumerate(_batches(v, len(v["batches"]))):
            try:
                head = r.apply_batch(head, b, j)
            except FormatError:
                refused = i
                break
        assert refused == c["refused_batch"], c["reason"]


def test_scenario_other_statements() -> None:
    v = load("scenario.json")
    oa = bundle()[0]
    owner = directories()[0].owner
    for key, klass in (("purge", "purge"), ("claim", "claim")):
        st = r.Statement.parse(x(v[key]))
        assert st.klass == klass
        r.verify_statement(st, owner, r.tenant_id(oa))
    for c in v["statements_one_invalid"]:
        with pytest.raises(FormatError):
            r.verify_statement(r.Statement.parse(x(c["statement"])), owner, r.tenant_id(oa))


def test_scenario_text_forms() -> None:
    v = load("scenario.json")
    for c in v["text_forms"]:
        assert r.text_encode(c["prefix"], x(c["payload"])) == c["text"]
        assert r.text_decode(c["prefix"], c["text"]).hex() == c["payload"]
    for c in v["text_invalid"]:
        with pytest.raises(FormatError):
            r.text_decode(c["prefix"], c["text"])


def test_scenario_not_watched() -> None:
    v = load("scenario.json")
    c = v["directory_not_watched"]
    st = r.Statement.parse(x(c["statement"]))
    sts = [r.Statement.parse(x(d["statement"])) for d in v["directories"][:2]]
    d = r.verify_directory_chain([*sts, st], bundle()[0])[2]
    assert d.pin.version == c["version"] and d.pin.body_hash.hex() == c["body_hash"]
    dev = d.devices[x(c["device"])]
    assert (dev.watched, dev.revoked) == (c["watched"], False)


def test_scenario_runs() -> None:
    v = load("scenario.json")
    unsealed = False
    for c in v["runs"]:
        assert c["unsealed_before"] == unsealed
        unsealed = r.check_run(
            unsealed, c["seal_due"], [x(b) for b in c["records"]], c["end"] == "cancelled"
        )
        assert unsealed == c["unsealed_after"], c["epoch"]
    for c in v["runs_seal_due"]:
        after = r.check_run(
            c["unsealed_before"],
            c["seal_due"],
            [x(b) for b in c["records"]],
            c["end"] == "cancelled",
        )
        assert after == c["unsealed_after"]
    for c in v["runs_invalid"]:
        assert c["unsealed_before"] == v["runs"][c["after_runs"] - 1]["unsealed_after"]
        with pytest.raises(FormatError):
            r.check_run(
                c["unsealed_before"],
                c["seal_due"],
                [x(b) for b in c["records"]],
                c["end"] == "cancelled",
            )
        # The rule binds writers; every judge accepts the run's records.
        j = _judge()
        head = _apply(_batches(v, len(v["batches"])), j)
        for b in v["batches_valid"][-1]["batches"][: 2 * (c["after_runs"] - 3)]:
            head = r.apply_batch(head, _items(b), j)
        r.apply_batch(head, [("record", x(b)) for b in c["records"]], j)


def test_scenario_judge() -> None:
    for c in load("scenario.json")["judge_cases"]:
        t = r.Thresholds(**c["thresholds"])
        d = c["device"]
        newest = None if d["newest"] is None else r.NewestCheckpoint(**d["newest"])
        got = r.judge(
            d["watched"],
            d["revoked"],
            d["enrolled_at_ms"],
            newest,
            d["newest_seal_ms"],
            d["generation_retired_at_ms"],
            t,
            c["now_ms"],
        )
        assert got == c["health"], c["reason"]


def test_label_lengths_are_registered_once() -> None:
    with pytest.raises(ValueError):
        kdf2(bytes(64), b"", "salt", (), 64)
    assert u32(1) == b"\0\0\0\1"
