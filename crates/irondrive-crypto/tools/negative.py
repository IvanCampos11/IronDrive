"""Negative vectors (§19.2): inputs every reader must refuse, with the error
code (`Error::code()` in the crate) it must refuse them with."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import refimpl as r

# The order of the Ed25519 group.
ED25519_L = 2**252 + 27742317777372353535851937790883648493


def negative_vectors(g):
    I, A, det, h = g.IDS, g.IDENTITIES, g.det, g.h
    small, _ = g.blob("small", 3, 3)
    hdr = bytes.fromhex(small["header"])
    H = len(hdr)
    k = int.from_bytes(hdr[76:78], "big")
    m_at = 78 + k
    meta_at = m_at + 4
    record = lambda i: 78 + 117 * i  # noqa: E731

    def flip(offset, xor=1):
        return {"offset": offset, "xor": xor}

    ide1 = [
        ("magic", [flip(0)], "unsupported_format"),
        ("format version 2", [flip(4, 3)], "unsupported_format"),
        ("unknown AEAD", [flip(5, 3)], "unsupported_format"),
        ("chunk shift 8", [flip(6, 0x18)], "unsupported_format"),
        ("chunk shift 17 (known, but not what was committed)", [flip(6, 1)], "bad_commitment"),
        ("unknown flag bit", [flip(7, 2)], "unsupported_format"),
        ("rendition flag on a content chain", [flip(7, 1)], "malformed"),
        ("header length", [flip(11)], "malformed"),
        ("entry ID (no longer matches the chain)", [flip(12)], "malformed"),
        ("version ID (no longer matches the chain)", [flip(28)], "malformed"),
        ("nonce seed", [flip(44)], "bad_commitment"),
        ("key chain length", [flip(77)], "malformed"),
        ("chain record kind", [flip(record(0))], "malformed"),
        ("chain: version key version not 0", [flip(record(0) + 20)], "malformed"),
        ("chain: broken link", [flip(record(0) + 36)], "malformed"),
        ("chain: epoch of the top record", [flip(record(2) + 40)], "bad_commitment"),
        ("chain: wrap bytes", [flip(record(1) + 41)], "bad_commitment"),
        ("metadata length", [flip(m_at + 3)], "malformed"),
        ("encrypted metadata", [flip(meta_at)], "bad_commitment"),
        ("key commitment", [flip(H - 1)], "bad_commitment"),
        ("first chunk ciphertext", [flip(H)], "decrypt_failed"),
        ("last chunk tag", [flip(small["blob_len"] - 1)], "decrypt_failed"),
    ]
    out = {"description": "Inputs that must be refused, with the expected Error::code(). Blob cases start from a blob in ide1.json "
                          "(`base`), apply `edits` (XOR at offset), then `truncate` (drop bytes at the end) or `append`. "
                          "Readers ask for the base blob's IDs unless `want` overrides them (rendition_id null = the file itself).",
           "ide1": [{"name": n, "base": "small", "key": "vk", "edits": e, "expect": x} for n, e, x in ide1]}
    out["ide1"] += [
        {"name": "another version key (wrong key)", "base": "small", "key": "other", "edits": [], "expect": "bad_commitment"},
        {"name": "the space root key instead of the version key", "base": "small", "key": "root", "edits": [], "expect": "bad_commitment"},
        {"name": "cut inside the tag of the last chunk", "base": "small", "key": "vk", "edits": [], "truncate": 4, "expect": "invalid_layout"},
        {"name": "one byte short", "base": "small", "key": "vk", "edits": [], "truncate": 1, "expect": "decrypt_failed"},
        {"name": "one byte extra", "base": "small", "key": "vk", "edits": [], "append": "00", "expect": "decrypt_failed"},
        {"name": "shorter than the header", "base": "small", "key": "vk", "edits": [], "truncate": small["blob_len"] - 50, "expect": "truncated"},
        # A server handing out a blob other than the one asked for (§5.4).
        {"name": "a blob of another version", "base": "small", "key": "vk", "edits": [], "want": {"version_id": h(I["version2"])},
         "expect": "version_id_mismatch"},
        {"name": "a blob of another entry", "base": "small", "key": "vk", "edits": [], "want": {"entry_id": h(I["folder"])},
         "expect": "entry_id_mismatch"},
        {"name": "the file asked for as a thumbnail", "base": "small", "key": "vk", "edits": [], "want": {"rendition_id": h(I["rendition"])},
         "expect": "rendition_mismatch"},
        {"name": "a thumbnail asked for as the file", "base": "rendition", "key": "rendition_key", "edits": [], "want": {"rendition_id": None},
         "expect": "rendition_mismatch"},
        {"name": "another thumbnail of the version", "base": "rendition", "key": "rendition_key", "edits": [], "want": {"rendition_id": h(I["entry"])},
         "expect": "rendition_id_mismatch"},
    ]
    t, o = "three_chunks", "three_chunks_other_version"
    out["ide1_chunks"] = [
        {"name": "chunk from another version", "base": t, "chunks": [[t, 0], [o, 1], [t, 2]], "expect": "decrypt_failed"},
        {"name": "reordered", "base": t, "chunks": [[t, 1], [t, 0], [t, 2]], "expect": "decrypt_failed"},
        {"name": "middle chunk dropped", "base": t, "chunks": [[t, 0], [t, 2]], "expect": "decrypt_failed"},
        {"name": "last chunk dropped", "base": t, "chunks": [[t, 0], [t, 1]], "expect": "decrypt_failed"},
        {"name": "extra chunk after the last", "base": t, "chunks": [[t, 0], [t, 1], [t, 2], [t, 0]], "expect": "decrypt_failed"},
    ]
    out["ide1_stream"] = [
        {"name": "missing last chunk", "base": t, "push": [[0, False], [1, False]], "expect_finish": "truncated"},
        {"name": "chunk after the last", "base": t, "push": [[0, False], [1, False], [2, True], [2, True]], "expect_push": "trailing_data"},
        {"name": "full chunk claimed as last", "base": t, "push": [[0, True]], "expect_push": "decrypt_failed"},
    ]

    # Blobs a correct writer refuses to make.
    crafted = []
    for name, size, pt, expect in [("non-zero byte after size", 10, g.plaintext(10) + b"\x01", "trailing_data"),
                                   ("plaintext shorter than size", 20, g.plaintext(10), "truncated")]:
        meta = dict(g.FILE_META, size=size, name="data.bin", path=[])
        seed, msalt = det("negative/seed/" + name), det("negative/meta-salt/" + name, 16)
        head = r.ide1_header(g.TREE["vk"], I["entry"], I["version"], 16, False, g.chain_for(I["version"]), r.canonical_json(meta), seed, msalt)
        crafted.append({"name": name, "blob": h(head + b"".join(r.ide1_chunks(g.TREE["vk"], head, seed, 16, pt))), "key": "vk", "expect": expect})
    out["ide1_crafted"] = crafted

    out["check"] = [
        {"name": "entry ID", "base": "small", "expected": {"entry_id": h(I["folder"])}, "expect": "entry_id_mismatch"},
        {"name": "version ID", "base": "small", "expected": {"version_id": h(I["version2"])}, "expect": "version_id_mismatch"},
        {"name": "content sent as a rendition", "base": "small", "expected": {"rendition_of": "small"}, "expect": "rendition_mismatch"},
        {"name": "rendition sent as content", "base": "rendition", "expected": {"kind": "content"}, "expect": "rendition_mismatch"},
        {"name": "rendition with another version wrap", "base": "rendition", "expected": {"rendition_of": "three_chunks_other_version"}, "expect": "key_chain_mismatch"},
        {"name": "enc_meta", "base": "small", "expected": {"enc_meta": h(bytes(40))}, "expect": "metadata_mismatch"},
        {"name": "Content-Digest", "base": "small", "expected": {"content_digest": h(bytes(32))}, "expect": "digest_mismatch"},
        {"name": "length", "base": "small", "truncate": 4, "expected": {}, "expect": "invalid_layout"},
        {"name": "longer than declared", "base": "small", "expected": {"declared_len": small["blob_len"] - 1}, "expect": "length_mismatch"},
        {"name": "shorter than declared", "base": "small", "expected": {"declared_len": small["blob_len"] + 1}, "expect": "length_mismatch"},
        {"name": "rendition ID", "base": "rendition", "expected": {"rendition_id": h(I["entry"])}, "expect": "rendition_id_mismatch"},
        {"name": "not IDE1", "base": "small", "edits": [flip(3, 0x74)], "expected": {}, "expect": "unsupported_format"},
    ]

    dev = next(s for s in g.seals_file()["seals"] if s["purpose"] == "device_slot")
    other_info = r.device_slot_info(I["alice"], I["device2"], 1)
    out["seals"] = [
        {"name": "seal version 3", "base": "device_slot", "edits": [flip(0, 1)], "expect": "unsupported_format"},
        {"name": "DHKEM(X25519) instead of X-Wing", "base": "device_slot", "edits": [flip(1, 0x64), flip(2, 0x5a)], "expect": "unsupported_kem"},
        {"name": "pure ML-KEM-768 (0x0041)", "base": "device_slot", "edits": [flip(1, 0x64), flip(2, 0x3b)], "expect": "unsupported_kem"},
        {"name": "unknown KDF", "base": "device_slot", "edits": [flip(4, 3)], "expect": "unsupported_format"},
        {"name": "unknown AEAD", "base": "device_slot", "edits": [flip(6, 1)], "expect": "unsupported_format"},
        {"name": "info names a different recipient", "base": "device_slot", "info": h(other_info), "edits": [], "expect": "decrypt_failed"},
        {"name": "another recipient's key", "base": "device_slot", "recipient": "alice", "edits": [], "expect": "decrypt_failed"},
        {"name": "ML-KEM ciphertext", "base": "device_slot", "edits": [flip(100)], "expect": "decrypt_failed"},
        {"name": "X25519 part of enc", "base": "device_slot", "edits": [flip(7 + 1100)], "expect": "decrypt_failed"},
        {"name": "AEAD tag", "base": "device_slot", "edits": [flip(len(bytes.fromhex(dev["seal"])) - 1)], "expect": "decrypt_failed"},
        {"name": "too short", "base": "device_slot", "edits": [], "truncate": 1100, "expect": "malformed"},
    ]
    out["seal_signatures"] = [
        {"name": "signed by someone else", "base": "envelope", "verifier": "bob", "edits": [], "expect": "bad_signature"},
        {"name": "changed signature", "base": "envelope", "verifier": "alice", "edits": [flip(20)], "expect": "bad_signature"},
        {"name": "sig_alg 2 (ML-DSA-65, reserved)", "base": "envelope", "verifier": "alice", "edits": [flip(0, 3)], "expect": "unsupported_sig_alg"},
        {"name": "sig_alg 3 (hybrid, reserved)", "base": "envelope", "verifier": "alice", "edits": [flip(0, 2)], "expect": "unsupported_sig_alg"},
        {"name": "signature over a different info", "base": "envelope", "verifier": "alice", "edits": [], "info": h(other_info), "expect": "bad_signature"},
    ]
    out["wraps"] = [
        {"name": "moved to another node", "base": "node key under parent", "set": {"child_id": h(I["folder"])}, "expect": "decrypt_failed"},
        {"name": "moved under another parent", "base": "node key under parent", "set": {"parent_id": h(I["root"])}, "expect": "decrypt_failed"},
        {"name": "another key version", "base": "node key under parent", "set": {"child_key_version": 3}, "expect": "decrypt_failed"},
        {"name": "another parent key version", "base": "node key under parent", "set": {"parent_key_version": 2}, "expect": "decrypt_failed"},
        {"name": "another kind", "base": "node key under parent", "set": {"kind": 1}, "expect": "decrypt_failed"},
        {"name": "another parent key", "base": "node key under parent", "set": {"parent_key": h(det("negative/other-key"))}, "expect": "decrypt_failed"},
    ]

    names = []
    key, salt, nonce = det("negative/name-key"), det("negative/name-salt", 16), det("negative/name-nonce", 12)
    ad = r.name_ad(I["entry"], I["folder"], 1)
    for name, padded, expect in [
        ("excess padding", b"a" + bytes(63), "invalid_name"),
        ("not NFC", r.pad_name("café".encode()), "invalid_name"),
        ("contains a slash", r.pad_name(b"a/b"), "invalid_name"),
        ("empty", bytes(32), "invalid_name"),
        ("not UTF-8", r.pad_name(b"\xff\xfe"), "invalid_name"),
    ]:
        names.append({"name": name, "folder_key": h(key), "entry_id": h(I["entry"]), "parent_id": h(I["folder"]), "parent_key_version": 1,
                      "enc_name": h(r.encrypt_name_raw(key, ad, padded, salt, nonce)), "expect": expect})
    good = r.encrypt_name_raw(key, ad, r.pad_name(b"report.pdf"), salt, nonce)
    names.append({"name": "moved to another folder", "folder_key": h(key), "entry_id": h(I["entry"]), "parent_id": h(I["root"]),
                  "parent_key_version": 1, "enc_name": h(good), "expect": "decrypt_failed"})
    names.append({"name": "length not 28 + 32k + 16", "folder_key": h(key), "entry_id": h(I["entry"]), "parent_id": h(I["folder"]),
                  "parent_key_version": 1, "enc_name": h(good[:-1]), "expect": "malformed"})
    out["names"] = names

    vk, msalt = det("negative/meta-key"), det("negative/meta-salt", 16)
    bad_json = r.canonical_json(g.FILE_META).replace(b'"size":1234', b'"size":01234')
    good_meta = r.encrypt_meta(vk, I["entry"], I["version"], r.canonical_json(g.FILE_META), msalt)
    meta_case = lambda name, enc, expect, version="version": {  # noqa: E731
        "name": name, "key": h(vk), "entry_id": h(I["entry"]), "version_id": h(I[version]), "rendition": False,
        "enc_meta": h(enc), "expect": expect}
    out["metadata"] = [
        meta_case("leading zero in a number", r.encrypt_meta(vk, I["entry"], I["version"], bad_json, msalt), "invalid_metadata"),
        meta_case("rendition metadata in a file",
                  r.encrypt_meta(vk, I["entry"], I["version"], r.canonical_json(g.RENDITION_META), msalt), "invalid_metadata"),
        meta_case("wrong version ID", good_meta, "decrypt_failed", version="version2"),
        meta_case("salt changed", bytes([good_meta[0] ^ 1]) + good_meta[1:], "decrypt_failed"),
        meta_case("shorter than a salt and a tag", good_meta[:31], "malformed"),
    ]

    shown = r.recovery_display(g.RECOVERY_SECRET)
    typo = shown[:5] + ("A" if shown[5] != "A" else "B") + shown[6:]
    typos = ["", shown[:-1], shown + "X", typo, shown.replace(shown[0], "U", 1), "not a key at all"]
    assert all(r.recovery_parse(t) is None for t in typos)
    assert r.recovery_parse(shown) == g.RECOVERY_SECRET
    out["recovery"] = [{"input": t, "expect": "recovery_key_typo"} for t in typos]

    out["public_keys"] = [
        {"kind": "kem", "kem_id": 0x0020, "bytes": h(A["alice"].kem_pub), "expect": "unsupported_kem"},
        {"kind": "kem", "kem_id": 0x0041, "bytes": h(A["alice"].kem_pub[:1184]), "expect": "unsupported_kem"},
        {"kind": "kem", "kem_id": r.KEM_XWING, "bytes": h(A["alice"].kem_pub[:-1]), "expect": "invalid_key"},
        {"kind": "kem", "kem_id": r.KEM_XWING, "bytes": h(b"\xff" * 1216), "expect": "invalid_key"},
        {"kind": "sig", "sig_alg": 2, "bytes": h(A["alice"].sig_pub), "expect": "unsupported_sig_alg"},
        {"kind": "sig", "sig_alg": 1, "bytes": h(A["alice"].sig_pub[:31]), "expect": "invalid_key"},
        # Small-order points: they "verify" forged signatures under lax rules.
        {"kind": "sig", "sig_alg": 1, "bytes": h(b"\x01" + bytes(31)), "expect": "invalid_key"},
        {"kind": "sig", "sig_alg": 1, "bytes": h(bytes(32)), "expect": "invalid_key"},
    ]

    # Ed25519 strict verification (§3.3).
    msg = b"irondrive/v1/version" + bytes(176)
    good = r.sign(A["alice"].sig_seed, msg)
    s_plus_l = (int.from_bytes(good[33:], "little") + ED25519_L).to_bytes(32, "little")
    malleable = good[:33] + s_plus_l
    small_r = b"\x01" + b"\x01" + bytes(31) + bytes(32)
    pub = Ed25519PublicKey.from_public_bytes(A["alice"].sig_pub)
    pub.verify(good[1:], msg)
    for bad in (malleable, small_r):
        try:
            pub.verify(bad[1:], msg)
            raise AssertionError("the reference accepted a bad signature")
        except InvalidSignature:
            pass
    out["signatures"] = [
        {"name": "S + L (malleable copy of a good signature)", "verifier": "alice", "message": h(msg), "signature": h(malleable),
         "expect": "bad_signature"},
        {"name": "R of small order, S = 0", "verifier": "alice", "message": h(msg), "signature": h(small_r), "expect": "bad_signature"},
        {"name": "signature by another key", "verifier": "bob", "message": h(msg), "signature": h(good), "expect": "bad_signature"},
    ]
    return out
