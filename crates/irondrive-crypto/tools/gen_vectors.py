"""Generate (or check) the test vectors in ../vectors from the Python
reference implementation (refimpl.py).

    python3 gen_vectors.py           # write the files
    python3 gen_vectors.py --check   # fail if a file would change

Every input comes from SHAKE256 over a label, so the files are reproducible.
Before writing anything, the reference implementation is checked against the
upstream vectors in ../vectors/upstream.
"""

import hashlib
import json
import os
import sys

import refimpl as r
from negative import negative_vectors
from upstream import check_upstream

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "vectors")


def det(label, n=32):
    return hashlib.shake_256(b"irondrive test vectors/" + label.encode()).digest(n)


def h(b):
    return b.hex()


# --- Shared inputs ---

IDS = {name: det("id/" + name, 16) for name in [
    "alice", "bob", "carol", "device", "device2", "space", "group", "slot", "slot2", "recovery",
    "escrow", "link", "node", "entry", "version", "version2", "previous", "source", "folder",
    "root", "rendition", "pairing", "contact_slot",
]}

IDENTITIES = {name: r.Identity(det("sig/" + name), det("kem/" + name)) for name in [
    "alice", "bob", "device", "escrow", "link", "group",
]}


def ident_json(name):
    i = IDENTITIES[name]
    return {"sig_seed": h(i.sig_seed), "sig_pub": h(i.sig_pub), "kem_seed": h(i.kem_seed), "kem_pub": h(i.kem_pub)}


def keys_file():
    return {
        "description": "Named IDs and key pairs used by the other files. X-Wing public keys come from the 32-byte seed (§3.2); Ed25519 from its 32-byte seed.",
        "ids": {k: h(v) for k, v in IDS.items()},
        "identities": {name: ident_json(name) for name in IDENTITIES},
    }


# --- Encoders and signatures ---


def encoders_file():
    I, A = IDS, IDENTITIES
    out = {"description": "Seal infos (§4.8) and signed records (§4.9, §4.10). `signature` is sig_alg ‖ Ed25519 signature by `signer`."}
    out["envelope_info"] = [
        {"space_id": h(I["space"]), "epoch": e, "recipient_type": t, "recipient_id": h(rid), "recipient_key_version": kv,
         "bytes": h(r.envelope_info(I["space"], e, t, rid, kv))}
        for e, t, rid, kv in [(1, 1, I["alice"], 1), (2**40 + 5, 2, I["group"], 3)]
    ]
    out["group_key_info"] = [{"group_id": h(I["group"]), "group_epoch": 7, "user_id": h(I["bob"]), "key_version": 2,
                              "bytes": h(r.group_key_info(I["group"], 7, I["bob"], 2))}]
    out["device_slot_info"] = [{"user_id": h(I["alice"]), "device_id": h(I["device"]), "ark_version": 1,
                                "bytes": h(r.device_slot_info(I["alice"], I["device"], 1))}]
    out["recovery_slot_info"] = [{"user_id": h(I["alice"]), "recovery_id": h(I["recovery"]), "ark_version": 1,
                                  "bytes": h(r.recovery_slot_info(I["alice"], I["recovery"], 1))}]
    out["contact_slot_info"] = [{"user_id": h(I["alice"]), "contact_id": h(I["bob"]), "contact_key_version": 4, "ark_version": 2,
                                 "bytes": h(r.contact_slot_info(I["alice"], I["bob"], 4, 2))}]
    out["org_slot_info"] = [{"user_id": h(I["alice"]), "escrow_key_id": h(I["escrow"]), "ark_version": 1,
                             "bytes": h(r.org_slot_info(I["alice"], I["escrow"], 1))}]
    out["link_info"] = [{"link_id": h(I["link"]), "node_id": h(I["node"]), "node_key_version": 3,
                         "bytes": h(r.link_info(I["link"], I["node"], 3))}]
    b = r.bundle(I["alice"], 1, A["alice"], 1_767_225_600)
    b2 = r.bundle(I["alice"], 2, A["bob"], 1_767_312_000)
    out["bundle"] = [{"user_id": h(I["alice"]), "key_version": 1, "keys": "alice", "created_at": 1_767_225_600,
                      "bytes": h(b), "signer": "alice", "signature": h(r.sign(A["alice"].sig_seed, b))}]
    cont = r.key_continuity(I["alice"], 1, b2)
    out["key_continuity"] = [{"user_id": h(I["alice"]), "old_key_version": 1,
                              "new_bundle": {"user_id": h(I["alice"]), "key_version": 2, "keys": "bob", "created_at": 1_767_312_000},
                              "bytes": h(cont), "signer": "alice", "signature": h(r.sign(A["alice"].sig_seed, cont))}]
    cert = r.device_cert(I["alice"], I["device"], A["device"], "Desktop on Linux", 1_767_225_700)
    out["device_certificate"] = [{"user_id": h(I["alice"]), "device_id": h(I["device"]), "keys": "device",
                                  "name": "Desktop on Linux", "created_at": 1_767_225_700, "bytes": h(cert),
                                  "signer": "alice", "signature": h(r.sign(A["alice"].sig_seed, cert))}]
    g = r.genesis(I["space"], 2, I["group"], I["alice"], 1, 1_767_225_800)
    out["genesis"] = [{"space_id": h(I["space"]), "owner_type": 2, "owner_id": h(I["group"]), "creator_id": h(I["alice"]),
                       "creator_key_version": 1, "created_at": 1_767_225_800, "bytes": h(g),
                       "signer": "alice", "signature": h(r.sign(A["alice"].sig_seed, g))}]
    out["version_record"] = []
    for prev, src in [(None, None), (I["previous"], I["source"])]:
        v = r.version_record(I["entry"], I["version"], prev, det("ct"), det("meta"), I["device"], src)
        out["version_record"].append({
            "entry_id": h(I["entry"]), "version_id": h(I["version"]), "previous_version_id": prev and h(prev),
            "ciphertext_sha256": h(det("ct")), "meta_sha256": h(det("meta")), "device_id": h(I["device"]),
            "source_version_id": src and h(src), "bytes": h(v), "signer": "alice", "signature": h(r.sign(A["alice"].sig_seed, v))})
    rr = r.rendition_record(I["version"], I["rendition"], det("blob"))
    out["rendition_record"] = [{"version_id": h(I["version"]), "rendition_id": h(I["rendition"]), "blob_sha256": h(det("blob")),
                                "bytes": h(rr), "signer": "bob", "signature": h(r.sign(A["bob"].sig_seed, rr))}]
    c = r.contact_record(I["alice"], I["bob"], 3, 14, 1_767_226_000)
    out["contact_record"] = [{"user_id": h(I["alice"]), "contact_id": h(I["bob"]), "contact_key_version": 3, "wait_days": 14,
                              "created_at": 1_767_226_000, "bytes": h(c), "signer": "alice", "signature": h(r.sign(A["alice"].sig_seed, c))}]
    ca = r.contact_acceptance(I["alice"], I["bob"], 1_767_226_100)
    out["contact_acceptance"] = [{"user_id": h(I["alice"]), "contact_id": h(I["bob"]), "accepted_at": 1_767_226_100,
                                  "bytes": h(ca), "signer": "bob", "signature": h(r.sign(A["bob"].sig_seed, ca))}]
    ch = det("recovery-challenge")
    rc = r.recovery_challenge(I["alice"], I["recovery"], ch)
    out["recovery_challenge"] = [{"user_id": h(I["alice"]), "recovery_id": h(I["recovery"]), "challenge": h(ch), "bytes": h(rc)}]
    return out


# --- Wraps, seals, slots ---


def wraps_file():
    I = IDS
    cases = []
    for name, kind, child, ckv, parent, pkv in [
        ("version key under file key", 1, I["version"], 0, I["entry"], 2),
        ("node key under parent", 2, I["entry"], 2, I["folder"], 1),
        ("rendition key under version key", 3, I["rendition"], 0, I["version"], 0),
        ("link key", 4, I["link"], 0, I["link"], 0),
        ("snapshot item", 5, I["version"], 0, I["link"], 1),
        ("password slot", 6, I["alice"], 1, I["slot"], 1),
        ("account signing seed", 7, I["alice"], 1, I["alice"], 1),
        ("account kem seed", 8, I["alice"], 1, I["alice"], 1),
    ]:
        parent_key, child_key = det("wrap/parent/" + name), det("wrap/child/" + name)
        salt, nonce = det("wrap/salt/" + name, 16), det("wrap/nonce/" + name, 12)
        ad = r.wrap_ad(kind, child, ckv, parent, pkv)
        cases.append({"name": name, "parent_key": h(parent_key), "child_key": h(child_key), "kind": kind,
                      "child_id": h(child), "child_key_version": ckv, "parent_id": h(parent), "parent_key_version": pkv,
                      "salt": h(salt), "nonce": h(nonce), "associated_data": h(ad),
                      "wrap": h(r.wrap(parent_key, child_key, ad, salt, nonce))})
    return {"description": "Symmetric wraps (§4.6): salt ‖ nonce ‖ AES-256-GCM(HKDF(parent, salt, \"irondrive/v1/wrap\"), child, ad).",
            "wraps": cases}


def seal_cases():
    I = IDS
    return [
        ("envelope", "alice", {"space_id": "space", "epoch": 1, "recipient_type": 1, "recipient_id": "alice", "recipient_key_version": 1},
         r.envelope_info(I["space"], 1, 1, I["alice"], 1)),
        ("group_key", "bob", {"group_id": "group", "group_epoch": 2, "user_id": "bob", "key_version": 1},
         r.group_key_info(I["group"], 2, I["bob"], 1)),
        ("device_slot", "device", {"user_id": "alice", "device_id": "device", "ark_version": 1},
         r.device_slot_info(I["alice"], I["device"], 1)),
        ("recovery_slot", "recovery", {"user_id": "alice", "recovery_id": "recovery", "ark_version": 1},
         r.recovery_slot_info(I["alice"], I["recovery"], 1)),
        ("contact_slot", "bob", {"user_id": "alice", "contact_id": "bob", "contact_key_version": 1, "ark_version": 1},
         r.contact_slot_info(I["alice"], I["bob"], 1, 1)),
        ("org_slot", "escrow", {"user_id": "alice", "escrow_key_id": "escrow", "ark_version": 1},
         r.org_slot_info(I["alice"], I["escrow"], 1)),
        ("link", "link", {"link_id": "link", "node_id": "node", "node_key_version": 1},
         r.link_info(I["link"], I["node"], 1)),
    ]


RECOVERY_SECRET = det("recovery/secret", 28)
RECOVERY_SALT = det("recovery/salt", 16)


def recovery_identity():
    kem_seed, ed_seed = r.recovery_derive(RECOVERY_SECRET, IDS["alice"], RECOVERY_SALT)
    return r.Identity(ed_seed, kem_seed)


def seals_file():
    out = []
    recipients = dict(IDENTITIES)
    recipients["recovery"] = recovery_identity()
    for purpose, recipient, fields, info in seal_cases():
        pt = det("seal/plaintext/" + purpose)
        eseed = det("seal/eseed/" + purpose, 64)
        ident = recipients[recipient]
        s = r.seal(ident.kem_pub, info, pt, eseed)
        assert r.open_seal(ident.kem_seed, info, s) == pt
        sig = r.sign(IDENTITIES["alice"].sig_seed, r.seal_signature_message(info, s))
        out.append({"purpose": purpose, "recipient": recipient, "info_fields": fields, "info": h(info), "plaintext": h(pt),
                    "eseed": h(eseed), "seal": h(s), "sealer": "alice", "signature": h(sig)})
    long_pt = det("seal/plaintext/long", 300)
    long_seal = r.seal(IDENTITIES["bob"].kem_pub, b"", long_pt, det("seal/eseed/long", 64))
    out.append({"purpose": "raw", "recipient": "bob", "info_fields": None, "info": "", "plaintext": h(long_pt),
                "eseed": h(det("seal/eseed/long", 64)), "seal": h(long_seal), "sealer": None, "signature": None})
    return {"description": "Seal v2 (§4.7): HPKE base mode, X-Wing (0x647a), HKDF-SHA256, AES-256-GCM, aad empty. "
                           "`eseed` is the 64 bytes of X-Wing encapsulation randomness. `recovery` is the identity from recovery.json. "
                           "`signature` is by `sealer` over \"irondrive/v1/seal-sig\" ‖ len ‖ info ‖ len ‖ seal.",
            "seals": out}


def slots_file():
    I, A = IDS, IDENTITIES
    ark = det("slots/ark")
    password_cases = []
    for password in ["correct horse battery staple", "café au lait"]:
        salt = det("slots/kdf-salt/" + password, 16)
        out, auth, slot_key = r.password_keys(password, salt)
        wsalt, wnonce = det("slots/wrap-salt/" + password, 16), det("slots/wrap-nonce/" + password, 12)
        wrapped = r.wrap(slot_key, ark, r.password_slot_ad(I["alice"], I["slot"], 1), wsalt, wnonce)
        password_cases.append({"password": password, "kdf_version": 1, "salt": h(salt), "argon2id_output": h(out),
                               "auth_key": h(auth), "slot_key": h(slot_key), "user_id": h(I["alice"]), "slot_id": h(I["slot"]),
                               "ark_version": 1, "ark": h(ark), "wrap_salt": h(wsalt), "wrap_nonce": h(wnonce), "wrapped": h(wrapped)})
    sealed = r.seal(A["device"].kem_pub, r.device_slot_info(I["alice"], I["device"], 1), ark, det("slots/eseed", 64))
    records = []
    rec = r.slot_record(I["slot2"], I["alice"], 1, 1, I["device"], 0, r.KEM_XWING, sealed, I["device"])
    records.append({"slot_id": h(I["slot2"]), "user_id": h(I["alice"]), "kind": 1, "ark_version": 1, "recipient_id": h(I["device"]),
                    "recipient_key_version": 0, "kem_id": r.KEM_XWING, "sealed_ark": h(sealed), "created_by_device": h(I["device"]),
                    "bytes": h(rec), "signer": "alice", "signature": h(r.sign(A["alice"].sig_seed, rec))})
    pw = bytes.fromhex(password_cases[0]["wrapped"])
    rec = r.slot_record(I["slot"], I["alice"], 2, 1, r.NIL, 0, 0, pw, I["device"])
    records.append({"slot_id": h(I["slot"]), "user_id": h(I["alice"]), "kind": 2, "ark_version": 1, "recipient_id": h(r.NIL),
                    "recipient_key_version": 0, "kem_id": 0, "sealed_ark": h(pw), "created_by_device": h(I["device"]),
                    "bytes": h(rec), "signer": "alice", "signature": h(r.sign(A["alice"].sig_seed, rec))})
    return {"description": "Password KDF v1 and the password slot (§11.3, §4.1, §4.10), and signed slot rows. "
                           "Device, recovery, contact and organisation slot seals are in seals.json.",
            "password": password_cases, "records": records,
            "device_slot": {"recipient": "device", "user_id": h(I["alice"]), "device_id": h(I["device"]), "ark_version": 1,
                            "ark": h(ark), "eseed": h(det("slots/eseed", 64)), "sealed": h(sealed)}}


def kdf_file():
    cases = []
    for i in range(2):
        vk, seed, msalt = det("kdf/vk/%d" % i), det("kdf/nonce-seed/%d" % i), det("kdf/meta-salt/%d" % i, 16)
        cases.append({"vk": h(vk), "nonce_seed": h(seed), "content_key": h(r.content_key(vk, seed)), "meta_salt": h(msalt),
                      "metadata_key": h(r.metadata_key(vk, msalt)), "commitment_key": h(r.commitment_key(vk))})
    return {"description": "Subkeys of a version key (§4.5). The metadata key uses the salt at the start of enc_meta.",
            "subkeys": cases}


def recovery_challenge(ed_seed):
    """The server's challenge as the recovery key signs it (§11.1, §4.10)."""
    ch = det("recovery-challenge")
    rec = r.recovery_challenge(IDS["alice"], IDS["recovery"], ch)
    return {"recovery_id": h(IDS["recovery"]), "challenge": h(ch), "bytes": h(rec), "signature": h(r.sign(ed_seed, rec))}


def recovery_file():
    ident = recovery_identity()
    kem_seed, ed_seed = r.recovery_derive(RECOVERY_SECRET, IDS["alice"], RECOVERY_SALT)
    shown = r.recovery_display(RECOVERY_SECRET)
    zero = bytes(28)
    return {
        "description": "Recovery key v2 (§11.1): the #118 paper format, and the keys derived for one account.",
        "keys": [{"secret": h(RECOVERY_SECRET), "display": shown, "user_id": h(IDS["alice"]), "salt": h(RECOVERY_SALT),
                  "kem_seed": h(kem_seed), "kem_pub": h(ident.kem_pub), "ed25519_seed": h(ed_seed), "ed25519_pub": h(ident.sig_pub),
                  "challenge": recovery_challenge(ed_seed)}],
        "display": [{"secret": h(s), "display": r.recovery_display(s)} for s in [zero, bytes([0xFF] * 28), RECOVERY_SECRET]],
        "parse": [
            {"input": shown.replace("-", " ").lower(), "secret": h(RECOVERY_SECRET)},
            {"input": "  " + shown.replace("-", "") + "\n", "secret": h(RECOVERY_SECRET)},
            {"input": r.recovery_display(zero).replace("0", "O"), "secret": h(zero)},
            {"input": r.recovery_display(bytes([0x08] * 28)).replace("1", "l").replace("0", "o"), "secret": h(bytes([0x08] * 28))},
        ],
    }


def codes_file():
    I, A = IDS, IDENTITIES
    sc = []
    for user, ident in [("alice", "alice"), ("bob", "bob")]:
        hh = r.safety_hash(I[user], A[ident])
        sc.append({"user_id": h(I[user]), "keys": ident, "hash": h(hh), "groups": r.code_groups(hh),
                   "display": r.code_display(hh), "qr": h(r.qr_payload(I[user], hh))})
    eh = r.escrow_hash(A["escrow"])
    keys = A["device"].keys()
    rr, nn = det("pairing/r"), det("pairing/n")
    digits = r.pairing_digits(keys, rr, nn)
    return {
        "description": "Safety codes (§9), escrow codes (§9, §11.5) and pairing codes (§11.2, §4.10).",
        "safety_codes": sc,
        "escrow_codes": [{"escrow_key_id": h(I["escrow"]), "keys": "escrow", "hash": h(eh), "display": r.code_display(eh),
                          "qr": h(r.qr_payload(I["escrow"], eh))}],
        "pairing": [{"keys": "device", "keys_bytes": h(keys), "r": h(rr), "n": h(nn),
                     "commitment": h(r.pairing_commitment(keys, rr)), "digits": digits, "display": "%06d" % digits,
                     "pairing_id": h(I["pairing"]), "qr": h(r.pairing_qr(I["pairing"], keys))}],
    }


def names_file():
    I = IDS
    enc = []
    for i, name in enumerate(["a", "report.pdf", "x" * 32, "y" * 33, "café.txt", "Fotos 2026 \U0001F4F7", "z" * 255, 'quote " and \\ slash']):
        key, salt, nonce = det("names/key/%d" % i), det("names/salt/%d" % i, 16), det("names/nonce/%d" % i, 12)
        n = r.nfc(name).encode()
        ad = r.name_ad(I["entry"], I["folder"], i)
        enc.append({"name": name, "nfc": r.nfc(name), "folder_key": h(key), "entry_id": h(I["entry"]), "parent_id": h(I["folder"]),
                    "parent_key_version": i, "salt": h(salt), "nonce": h(nonce),
                    "enc_name": h(r.encrypt_name_raw(key, ad, r.pad_name(n), salt, nonce))})
    first = det("names/first-folder-key")
    mk = r.name_mac_key(first)
    macs = [{"name": n, "mac": h(r.name_mac(mk, n))} for n in ["Photos", "photos", "café", "café", "a" * 255]]
    return {
        "description": "Encrypted names (§6.1) and name MACs (§6.2, §4.10). `name` is the input; writers encrypt its NFC form.",
        "encrypt": enc,
        "macs": {"first_folder_key": h(first), "name_mac_key": h(mk), "names": macs},
        "invalid": ["", ".", "..", "a/b", "a\u0000b", "tab\there", "\u007f", "n" * 256],
    }


FILE_META = {"mime": "text/plain; charset=utf-8", "mtime": -1000, "name": "Notes \"draft\".txt",
             "path": ["Work", "2026"], "sha256": "ab" * 32, "size": 1234}
RENDITION_META = {"height": 192, "mime": "image/webp", "rendition": "thumb", "width": 256}


def metadata_file():
    I = IDS
    out = []
    for kind, obj in [("file", FILE_META), ("rendition", RENDITION_META)]:
        j = r.canonical_json(obj)
        vk, salt = det("meta/key/" + kind), det("meta/salt/" + kind, 16)
        out.append({"kind": kind, "fields": obj, "json": j.decode(), "key": h(vk), "entry_id": h(I["entry"]),
                    "version_id": h(I["version"]), "salt": h(salt),
                    "enc_meta": h(r.encrypt_meta(vk, I["entry"], I["version"], j, salt))})
    good = r.canonical_json(FILE_META).decode()
    return {
        "description": "Version metadata (§6.3, §4.10): canonical JSON, and enc_meta = salt ‖ AES-256-GCM under "
                       "HKDF(key, salt, \"irondrive/v1/meta\") with nonce 00…01.",
        "encrypt": out,
        "non_canonical": [
            good.replace('{"mime"', '{ "mime"', 1),
            good.replace('"size":1234', '"size":1234.0', 1),
            good.replace('"size":1234', '"size":1.234e3', 1),
            good.replace("abab", "ABAB", 1),
            good.replace('"Work"', '"W\\u006frk"', 1),
            good.replace("}", ',"extra":1}', 1),
            good.replace("}", ',"size":1234}', 1),
            good.replace(',"size":1234', "", 1),
            good + " ",
            good.replace('"Work"', '".."', 1),
            json.dumps(dict(reversed(list(FILE_META.items()))), separators=(",", ":"), ensure_ascii=False),
        ],
    }


# --- IDE1 ---

TREE = {"root": det("ide1/root"), "folder": det("ide1/folder"), "file": det("ide1/file"),
        "vk": det("ide1/vk"), "rendition_key": det("ide1/rendition-key")}


def plaintext(n):
    return bytes((i * 31 + 7) & 0xFF for i in range(n))


def chain_for(version_id, rendition=False):
    I, T = IDS, TREE

    def rec(kind, child_key, child, ckv, parent_key, parent, pkv, label):
        ad = r.wrap_ad(kind, child, ckv, parent, pkv)
        w = r.wrap(parent_key, child_key, ad, det("ide1/wrap-salt/" + label, 16), det("ide1/wrap-nonce/" + label, 12))
        return r.chain_record(kind, child, ckv, parent, pkv, w)

    chain = rec(1, T["vk"], version_id, 0, T["file"], I["entry"], 2, "version/" + version_id.hex())
    chain += rec(2, T["file"], I["entry"], 2, T["folder"], I["folder"], 1, "file")
    chain += rec(2, T["folder"], I["folder"], 1, T["root"], I["root"], 3, "folder")
    if rendition:
        chain = rec(3, T["rendition_key"], I["rendition"], 0, T["vk"], version_id, 0, "rendition") + chain
    return chain


def blob(name, size, plen, shift=16, rendition=False, version="version", padding=b"", dirty=None):
    I = IDS
    vid = I[version]
    key = TREE["rendition_key"] if rendition else TREE["vk"]
    meta = RENDITION_META if rendition else dict(FILE_META, size=size, sha256=r.sha256(plaintext(size)).hex(), name="data.bin", path=[])
    seed = det("ide1/nonce-seed/" + name)
    msalt = det("ide1/meta-salt/" + name, 16)
    pt = plaintext(plen) + padding
    if dirty is not None:
        pt = pt[:dirty] + b"\x01" + pt[dirty + 1:]
    hdr = r.ide1_header(key, I["entry"], vid, shift, rendition, chain_for(vid, rendition), r.canonical_json(meta), seed, msalt)
    chunks = r.ide1_chunks(key, hdr, seed, shift, pt)
    full = hdr + b"".join(chunks)
    entry = {"name": name, "key": "rendition_key" if rendition else "vk", "chunk_shift": shift, "rendition": rendition,
             "version_id": h(vid), "rendition_id": h(I["rendition"]) if rendition else None, "plaintext_len": plen, "padding_len": len(padding), "size": None if rendition else size,
             "nonce_seed": h(seed), "metadata": r.canonical_json(meta).decode(), "header": h(hdr),
             "chunks": len(chunks), "blob_len": len(full), "blob_sha256": h(r.sha256(full))}
    if len(full) <= 4096:
        entry["blob"] = h(full)
    return entry, full


def ide1_file():
    cs = 1 << 16
    specs = [
        ("empty", 0, 0), ("one_byte", 1, 1), ("small", 3, 3), ("chunk_minus_one", cs - 1, cs - 1), ("chunk", cs, cs),
        ("chunk_plus_one", cs + 1, cs + 1), ("three_chunks", 2 * cs + 100, 2 * cs + 100),
    ]
    blobs = [blob(*s)[0] for s in specs]
    blobs.append(blob("three_chunks_other_version", 2 * cs + 100, 2 * cs + 100, version="version2")[0])
    blobs.append(blob("padded", 10, 10, padding=bytes(cs + 5))[0])
    blobs.append(blob("shift_20", 5, 5, shift=20)[0])
    blobs.append(blob("shift_24", 5, 5, shift=24)[0])
    blobs.append(blob("rendition", None, 700, rendition=True)[0])
    T = TREE
    return {
        "description": "IDE1 blobs (§5). Plaintext byte i is (31·i + 7) mod 256; `padding_len` zero bytes follow it. "
                       "The key chain wraps the version key under the file key, then file → folder → space root (epoch 3). "
                       "`blob` is given for small blobs; otherwise check `blob_sha256` against what the writer makes.",
        "tree": {k: h(v) for k, v in T.items()},
        "entry_id": h(IDS["entry"]),
        "blobs": blobs,
    }


def main():
    check_upstream(os.path.join(OUT, "upstream"))
    files = {
        "keys.json": keys_file(), "encoders.json": encoders_file(), "wraps.json": wraps_file(), "seals.json": seals_file(),
        "slots.json": slots_file(), "kdf.json": kdf_file(), "recovery.json": recovery_file(), "codes.json": codes_file(),
        "names.json": names_file(), "metadata.json": metadata_file(), "ide1.json": ide1_file(),
    }
    files["negative.json"] = negative_vectors(sys.modules[__name__])
    changed = []
    for name, data in files.items():
        text = json.dumps(data, indent=1, ensure_ascii=False) + "\n"
        path = os.path.join(OUT, name)
        old = open(path, encoding="utf-8").read() if os.path.exists(path) else None
        if old != text:
            changed.append(name)
            if "--check" not in sys.argv:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
    if "--check" in sys.argv and changed:
        sys.exit("vectors out of date: " + ", ".join(changed))
    print("ok" if not changed else "wrote " + ", ".join(changed))


if __name__ == "__main__":
    main()
