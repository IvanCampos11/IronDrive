"""Check the Python reference implementation against the upstream vectors,
before it's trusted to produce ours."""

import json
import os

import refimpl as r
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305


def load(dirpath, name):
    with open(os.path.join(dirpath, name), encoding="utf-8") as f:
        return json.load(f)["vectors"]


def b(x):
    return bytes.fromhex(x)


def check_upstream(dirpath):
    for v in load(dirpath, "xwing-draft-10.json"):
        assert r.xwing_public_key(b(v["sk"])) == b(v["pk"]), "X-Wing public key"
        ss, ct = r.xwing_encaps(b(v["pk"]), b(v["eseed"]))
        assert ct == b(v["ct"]) and ss == b(v["ss"]), "X-Wing encapsulation"
        assert r.xwing_decaps(b(v["sk"]), ct) == ss, "X-Wing decapsulation"

    for v in load(dirpath, "concrete-hybrid-mlkem768-x25519.json"):
        assert r.xwing_public_key(b(v["decapsulation_key"])) == b(v["encapsulation_key"])
        ss, ct = r.xwing_encaps(b(v["encapsulation_key"]), b(v["randomness"]))
        assert ct == b(v["ciphertext"]) and ss == b(v["shared_secret"]), "hybrid encapsulation"
        assert r.xwing_decaps(b(v["decapsulation_key"]), ct) == ss

    pq = [v for v in load(dirpath, "hpke-pq-xwing.json") if v["kdf_id"] == 1]
    assert pq, "no HKDF-SHA256 vector for X-Wing"
    for v in pq:
        assert r.xwing_public_key(b(v["skRm"])) == b(v["pkRm"])
        ss, enc = r.xwing_encaps(b(v["pkRm"]), b(v["ikmE"]))
        assert enc == b(v["enc"]) and ss == b(v["shared_secret"]), "HPKE-PQ encapsulation"
        check_schedule(v, ss, ChaCha20Poly1305, 32)

    for v in load(dirpath, "rfc9180-base-x25519-sha256-aes256gcm.json"):
        check_schedule(v, b(v["shared_secret"]), AESGCM, 32)


def check_schedule(v, ss, aead, nk):
    key, base_nonce, exporter = r.hpke_key_schedule(v["kem_id"], v["kdf_id"], v["aead_id"], ss, b(v["info"]), nk)
    assert key == b(v["key"]) and base_nonce == b(v["base_nonce"]) and exporter == b(v["exporter_secret"]), "key schedule"
    for seq, e in enumerate(v["encryptions"]):
        nonce = r.hpke_nonce(base_nonce, seq)
        if "nonce" in e:
            assert nonce == b(e["nonce"])
        assert aead(key).encrypt(nonce, b(e["pt"]), b(e["aad"])) == b(e["ct"]), "encryption %d" % seq
    for e in v["exports"]:
        out = r.hpke_export(v["kem_id"], v["kdf_id"], v["aead_id"], exporter, b(e["exporter_context"]), e["L"])
        assert out == b(e["exported_value"]), "export"
