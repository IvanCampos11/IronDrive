"""Write a seed corpus for the fuzz targets from the test vectors.

    python3 fuzz_seeds.py ../fuzz/corpus
"""

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "..", "vectors")


def load(name):
    with open(os.path.join(VECTORS, name), encoding="utf-8") as f:
        return json.load(f)


def write(root, target, data):
    d = os.path.join(root, target)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, hashlib.sha256(data).hexdigest()[:16]), "wb") as f:
        f.write(data)


def main(root):
    blobs = [bytes.fromhex(b["blob"]) for b in load("ide1.json")["blobs"] if "blob" in b]
    headers = [bytes.fromhex(b["header"]) for b in load("ide1.json")["blobs"]]
    for b in blobs + headers:
        write(root, "header", b)
        write(root, "checker", b"\x07" + b)
    for h in headers:
        k = int.from_bytes(h[76:78], "big")
        write(root, "key_chain", bytes(1) + h[12:44] + h[78:78 + k])
    for b in blobs:
        k = int.from_bytes(b[76:78], "big")
        write(root, "chunk_reader", (len(b) - 0).to_bytes(2, "big") + b"\x01" + b[-64:])
    for s in load("seals.json")["seals"]:
        info = bytes.fromhex(s["info"])
        write(root, "seal", bytes([len(info) % 64]) + info[: len(info) % 64] + bytes.fromhex(s["seal"]))
    for r in load("slots.json")["records"]:
        write(root, "slot", bytes([r["kind"]]) + bytes.fromhex(r["bytes"])[-200:])
    rec = load("recovery.json")
    for k in rec["display"] + rec["keys"]:
        write(root, "recovery_key", k["display"].encode())
    meta = load("metadata.json")
    for m in meta["encrypt"]:
        write(root, "metadata", m["json"].encode())
    for j in meta["non_canonical"]:
        write(root, "metadata", j.encode())
    for n in load("names.json")["encrypt"]:
        write(root, "names", n["name"].encode())
        write(root, "names", bytes.fromhex(n["enc_name"]))
    for e in load("encoders.json")["version_record"]:
        write(root, "encoders", bytes.fromhex(e["bytes"])[:160].ljust(128, b"\0"))
    keys = load("keys.json")
    for i in keys["identities"].values():
        write(root, "public_inputs", b"\x00" + bytes.fromhex(i["kem_pub"]))
        write(root, "public_inputs", b"\x00" + bytes.fromhex(i["sig_pub"]) + bytes(65) + b"message")
    for i in list(keys["ids"].values())[:4]:
        u = i[:8] + "-" + i[8:12] + "-" + i[12:16] + "-" + i[16:20] + "-" + i[20:]
        write(root, "public_inputs", u.encode())
    for w in load("wraps.json")["wraps"]:
        write(root, "public_inputs", bytes([w["kind"] - 1]) + bytes.fromhex(w["wrap"]))


if __name__ == "__main__":
    main(sys.argv[1])
