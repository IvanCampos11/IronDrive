"""Reference implementation of the IronDrive E2EE formats, in Python.

Written from docs/design/e2ee.md, not from the Rust crate, so the test
vectors it produces are a second, independent check of every byte.

Needs Python 3.10+, `cryptography` (41 or later) and `kyber-py` 1.2.0 (pure
Python ML-KEM, FIPS 203). Argon2id comes from Node.js 24.7 or later
(`crypto.argon2Sync`), only for the password KDF vectors.
"""

import hashlib
import hmac
import json
import struct
import subprocess
import unicodedata

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from kyber_py.ml_kem import ML_KEM_768

# --- Encoding (§4.9, §4.10) ---


def u8(v):
    return struct.pack(">B", v)


def u16(v):
    return struct.pack(">H", v)


def u32(v):
    return struct.pack(">I", v)


def u64(v):
    return struct.pack(">Q", v)


def var(b):
    return u32(len(b)) + b


NIL = bytes(16)


def sha256(b):
    return hashlib.sha256(b).digest()


# --- HKDF-SHA256 (RFC 5869) and AEADs ---


def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]


def hkdf(ikm, salt, info, n=32):
    return hkdf_expand(hkdf_extract(salt, ikm), info, n)


def aes_gcm(key, nonce, pt, aad):
    return AESGCM(key).encrypt(nonce, pt, aad)


def aes_gcm_open(key, nonce, ct, aad):
    return AESGCM(key).decrypt(nonce, ct, aad)


# --- X-Wing (draft-connolly-cfrg-xwing-kem-10) ---

XWING_LABEL = b"\\.//^\\"


def x25519_pub(sk):
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes_raw()


def x25519(sk, pk):
    return X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))


def xwing_expand(sk):
    expanded = hashlib.shake_256(sk).digest(96)
    pk_m, sk_m = ML_KEM_768._keygen_internal(expanded[0:32], expanded[32:64])
    sk_x = expanded[64:96]
    return sk_m, sk_x, pk_m, x25519_pub(sk_x)


def xwing_public_key(sk):
    _, _, pk_m, pk_x = xwing_expand(sk)
    return pk_m + pk_x


def xwing_combiner(ss_m, ss_x, ct_x, pk_x):
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def xwing_encaps(pk, eseed):
    pk_m, pk_x = pk[:1184], pk[1184:]
    ek_x = eseed[32:64]
    ct_x = x25519_pub(ek_x)
    ss_x = x25519(ek_x, pk_x)
    ss_m, ct_m = ML_KEM_768._encaps_internal(pk_m, eseed[0:32])
    return xwing_combiner(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x


def xwing_decaps(sk, ct):
    sk_m, sk_x, _, pk_x = xwing_expand(sk)
    ct_m, ct_x = ct[:1088], ct[1088:]
    ss_m = ML_KEM_768.decaps(sk_m, ct_m)
    return xwing_combiner(ss_m, x25519(sk_x, ct_x), ct_x, pk_x)


# --- HPKE base mode (RFC 9180), two-stage KDF ---


def hpke_suite(kem_id, kdf_id, aead_id):
    return b"HPKE" + u16(kem_id) + u16(kdf_id) + u16(aead_id)


def labeled_extract(suite, salt, label, ikm):
    return hkdf_extract(salt, b"HPKE-v1" + suite + label + ikm)


def labeled_expand(suite, prk, label, info, n):
    return hkdf_expand(prk, u16(n) + b"HPKE-v1" + suite + label + info, n)


def hpke_key_schedule(kem_id, kdf_id, aead_id, shared_secret, info, nk):
    assert kdf_id == 1, "only HKDF-SHA256"
    suite = hpke_suite(kem_id, kdf_id, aead_id)
    psk_id_hash = labeled_extract(suite, b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(suite, b"", b"info_hash", info)
    context = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(suite, shared_secret, b"secret", b"")
    key = labeled_expand(suite, secret, b"key", context, nk)
    base_nonce = labeled_expand(suite, secret, b"base_nonce", context, 12)
    exporter = labeled_expand(suite, secret, b"exp", context, 32)
    return key, base_nonce, exporter


def hpke_export(kem_id, kdf_id, aead_id, exporter, context, n):
    return labeled_expand(hpke_suite(kem_id, kdf_id, aead_id), exporter, b"sec", context, n)


def hpke_nonce(base_nonce, seq):
    return bytes(a ^ b for a, b in zip(base_nonce, seq.to_bytes(12, "big")))


def aead_for(aead_id):
    return {1: AESGCM, 2: AESGCM, 3: ChaCha20Poly1305}[aead_id]


# --- Seal v2 (§4.7) ---

KEM_XWING, KDF_HKDF_SHA256, AEAD_AES_256_GCM = 0x647A, 0x0001, 0x0002


def seal(pk, info, pt, eseed):
    ss, enc = xwing_encaps(pk, eseed)
    key, nonce, _ = hpke_key_schedule(KEM_XWING, KDF_HKDF_SHA256, AEAD_AES_256_GCM, ss, info, 32)
    ct = aes_gcm(key, nonce, pt, b"")
    return b"\x02" + u16(KEM_XWING) + u16(KDF_HKDF_SHA256) + u16(AEAD_AES_256_GCM) + enc + ct


def open_seal(sk, info, s):
    assert s[:7] == b"\x02" + u16(KEM_XWING) + u16(1) + u16(2)
    ss = xwing_decaps(sk, s[7:1127])
    key, nonce, _ = hpke_key_schedule(KEM_XWING, 1, 2, ss, info, 32)
    return aes_gcm_open(key, nonce, s[1127:], b"")


def seal_signature_message(info, s):
    return b"irondrive/v1/seal-sig" + var(info) + var(s)


# --- Ed25519 with sig_alg (§3.3) ---


def ed25519_pub(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()


def sign(seed, msg):
    return b"\x01" + Ed25519PrivateKey.from_private_bytes(seed).sign(msg)


class Identity:
    """An Ed25519 key and an X-Wing key, each from a 32-byte seed."""

    def __init__(self, sig_seed, kem_seed):
        self.sig_seed, self.kem_seed = sig_seed, kem_seed
        self.sig_pub = ed25519_pub(sig_seed)
        self.kem_pub = xwing_public_key(kem_seed)

    def keys(self):
        """sig_alg ‖ sig_pub ‖ kem_id ‖ kem_pub."""
        return u8(1) + self.sig_pub + u16(KEM_XWING) + self.kem_pub


# --- Seal infos (§4.8) and records (§4.10) ---


def envelope_info(space_id, epoch, recipient_type, recipient_id, recipient_key_version):
    return b"irondrive/v1/envelope" + space_id + u64(epoch) + u8(recipient_type) + recipient_id + u32(recipient_key_version)


def group_key_info(group_id, group_epoch, user_id, key_version):
    return b"irondrive/v1/group-key" + group_id + u64(group_epoch) + user_id + u32(key_version)


def device_slot_info(user_id, device_id, ark_version):
    return b"irondrive/v1/slot/device" + user_id + device_id + u32(ark_version)


def recovery_slot_info(user_id, recovery_id, ark_version):
    return b"irondrive/v1/slot/recovery" + user_id + recovery_id + u32(ark_version)


def contact_slot_info(user_id, contact_id, contact_key_version, ark_version):
    return b"irondrive/v1/slot/contact" + user_id + contact_id + u32(contact_key_version) + u32(ark_version)


def org_slot_info(user_id, escrow_key_id, ark_version):
    return b"irondrive/v1/slot/org" + user_id + escrow_key_id + u32(ark_version)


def link_info(link_id, node_id, node_key_version):
    return b"irondrive/v1/link" + link_id + node_id + u32(node_key_version)


def bundle(user_id, key_version, ident, created_at):
    return b"irondrive/v1/bundle" + user_id + u32(key_version) + ident.keys() + u64(created_at)


def key_continuity(user_id, old_key_version, new_bundle):
    return b"irondrive/v1/key-continuity" + user_id + u32(old_key_version) + var(new_bundle)


def slot_record(slot_id, user_id, kind, ark_version, recipient_id, recipient_key_version, kem_id, sealed, device):
    return (
        b"irondrive/v1/account-slot" + slot_id + user_id + u8(kind) + u32(ark_version)
        + recipient_id + u32(recipient_key_version) + u16(kem_id) + var(sealed) + device
    )


def device_cert(user_id, device_id, ident, name, created_at):
    return b"irondrive/v1/device-cert" + user_id + device_id + ident.keys() + var(name.encode()) + u64(created_at)


def genesis(space_id, owner_type, owner_id, creator_id, creator_key_version, created_at):
    return b"irondrive/v1/genesis" + space_id + u8(owner_type) + owner_id + creator_id + u32(creator_key_version) + u64(created_at)


def version_record(entry_id, version_id, previous, ct_sha, meta_sha, device_id, source):
    return b"irondrive/v1/version" + entry_id + version_id + (previous or NIL) + ct_sha + meta_sha + device_id + (source or NIL)


def rendition_record(version_id, rendition_id, blob_sha):
    return b"irondrive/v1/rendition" + version_id + rendition_id + blob_sha


def contact_record(user_id, contact_id, contact_key_version, wait_days, created_at):
    return b"irondrive/v1/contact" + user_id + contact_id + u32(contact_key_version) + u32(wait_days) + u64(created_at)


def contact_acceptance(user_id, contact_id, accepted_at):
    return b"irondrive/v1/accept-contact" + user_id + contact_id + u64(accepted_at)


def recovery_challenge(user_id, recovery_id, challenge):
    assert len(challenge) == 32
    return b"irondrive/v1/recovery-challenge" + user_id + recovery_id + challenge


# --- Wraps (§4.6) ---


def wrap_ad(kind, child_id, child_kv, parent_id, parent_kv):
    return u8(kind) + child_id + u32(child_kv) + parent_id + u32(parent_kv)


def wrap(parent_key, child_key, ad, salt, nonce):
    k = hkdf(parent_key, salt, b"irondrive/v1/wrap")
    return salt + nonce + aes_gcm(k, nonce, child_key, ad)


def unwrap(parent_key, w, ad):
    k = hkdf(parent_key, w[:16], b"irondrive/v1/wrap")
    return aes_gcm_open(k, w[16:28], w[28:], ad)


# --- Subkeys (§4.5) and password KDF v1 (§11.3, §4.10) ---


def content_key(vk, nonce_seed):
    return hkdf(vk, nonce_seed, b"irondrive/v1/content")


def metadata_key(vk, salt):
    assert len(salt) == 16
    return hkdf(vk, salt, b"irondrive/v1/meta")


def commitment_key(vk):
    return hkdf(vk, b"", b"irondrive/v1/commit")


def argon2id_v1(password, salt):
    """Argon2id, 64 MiB, t=3, p=1, 64 bytes, through Node's crypto.argon2Sync."""
    script = (
        "const c=require('crypto');const [p,s]=process.argv.slice(1);"
        "process.stdout.write(c.argon2Sync('argon2id',{message:Buffer.from(p,'hex'),"
        "nonce:Buffer.from(s,'hex'),parallelism:1,tagLength:64,memory:65536,passes:3}).toString('hex'))"
    )
    out = subprocess.check_output(["node", "-e", script, password.hex(), salt.hex()])
    return bytes.fromhex(out.decode())


def password_keys(password, salt):
    out = argon2id_v1(unicodedata.normalize("NFC", password).encode(), salt)
    auth = hkdf(out[:32], b"", b"irondrive/v1/auth-key")
    slot = hkdf(out[32:], b"", b"irondrive/v1/password-slot")
    return out, auth, slot


def password_slot_ad(user_id, slot_id, ark_version):
    return wrap_ad(6, user_id, ark_version, slot_id, 1)


# --- Recovery key v2 (§11.1) ---

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def recovery_checksum(secret):
    return sha256(b"irondrive recovery key" + secret)[:2]


def recovery_display(secret):
    raw = secret + recovery_checksum(secret)
    n = int.from_bytes(raw, "big")
    chars = "".join(CROCKFORD[(n >> (5 * i)) & 31] for i in reversed(range(48)))
    return "-".join(chars[i : i + 4] for i in range(0, 48, 4))


def recovery_parse(text):
    """The secret of a typed key, or None for a typo (#118 rules)."""
    table = {c: i for i, c in enumerate(CROCKFORD)}
    values = []
    for c in text:
        if c.isspace() or c == "-":
            continue
        c = {"O": "0", "I": "1", "L": "1"}.get(c.upper(), c.upper())
        if c not in table:
            return None
        values.append(table[c])
    if len(values) != 48:
        return None
    raw = sum(v << (5 * (47 - i)) for i, v in enumerate(values)).to_bytes(30, "big")
    return raw[:28] if recovery_checksum(raw[:28]) == raw[28:] else None


def recovery_derive(secret, user_id, salt):
    kem_seed = hkdf(secret, salt, b"irondrive/recovery/v2/kem" + user_id)
    ed_seed = hkdf(secret, salt, b"irondrive/recovery/v2/ed25519" + user_id)
    return kem_seed, ed_seed


# --- Safety and pairing codes (§9, §11.2) ---


def safety_hash(user_id, ident):
    return hashlib.sha512(b"irondrive/v1/safety-code" + user_id + ident.keys()).digest()


def escrow_hash(ident):
    return hashlib.sha512(b"irondrive/v1/escrow-code" + u16(KEM_XWING) + ident.kem_pub).digest()


def code_groups(h):
    return [int.from_bytes(h[4 * i : 4 * i + 4], "big") % 10000 for i in range(12)]


def code_display(h):
    return " ".join("%04d" % g for g in code_groups(h))


def qr_payload(ident_id, h32):
    return b"\x01" + ident_id + h32[:32]


def pairing_commitment(keys, r):
    return sha256(b"irondrive/v1/pairing-commit" + keys + r)


def pairing_digits(keys, r, n):
    return int.from_bytes(sha256(b"irondrive/v1/pairing-code" + keys + r + n)[:4], "big") % 1_000_000


def pairing_qr(pairing_id, keys):
    return qr_payload(pairing_id, sha256(b"irondrive/v1/pairing-qr" + keys))


# --- Names (§6.1, §6.2, §4.10) ---


def nfc(name):
    return unicodedata.normalize("NFC", name)


def name_ad(entry_id, parent_id, parent_kv):
    return entry_id + parent_id + u32(parent_kv)


def encrypt_name_raw(folder_key, ad, padded, salt, nonce):
    k = hkdf(folder_key, salt, b"irondrive/v1/name")
    return salt + nonce + aes_gcm(k, nonce, padded, ad)


def pad_name(name_bytes):
    return name_bytes + bytes(-len(name_bytes) % 32)


def name_mac_key(first_folder_key):
    return hkdf(first_folder_key, b"", b"irondrive/v1/name-mac")


def name_mac(key, name):
    return hmac.new(key, b"irondrive/v1/name-mac" + var(nfc(name).encode()), hashlib.sha256).digest()


# --- Metadata (§6.3, §4.10) ---

META_NONCE = bytes(11) + b"\x01"


def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def meta_ad(entry_id, version_id):
    return b"irondrive/v1/meta" + entry_id + version_id


def encrypt_meta(vk, entry_id, version_id, json_bytes, salt):
    """enc_meta = salt (16) ‖ AES-256-GCM(HKDF(VK, salt, meta), 00…01, json, ad)."""
    return salt + aes_gcm(metadata_key(vk, salt), META_NONCE, json_bytes, meta_ad(entry_id, version_id))


# --- IDE1 (§5) ---


def chain_record(kind, child_id, child_kv, parent_id, parent_kv, w):
    assert len(w) == 76
    return u8(kind) + child_id + u32(child_kv) + parent_id + u32(parent_kv) + w


def ide1_header(key, entry_id, version_id, shift, rendition, chain, meta_json, nonce_seed, meta_salt):
    enc_meta = encrypt_meta(key, entry_id, version_id, meta_json, meta_salt)
    h = 114 + len(chain) + len(enc_meta)
    hdr = (
        b"IDE1" + u8(1) + u8(1) + u8(shift) + u8(1 if rendition else 0) + u32(h)
        + entry_id + version_id + nonce_seed + u16(len(chain)) + chain + u32(len(enc_meta)) + enc_meta
    )
    hdr += hmac.new(commitment_key(key), hdr, hashlib.sha256).digest()
    assert len(hdr) == h
    return hdr


def chunk_nonce(i, last):
    return u64(i) + b"\x00\x00\x00" + u8(1 if last else 0)


def ide1_chunks(key, header, nonce_seed, shift, plaintext):
    """The stored chunks, in the shortest layout."""
    aad = sha256(header)
    ck = content_key(key, nonce_seed)
    cs = 1 << shift
    n = max(1, -(-len(plaintext) // cs))
    return [aes_gcm(ck, chunk_nonce(i, i == n - 1), plaintext[i * cs : (i + 1) * cs], aad) for i in range(n)]
