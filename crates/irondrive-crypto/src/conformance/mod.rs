//! Runs every test vector in `vectors/` against this crate (§19.2).
//!
//! Only built with the `hazmat` feature. The native tests call [`run_all`],
//! and the WASM build exposes it, so browsers check exactly the same bytes.
//! The vector files are compiled in.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use serde_json::Value;

use crate::encode::Id;
use crate::keys::Key;
use crate::records::PublicKeys;
use crate::seal::KemSecretKey;
use crate::sign::SigningKey;

mod files;
mod negative;
mod primitives;
mod readable;
mod upstream;

/// The vector files, by name.
pub const FILES: &[(&str, &str)] = &[
    ("keys.json", include_str!("../../vectors/keys.json")),
    ("encoders.json", include_str!("../../vectors/encoders.json")),
    ("wraps.json", include_str!("../../vectors/wraps.json")),
    ("seals.json", include_str!("../../vectors/seals.json")),
    ("slots.json", include_str!("../../vectors/slots.json")),
    ("kdf.json", include_str!("../../vectors/kdf.json")),
    ("recovery.json", include_str!("../../vectors/recovery.json")),
    ("codes.json", include_str!("../../vectors/codes.json")),
    ("names.json", include_str!("../../vectors/names.json")),
    ("metadata.json", include_str!("../../vectors/metadata.json")),
    ("ide1.json", include_str!("../../vectors/ide1.json")),
    ("negative.json", include_str!("../../vectors/negative.json")),
    (
        "upstream/xwing-draft-10.json",
        include_str!("../../vectors/upstream/xwing-draft-10.json"),
    ),
    (
        "upstream/concrete-hybrid-mlkem768-x25519.json",
        include_str!("../../vectors/upstream/concrete-hybrid-mlkem768-x25519.json"),
    ),
    (
        "upstream/hpke-pq-xwing.json",
        include_str!("../../vectors/upstream/hpke-pq-xwing.json"),
    ),
    (
        "upstream/rfc9180-base-x25519-sha256-aes256gcm.json",
        include_str!("../../vectors/upstream/rfc9180-base-x25519-sha256-aes256gcm.json"),
    ),
];

/// A vector that didn't pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// Which section.
    pub section: String,
    /// What went wrong.
    pub message: String,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.section, self.message)
    }
}

/// How many checks each section ran.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// `(section, checks)`.
    pub sections: Vec<(String, usize)>,
}

impl Report {
    /// All checks.
    pub fn total(&self) -> usize {
        self.sections.iter().map(|(_, n)| n).sum()
    }
}

pub(crate) type Check<T = ()> = core::result::Result<T, String>;

macro_rules! ensure {
    ($cond:expr, $($arg:tt)*) => {
        if !$cond {
            return Err(alloc::format!($($arg)*));
        }
    };
}
pub(crate) use ensure;

/// Run every vector. Stops at the first failure.
pub fn run_all() -> core::result::Result<Report, Failure> {
    let mut report = Report::default();
    let mut run = |section: &str, result: Check<usize>| match result {
        Ok(n) => {
            report.sections.push((section.to_string(), n));
            Ok(())
        }
        Err(message) => Err(Failure {
            section: section.to_string(),
            message,
        }),
    };
    let env = Env::load();
    let env = match env {
        Ok(env) => env,
        Err(message) => {
            return Err(Failure {
                section: "keys".into(),
                message,
            })
        }
    };
    run(
        "upstream: X-Wing draft",
        upstream::xwing(&env.file("upstream/xwing-draft-10.json")?),
    )?;
    run(
        "upstream: concrete hybrid KEM",
        upstream::hybrid(&env.file("upstream/concrete-hybrid-mlkem768-x25519.json")?),
    )?;
    run(
        "upstream: HPKE-PQ X-Wing",
        upstream::hpke_pq(&env.file("upstream/hpke-pq-xwing.json")?),
    )?;
    run(
        "upstream: RFC 9180",
        upstream::rfc9180(&env.file("upstream/rfc9180-base-x25519-sha256-aes256gcm.json")?),
    )?;
    run("keys", primitives::keys(&env))?;
    run("encoders", primitives::encoders(&env))?;
    run("wraps", primitives::wraps(&env))?;
    run("seals", primitives::seals(&env))?;
    run("slots", primitives::slots(&env))?;
    run("kdf", primitives::kdf(&env))?;
    run("recovery", readable::recovery(&env))?;
    run("codes", readable::codes(&env))?;
    run("names", readable::names(&env))?;
    run("metadata", readable::metadata(&env))?;
    run("ide1", files::ide1(&env))?;
    run("negative", negative::all(&env))?;
    Ok(report)
}

/// One account, device or other key holder from `keys.json`.
pub(crate) struct Ident {
    pub signing: SigningKey,
    pub kem: KemSecretKey,
    pub keys: PublicKeys,
}

/// Parsed files and the named IDs and keys.
pub(crate) struct Env {
    files: BTreeMap<&'static str, Value>,
    pub ids: BTreeMap<String, Id>,
    pub idents: BTreeMap<String, Ident>,
}

impl Env {
    fn load() -> Check<Env> {
        let mut files = BTreeMap::new();
        for (name, text) in FILES {
            let v: Value = serde_json::from_str(text).map_err(|e| format!("{name}: {e}"))?;
            files.insert(*name, v);
        }
        let keys = files.get("keys.json").ok_or("keys.json missing")?;
        let mut ids = BTreeMap::new();
        for (name, v) in obj(keys, "ids")? {
            ids.insert(
                name.clone(),
                Id::from_slice(&hex_decode(v.as_str().ok_or("id")?)?).map_err(|e| e.to_string())?,
            );
        }
        let mut idents = BTreeMap::new();
        for (name, v) in obj(keys, "identities")? {
            idents.insert(
                name.clone(),
                ident(&key(v, "sig_seed")?, &key(v, "kem_seed")?)?,
            );
        }
        let rec = &arr(
            files.get("recovery.json").ok_or("recovery.json missing")?,
            "keys",
        )?[0];
        idents.insert(
            "recovery".into(),
            ident(&key(rec, "ed25519_seed")?, &key(rec, "kem_seed")?)?,
        );
        Ok(Env { files, ids, idents })
    }

    pub(crate) fn file(&self, name: &str) -> core::result::Result<&Value, Failure> {
        self.files.get(name).ok_or_else(|| Failure {
            section: name.into(),
            message: "file missing".into(),
        })
    }

    pub(crate) fn get(&self, name: &str) -> Check<&Value> {
        self.files
            .get(name)
            .ok_or_else(|| format!("{name} missing"))
    }

    pub(crate) fn ident(&self, name: &str) -> Check<&Ident> {
        self.idents
            .get(name)
            .ok_or_else(|| format!("no identity {name}"))
    }

    pub(crate) fn id(&self, name: &str) -> Check<Id> {
        self.ids
            .get(name)
            .copied()
            .ok_or_else(|| format!("no id {name}"))
    }
}

fn ident(sig_seed: &Key, kem_seed: &Key) -> Check<Ident> {
    let signing = SigningKey::from_seed(sig_seed);
    let kem = KemSecretKey::from_seed(kem_seed.clone()).map_err(|e| e.to_string())?;
    let keys = PublicKeys {
        sig: signing.verifying_key(),
        kem: kem.public_key().clone(),
    };
    Ok(Ident { signing, kem, keys })
}

// --- JSON helpers ---

pub(crate) fn field<'a>(v: &'a Value, name: &str) -> Check<&'a Value> {
    v.get(name).ok_or_else(|| format!("missing field {name}"))
}

pub(crate) fn text<'a>(v: &'a Value, name: &str) -> Check<&'a str> {
    field(v, name)?
        .as_str()
        .ok_or_else(|| format!("{name} is not a string"))
}

pub(crate) fn hex_decode(s: &str) -> Check<Vec<u8>> {
    ensure!(s.len().is_multiple_of(2), "odd hex length");
    let digit = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(String::from("bad hex digit")),
    };
    s.as_bytes()
        .chunks(2)
        .map(|p| Ok((digit(p[0])? << 4) | digit(p[1])?))
        .collect()
}

pub(crate) fn hex(v: &Value, name: &str) -> Check<Vec<u8>> {
    hex_decode(text(v, name)?)
}

pub(crate) fn num(v: &Value, name: &str) -> Check<u64> {
    field(v, name)?
        .as_u64()
        .ok_or_else(|| format!("{name} is not a number"))
}

pub(crate) fn num32(v: &Value, name: &str) -> Check<u32> {
    u32::try_from(num(v, name)?).map_err(|_| format!("{name} too large"))
}

pub(crate) fn flag(v: &Value, name: &str) -> Check<bool> {
    field(v, name)?
        .as_bool()
        .ok_or_else(|| format!("{name} is not a bool"))
}

pub(crate) fn arr<'a>(v: &'a Value, name: &str) -> Check<&'a Vec<Value>> {
    field(v, name)?
        .as_array()
        .ok_or_else(|| format!("{name} is not a list"))
}

pub(crate) fn obj<'a>(v: &'a Value, name: &str) -> Check<&'a serde_json::Map<String, Value>> {
    field(v, name)?
        .as_object()
        .ok_or_else(|| format!("{name} is not an object"))
}

pub(crate) fn id(v: &Value, name: &str) -> Check<Id> {
    Id::from_slice(&hex(v, name)?).map_err(|_| format!("{name} is not an ID"))
}

pub(crate) fn opt_id(v: &Value, name: &str) -> Check<Option<Id>> {
    match field(v, name)? {
        Value::Null => Ok(None),
        _ => id(v, name).map(Some),
    }
}

pub(crate) fn key(v: &Value, name: &str) -> Check<Key> {
    Key::from_slice(&hex(v, name)?).map_err(|_| format!("{name} is not a key"))
}

pub(crate) fn fixed<const N: usize>(v: &Value, name: &str) -> Check<[u8; N]> {
    hex(v, name)?
        .try_into()
        .map_err(|_| format!("{name} is not {N} bytes"))
}

/// Compare bytes, showing where they differ.
pub(crate) fn same(what: &str, got: &[u8], want: &[u8]) -> Check {
    if got == want {
        return Ok(());
    }
    let at = got
        .iter()
        .zip(want)
        .position(|(a, b)| a != b)
        .unwrap_or(got.len().min(want.len()));
    Err(format!(
        "{what}: {} bytes, expected {}, first difference at byte {at}",
        got.len(),
        want.len()
    ))
}

/// Check that `result` failed with `code`.
pub(crate) fn fails<T>(what: &str, result: crate::Result<T>, code: &str) -> Check {
    match result {
        Ok(_) => Err(format!("{what}: accepted, expected {code}")),
        Err(e) if e.code() == code => Ok(()),
        Err(e) => Err(format!("{what}: got {}, expected {code}", e.code())),
    }
}

/// `Err` to a string.
pub(crate) fn ok<T>(what: &str, result: crate::Result<T>) -> Check<T> {
    result.map_err(|e| format!("{what}: {}", e.code()))
}
