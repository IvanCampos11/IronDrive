//! This browser as a device (§12.2.3), and pairing (§11.2).

use irondrive_crypto::codes;
use irondrive_crypto::records::PublicKeys;
use irondrive_crypto::seal::KemSecretKey;
use irondrive_crypto::sign::SigningKey;
use irondrive_crypto::{Error, Id, Key};
use serde_json::json;
use wasm_bindgen::prelude::*;

use super::json::{bad, bytes, keys_from, keys_json, pairing_secret, parse, text};
use super::Vault;
use crate::b64;
use crate::js;

pub(super) struct DeviceKeys {
    pub(super) sig_seed: Key,
    pub(super) signing: SigningKey,
    pub(super) kem: KemSecretKey,
    /// The pairing secret `R` (§11.2).
    pub(super) r: [u8; 32],
}

impl DeviceKeys {
    pub(super) fn from_seeds(sig_seed: Key, kem_seed: Key) -> Result<Self, JsError> {
        let r = Key::generate().map_err(js)?;
        Ok(DeviceKeys {
            signing: SigningKey::from_seed(&sig_seed),
            sig_seed,
            kem: KemSecretKey::from_seed(kem_seed).map_err(js)?,
            r: *r.as_bytes(),
        })
    }

    pub(super) fn public_keys(&self) -> PublicKeys {
        PublicKeys {
            sig: self.signing.verifying_key(),
            kem: self.kem.public_key().clone(),
        }
    }
}

impl Drop for DeviceKeys {
    fn drop(&mut self) {
        self.r = [0; 32];
    }
}

#[wasm_bindgen]
impl Vault {
    // --- This browser as a device (§12.2.3) ---

    /// New device keys for this browser. Returns `keys` JSON.
    #[wasm_bindgen(js_name = newDevice)]
    pub fn new_device(&mut self) -> Result<String, JsError> {
        let device =
            DeviceKeys::from_seeds(Key::generate().map_err(js)?, Key::generate().map_err(js)?)?;
        let keys = keys_json(&device.public_keys()).to_string();
        self.device = Some(device);
        Ok(keys)
    }

    /// The device's two seeds (64 bytes), to store encrypted. The only
    /// method that returns secret bytes.
    #[wasm_bindgen(js_name = deviceSeeds)]
    pub fn device_seeds(&self) -> Result<Vec<u8>, JsError> {
        let d = self.device()?;
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(d.sig_seed.as_bytes());
        out.extend_from_slice(d.kem.seed().as_bytes());
        Ok(out)
    }

    /// Load stored device seeds. Returns `keys` JSON.
    #[wasm_bindgen(js_name = loadDevice)]
    pub fn load_device(&mut self, seeds: &[u8]) -> Result<String, JsError> {
        if seeds.len() != 64 {
            return Err(JsError::new("malformed"));
        }
        let device = DeviceKeys::from_seeds(
            Key::from_slice(&seeds[..32]).map_err(js)?,
            Key::from_slice(&seeds[32..]).map_err(js)?,
        )?;
        let keys = keys_json(&device.public_keys()).to_string();
        self.device = Some(device);
        Ok(keys)
    }

    /// `{"kind": "browser", "keys", "certificate", "slot"}` for this device
    /// (setup's `device`, or approving itself).
    #[wasm_bindgen(js_name = selfApproval)]
    pub fn self_approval(
        &self,
        device_id: &str,
        name: &str,
        created_at: f64,
    ) -> Result<String, JsError> {
        let keys = self.device()?.public_keys();
        let mut body = self.approval_for(device_id, name, &keys, created_at)?;
        body["kind"] = json!("browser");
        body["keys"] = keys_json(&keys);
        Ok(body.to_string())
    }

    /// `{"certificate", "slot"}` approving another device with `keys` JSON.
    pub fn approval(
        &self,
        device_id: &str,
        name: &str,
        keys: &str,
        created_at: f64,
    ) -> Result<String, JsError> {
        let keys = keys_from(&parse(keys)?)?;
        Ok(self
            .approval_for(device_id, name, &keys, created_at)?
            .to_string())
    }

    // --- Pairing (§11.2) ---

    /// The new device's commitment to its keys and `R`.
    #[wasm_bindgen(js_name = pairingCommitment)]
    pub fn pairing_commitment(&self) -> Result<String, JsError> {
        let d = self.device()?;
        Ok(b64::encode(&codes::pairing_commitment(
            &d.public_keys(),
            &d.r,
        )))
    }

    /// `{"keys", "r"}` for the reveal step.
    #[wasm_bindgen(js_name = pairingReveal)]
    pub fn pairing_reveal(&self) -> Result<String, JsError> {
        let d = self.device()?;
        Ok(json!({ "keys": keys_json(&d.public_keys()), "r": b64::encode(&d.r) }).to_string())
    }

    /// The six digits on the new device's screen for the approver's nonce.
    #[wasm_bindgen(js_name = pairingDigits)]
    pub fn pairing_digits(&self, nonce: &str) -> Result<String, JsError> {
        let d = self.device()?;
        let n = pairing_secret(&b64::decode(nonce).ok_or_else(|| bad("nonce"))?)?;
        Ok(codes::format_pairing_digits(codes::pairing_digits(
            &d.public_keys(),
            &d.r,
            &n,
        )))
    }

    /// The QR payload on the new device's screen.
    #[wasm_bindgen(js_name = pairingQr)]
    pub fn pairing_qr(&self, pairing_id: &str) -> Result<Vec<u8>, JsError> {
        let id = Id::parse(pairing_id).map_err(js)?;
        Ok(codes::pairing_qr_payload(&id, &self.device()?.public_keys()).to_vec())
    }

    /// Approving side: check a revealed pairing (`GET …/pairing`) against
    /// its commitment and, if given, the scanned QR payload; returns the
    /// six digits for `nonce` (the one this client sent).
    #[wasm_bindgen(js_name = checkPairing)]
    pub fn check_pairing(
        &self,
        pairing: &str,
        nonce: &str,
        qr: Option<Vec<u8>>,
    ) -> Result<String, JsError> {
        let p = parse(pairing)?;
        let keys = keys_from(&p)?;
        let r = pairing_secret(&bytes(&p, "r")?)?;
        if !codes::check_pairing_commitment(&bytes(&p, "commitment")?, &keys, &r) {
            return Err(js(Error::Commitment));
        }
        if let Some(scanned) = qr {
            let id = Id::parse(text(&p, "pairing_id")?).map_err(js)?;
            if !codes::check_pairing_qr(&scanned, &id, &keys) {
                return Err(JsError::new("qr_mismatch"));
            }
        }
        let n = pairing_secret(&b64::decode(nonce).ok_or_else(|| bad("nonce"))?)?;
        Ok(codes::format_pairing_digits(codes::pairing_digits(
            &keys, &r, &n,
        )))
    }
}
