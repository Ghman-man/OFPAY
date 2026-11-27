//! OFPAY v1 canonical encoding, hashing and signing.
//! This crate owns the byte contract for Axum and Flutter. It has no HTTP, SQL,
//! clock or chain dependencies. Domain separation is a prefix of every signed
//! byte string; the canonical CBOR map keys are sorted per RFC 8949 §4.2.3.

use ciborium::value::{CanonicalValue, Value};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::Serialize;
use sha2::{Digest, Sha256};

pub mod vectors;

pub const SCHEMA_VERSION: u16 = 1;
pub const ALLOWANCE_DOMAIN: &str = "ofpay/allowance/v1";
pub const PAYMENT_DOMAIN: &str = "ofpay/payment/v1";
pub const WALLET_ID_DOMAIN: &str = "ofpay/wallet-id/v1";
pub const CHALLENGE_DOMAIN: &str = "ofpay/challenge/v1";
pub const CURRENCY: &str = "GHS";
pub const QR_HEADER: &[u8] = b"OFPAY1";
pub const QR_TARGET_BYTES: usize = 600;
pub const QR_HARD_CAP: usize = 800;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowanceMode {
    MultiSpend,
    SingleUse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Allowance {
    #[serde(rename = "v")]
    pub schema_version: u16,
    #[serde(rename = "ik", with = "serde_bytes")]
    pub issuer_key_id: Vec<u8>,
    #[serde(rename = "ai", with = "serde_bytes")]
    pub allowance_id: Vec<u8>,
    #[serde(rename = "n", with = "serde_bytes")]
    pub nonce: Vec<u8>,
    #[serde(rename = "w", with = "serde_bytes")]
    pub wallet_id: Vec<u8>,
    #[serde(rename = "di", with = "serde_bytes")]
    pub device_id: Vec<u8>,
    #[serde(rename = "k", with = "serde_bytes")]
    pub key_id: Vec<u8>,
    #[serde(rename = "am")]
    pub max_amount_minor: u64,
    #[serde(rename = "c")]
    pub currency: String,
    #[serde(rename = "nb")]
    pub not_before: i64,
    #[serde(rename = "ex")]
    pub expires_at: i64,
    #[serde(rename = "m")]
    pub mode: AllowanceMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Payment {
    #[serde(rename = "v")]
    pub schema_version: u16,
    #[serde(rename = "ai", with = "serde_bytes")]
    pub allowance_id: Vec<u8>,
    #[serde(rename = "an", with = "serde_bytes")]
    pub allowance_nonce: Vec<u8>,
    #[serde(rename = "ah", with = "serde_bytes")]
    pub allowance_hash: Vec<u8>,
    #[serde(rename = "sw", with = "serde_bytes")]
    pub sender_wallet_id: Vec<u8>,
    #[serde(rename = "sd", with = "serde_bytes")]
    pub sender_device_id: Vec<u8>,
    #[serde(rename = "sk", with = "serde_bytes")]
    pub sender_key_id: Vec<u8>,
    #[serde(rename = "rw", with = "serde_bytes")]
    pub recipient_wallet_id: Vec<u8>,
    #[serde(rename = "a")]
    pub amount_minor: u64,
    #[serde(rename = "c")]
    pub currency: String,
    #[serde(rename = "co")]
    pub counter: u64,
    #[serde(rename = "ct")]
    pub created_at_device: i64,
    #[serde(rename = "ex")]
    pub expires_at: i64,
    #[serde(rename = "cc")]
    pub chain_context: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WalletIdQr {
    #[serde(rename = "v")]
    pub schema_version: u16,
    #[serde(rename = "w", with = "serde_bytes")]
    pub wallet_id: Vec<u8>,
    #[serde(rename = "di", with = "serde_bytes")]
    pub device_id: Vec<u8>,
    #[serde(rename = "k", with = "serde_bytes")]
    pub key_id: Vec<u8>,
    #[serde(rename = "ex")]
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Challenge {
    #[serde(rename = "v")]
    pub schema_version: u16,
    #[serde(rename = "u", with = "serde_bytes")]
    pub user_id: Vec<u8>,
    #[serde(rename = "di", with = "serde_bytes")]
    pub device_id: Vec<u8>,
    #[serde(rename = "pk", with = "serde_bytes")]
    pub public_key: Vec<u8>,
    #[serde(rename = "ch", with = "serde_bytes")]
    pub challenge: Vec<u8>,
}

/// Reasons the engine can emit. Axum maps these to the API error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineError {
    PayloadMalformed,
    SchemaUnsupported,
    SignatureInvalid,
    TxIdMismatch,
    AmountInvalid,
    AllowanceMismatch,
    RecipientUnknown,
    Expired,
    DuplicateTxDifferentPayload,
    CounterReplay,
    AllowanceExhausted,
    IdempotencyConflict,
    DuplicateTx,
}

impl EngineError {
    pub fn api_code(self) -> &'static str {
        match self {
            Self::PayloadMalformed => "PAYLOAD_MALFORMED",
            Self::SchemaUnsupported => "SCHEMA_UNSUPPORTED",
            Self::SignatureInvalid => "SIGNATURE_INVALID",
            Self::TxIdMismatch => "TX_ID_MISMATCH",
            Self::AmountInvalid => "AMOUNT_INVALID",
            Self::AllowanceMismatch => "ALLOWANCE_MISMATCH",
            Self::RecipientUnknown => "RECIPIENT_UNKNOWN",
            Self::Expired => "EXPIRED",
            Self::DuplicateTxDifferentPayload => "DUPLICATE_TX_DIFFERENT_PAYLOAD",
            Self::CounterReplay => "COUNTER_REPLAY",
            Self::AllowanceExhausted => "ALLOWANCE_EXHAUSTED",
            Self::IdempotencyConflict => "IDEMPOTENCY_CONFLICT",
            Self::DuplicateTx => "DUPLICATE_TX",
        }
    }
}

pub trait Signable: Serialize {
    fn schema_version(&self) -> u16;
    fn domain(&self) -> &'static str;
}

macro_rules! impl_signable {
    ($type:ty, $domain:expr) => {
        impl Signable for $type {
            fn schema_version(&self) -> u16 {
                self.schema_version
            }
            fn domain(&self) -> &'static str {
                $domain
            }
        }
    };
}

impl_signable!(Allowance, ALLOWANCE_DOMAIN);
impl_signable!(Payment, PAYMENT_DOMAIN);
impl_signable!(WalletIdQr, WALLET_ID_DOMAIN);
impl_signable!(Challenge, CHALLENGE_DOMAIN);

/// Sorts CBOR map keys by their canonical encoding (RFC 8949 §4.2.3).
fn canonicalize(value: &mut Value) {
    match value {
        Value::Map(entries) => {
            for (_, child) in entries.iter_mut() {
                canonicalize(child);
            }
            entries.sort_by(|(a, _), (b, _)| {
                CanonicalValue::from(a.clone()).cmp(&CanonicalValue::from(b.clone()))
            });
        }
        Value::Array(items) => {
            for item in items {
                canonicalize(item);
            }
        }
        _ => {}
    }
}

/// Domain-prefixed canonical CBOR: the exact byte string that is signed and hashed.
pub fn signing_bytes<T: Signable>(value: &T) -> Result<Vec<u8>, EngineError> {
    if value.schema_version() != SCHEMA_VERSION {
        return Err(EngineError::SchemaUnsupported);
    }
    let mut dynamic = Value::serialized(value).map_err(|_| EngineError::PayloadMalformed)?;
    canonicalize(&mut dynamic);
    let mut bytes = value.domain().as_bytes().to_vec();
    ciborium::ser::into_writer(&dynamic, &mut bytes).map_err(|_| EngineError::PayloadMalformed)?;
    Ok(bytes)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Canonical transaction id: SHA-256 of the same domain-prefixed bytes that are signed.
pub fn tx_id(payment: &Payment) -> Result<String, EngineError> {
    Ok(hex::encode(sha256(&signing_bytes(payment)?)))
}

/// Hash of the signed allowance, bound into every payment for offline verification.
pub fn allowance_hash(allowance: &Allowance) -> Result<[u8; 32], EngineError> {
    Ok(sha256(&signing_bytes(allowance)?))
}

/// Compact 8-byte key id derived from the Ed25519 public key (P1-3).
pub fn key_id(public_key: &[u8; 32]) -> [u8; 8] {
    let hash = sha256(public_key);
    let mut id = [0u8; 8];
    id.copy_from_slice(&hash[..8]);
    id
}

pub fn sign<T: Signable>(key: &SigningKey, value: &T) -> Result<[u8; 64], EngineError> {
    Ok(key.sign(&signing_bytes(value)?).to_bytes())
}

pub fn verify<T: Signable>(
    key: &VerifyingKey,
    value: &T,
    signature: &[u8; 64],
) -> Result<(), EngineError> {
    key.verify_strict(&signing_bytes(value)?, &Signature::from_bytes(signature))
        .map_err(|_| EngineError::SignatureInvalid)
}

pub fn sign_with_seed<T: Signable>(seed: &[u8; 32], value: &T) -> Result<[u8; 64], EngineError> {
    sign(&SigningKey::from_bytes(seed), value)
}

pub fn verify_with_public<T: Signable>(
    public_key: &[u8; 32],
    value: &T,
    signature: &[u8; 64],
) -> Result<(), EngineError> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| EngineError::SignatureInvalid)?;
    verify(&key, value, signature)
}

/// Backend-side structural and business checks. State and balance checks stay in Postgres.
pub fn validate_payment(
    payment: &Payment,
    allowance: &Allowance,
    server_now: i64,
    last_counter: u64,
    consumed_minor: u64,
) -> Result<(), EngineError> {
    signing_bytes(payment)?;
    signing_bytes(allowance)?;
    if payment.amount_minor == 0 || payment.currency != CURRENCY || allowance.currency != CURRENCY {
        return Err(EngineError::AmountInvalid);
    }
    if payment.allowance_id != allowance.allowance_id
        || payment.allowance_nonce != allowance.nonce
        || payment.allowance_hash != allowance_hash(allowance)?.to_vec()
    {
        return Err(EngineError::AllowanceMismatch);
    }
    if payment.counter <= last_counter {
        return Err(EngineError::CounterReplay);
    }
    if server_now >= payment.expires_at || server_now >= allowance.expires_at {
        return Err(EngineError::Expired);
    }
    let remaining = allowance
        .max_amount_minor
        .checked_sub(consumed_minor)
        .ok_or(EngineError::AllowanceExhausted)?;
    if payment.amount_minor > remaining
        || (allowance.mode == AllowanceMode::SingleUse && consumed_minor > 0)
    {
        return Err(EngineError::AllowanceExhausted);
    }
    Ok(())
}

/// Full offline payment QR: header + canonical payment, allowance and both signatures.
pub fn encode_qr(
    payment: &Payment,
    payment_signature: &[u8; 64],
    allowance: &Allowance,
    allowance_signature: &[u8; 64],
) -> Result<Vec<u8>, EngineError> {
    let envelope = Value::Array(vec![
        Value::Bytes(signing_bytes(payment)?),
        Value::Bytes(payment_signature.to_vec()),
        Value::Bytes(signing_bytes(allowance)?),
        Value::Bytes(allowance_signature.to_vec()),
    ]);
    let mut bytes = QR_HEADER.to_vec();
    ciborium::ser::into_writer(&envelope, &mut bytes).map_err(|_| EngineError::PayloadMalformed)?;
    if bytes.len() > QR_HARD_CAP {
        return Err(EngineError::PayloadMalformed);
    }
    Ok(bytes)
}
