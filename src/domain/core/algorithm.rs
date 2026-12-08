//! The algorithm a template fixes, as the model sees it.
//!
//! The API's `AlgorithmDetails` has 44 arms, each with its own parameters.
//! The model keeps what something here interprets:
//! - every parameter of the algorithms a provider of this crate serves
//!   (AES-GCM/CBC/CTR, ChaCha20-Poly1305, ECDSA, Ed25519, ML-DSA);
//! - the parameters that fix the shape of the key material of the
//!   algorithms whose material a transform may reuse (`material_profile`);
//! - for every other arm, only its name.
//!
//! What the C API reports about a template (every arm, every parameter) is
//! the published catalog entry, which `wire::catalog` keeps at the edge.
//! Enums are the model's own (`vocabulary`); unknown values are refused
//! where the catalog is read.

use super::vocabulary::{
    EllipticCurve, Ed25519Variant, HashAlgorithm, MlDsaParameterSet, MlKemParameterSet, PaddingScheme,
    SignatureFormat,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Algorithm {
    AesGcm { key_bits: u32, iv_bits: u32, tag_bits: u32 },
    AesCbc { key_bits: u32, iv_bits: u32, padding: PaddingScheme },
    AesCtr { key_bits: u32, nonce_bits: u32, counter_bits: u32 },
    ChaCha20Poly1305 { nonce_bits: u32, block_counter_bits: u32, extended_nonce: bool },
    /// `hash` hashes the message; `Unspecified` for a template that signs
    /// a caller's digest.
    Ecdsa { curve: EllipticCurve, hash: HashAlgorithm, signature_format: SignatureFormat, deterministic: bool },
    Ed25519 { variant: Ed25519Variant },
    MlDsa { parameter_set: MlDsaParameterSet, deterministic: bool },

    // Interpreted for their key material only.
    AesCcm { key_bits: u32 },
    AesKeyWrap { key_bits: u32 },
    /// `key_bits` is the total of both XTS keys.
    AesXts { key_bits: u32 },
    Ed448,
    MlKem { parameter_set: MlKemParameterSet },
    RsaPss { modulus_bits: u32 },
    RsaPkcs1v15 { modulus_bits: u32 },
    RsaOaep { modulus_bits: u32 },
    X25519,
    X448,
    Ecdh { curve: EllipticCurve },

    /// An algorithm nothing here interprets, by the name of its API arm
    /// (`"hmac"`, `"argon2"`, ...).
    Other(&'static str),
}

/// The family and shape of a key's material: two templates whose material
/// profiles are equal can use the same key bytes (a transform that retains
/// them). Go: `keyMaterialProfile`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterialProfile {
    pub family: &'static str,
    pub shape: String,
}

impl Algorithm {
    /// The material profile, or `None` for an algorithm whose material is
    /// never reused. Shapes name enum values by their API number, as Go's do.
    pub fn material_profile(&self) -> Option<MaterialProfile> {
        let p = |family, shape: String| Some(MaterialProfile { family, shape });
        match self {
            Algorithm::Ecdsa { curve, .. } => p("ECDSA", format!("curve={}", *curve as i32)),
            Algorithm::Ed25519 { .. } => p("Ed25519", String::new()),
            Algorithm::Ed448 => p("Ed448", String::new()),
            Algorithm::MlDsa { parameter_set, .. } => p("ML-DSA", format!("parameter-set={}", *parameter_set as i32)),
            Algorithm::MlKem { parameter_set } => p("ML-KEM", format!("parameter-set={}", *parameter_set as i32)),
            Algorithm::RsaPss { modulus_bits }
            | Algorithm::RsaPkcs1v15 { modulus_bits }
            | Algorithm::RsaOaep { modulus_bits } => p("RSA", format!("modulus-bits={modulus_bits}")),
            Algorithm::AesGcm { key_bits, .. }
            | Algorithm::AesCbc { key_bits, .. }
            | Algorithm::AesCtr { key_bits, .. }
            | Algorithm::AesCcm { key_bits }
            | Algorithm::AesKeyWrap { key_bits } => p("AES", format!("key-bits={key_bits}")),
            Algorithm::AesXts { key_bits } => p("AES-XTS", format!("total-key-bits={key_bits}")),
            Algorithm::ChaCha20Poly1305 { .. } => p("ChaCha20", String::new()),
            Algorithm::X25519 => p("X25519", String::new()),
            Algorithm::X448 => p("X448", String::new()),
            Algorithm::Ecdh { curve } => p("ECDH", format!("curve={}", *curve as i32)),
            Algorithm::Other(_) => None,
        }
    }
}
