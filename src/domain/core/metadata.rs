//! What an operation produces besides its artifact (API:
//! `OperationMetadata`, `ProviderOutput`): stored with a ciphertext or a
//! signature and handed back to the consuming operation. Its byte formats
//! are `wire::metadata`'s; the model only holds the values.

use std::collections::BTreeMap;

use super::vocabulary::HashAlgorithm;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OperationMetadata {
    /// The key version the operation used.
    pub key_version: u32,
    pub provider_output: ProviderOutput,
    pub api_version: String,
    pub user_context: BTreeMap<String, String>,
    /// The hash of a caller's digest (DigestSign/DigestVerify), else
    /// `Unspecified`.
    pub digest_hash: HashAlgorithm,
}

/// The system parameters a provider generated for one operation, which
/// the consuming operation needs (a nonce, an IV).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProviderOutput {
    /// How the artifact is encoded (`"raw"`, `"der"`); may be empty.
    pub encoding: String,
    pub output: AlgorithmOutput,
}

/// The API's `ProviderOutput.algorithm_output` oneof. Always set: metadata
/// without one is refused where it is decoded (an unset oneof is a
/// provider bug, and no consumer could interpret it). The API's vendor arm
/// is refused where it enters too: its layout belongs to a provider, and no
/// registered provider defines one (DEVIATIONS.md C5).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AlgorithmOutput {
    /// The operation generated nothing (signatures, decryption).
    #[default]
    None,
    Aead { nonce: Vec<u8>, tag_length_bytes: u32 },
    BlockCipher { iv: Vec<u8> },
    CounterMode { counter_block: Vec<u8>, counter_bits: u32 },
    StreamCipher { nonce: Vec<u8>, block_counter: Vec<u8> },
    Kdf { salt: Vec<u8>, iv: Vec<u8> },
}

impl ProviderOutput {
    /// The output of an operation that generated nothing.
    pub fn none() -> Self {
        ProviderOutput { encoding: String::new(), output: AlgorithmOutput::None }
    }
}
