//! What a template guarantees for a scope (API: `SecurityGuarantees`): the
//! formal notions it meets, the outcomes a caller gets, and the bounds a
//! key must stay within for those to hold.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SecurityGuarantees {
    pub formal: Option<FormalSecurityNotions>,
    pub practical: Option<PracticalSecurityOutcomes>,
    pub bounds: Option<OperationalBounds>,
    pub additional_properties: BTreeMap<String, String>,
}

/// Each notion is a claim: `None` is "not stated", not "not met".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FormalSecurityNotions {
    pub ind_cpa: Option<bool>,
    pub ind_cca1: Option<bool>,
    pub ind_cca2: Option<bool>,
    pub nm_cpa: Option<bool>,
    pub int_ctxt: Option<bool>,
    pub int_ptxt: Option<bool>,
    pub euf_cma: Option<bool>,
    pub suf_cma: Option<bool>,
    pub prf: Option<bool>,
    pub preimage_resistant: Option<bool>,
    pub second_preimage_resistant: Option<bool>,
    pub collision_resistant: Option<bool>,
    pub ow_cca: Option<bool>,
    pub ind_cca_kem: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PracticalSecurityOutcomes {
    pub confidentiality: bool,
    pub integrity: bool,
    pub authenticity: bool,
    pub non_repudiation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OperationalBounds {
    pub authentication_strength_bits: u32,
    pub max_messages_per_key: u64,
    pub max_plaintext_bytes_per_key: u64,
    /// As the catalog states it, e.g. "2^-32".
    pub attack_success_probability: String,
}
