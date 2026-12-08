//! The template catalog's file format: citius-server's
//! `standard_algorithms.json`, templates keyed by id, each a `TemplateInfo`
//! in protobuf JSON (pbjson).
//!
//! The only adapter that reads the API's generated types: a catalog entry
//! becomes the model's `Template` here, and unknown enum values are refused
//! here, so the catalog fails to load rather than a request failing later.
//! The entry itself is kept as well (`Entries`): it is what the C API
//! reports about a template, every algorithm parameter included, while the
//! model holds only what something here interprets (`domain::core::Algorithm`).

use std::collections::BTreeMap;

use crate::domain::core::{
    Algorithm, Code, CryptoOperation, EllipticCurve, Error, HashAlgorithm, MlDsaParameterSet, MlKemParameterSet,
    TemplateStatus,
};
use crate::domain::template::{
    Capability, FormalSecurityNotions, OperationalBounds, PracticalSecurityOutcomes, SecurityGuarantees, Template,
    TemplateParts,
};
use crate::proto::api::{self, algorithm_details::Algorithm as Arm};
use crate::wire::scope;

const OP: &str = "catalog::parse";

/// The published entries of a catalog, by template id: what the C API
/// reports about a template (agc_template_info).
#[derive(Default, Debug)]
pub struct Entries(BTreeMap<String, api::TemplateInfo>);

impl Entries {
    pub fn get(&self, id: &str) -> Option<&api::TemplateInfo> {
        self.0.get(id)
    }
}

#[derive(serde::Deserialize)]
struct CatalogFile {
    templates: BTreeMap<String, api::TemplateInfo>,
}

/// Parses a catalog: its templates, ordered by id, and their entries. Any
/// invalid entry fails the whole catalog.
pub fn parse(json: &str) -> Result<(Vec<Template>, Entries), Error> {
    let file: CatalogFile = serde_json::from_str(json)
        .map_err(|e| Error::new(Code::InvalidArgument, OP, format!("catalog is not valid: {e}")))?;
    let templates = file
        .templates
        .iter()
        .map(|(key, info)| {
            if *key != info.template_id {
                return Err(Error::new(
                    Code::InvalidArgument,
                    OP,
                    format!("catalog key {key:?} differs from its templateId {:?}", info.template_id),
                ));
            }
            template(info)
        })
        .collect::<Result<_, _>>()?;
    Ok((templates, Entries(file.templates)))
}

/// The model's template for a catalog entry.
pub fn template(info: &api::TemplateInfo) -> Result<Template, Error> {
    let id = &info.template_id;
    let invalid = |msg: String| Error::new(Code::InvalidArgument, OP, format!("template {id:?}: {msg}"));
    let algorithm = info.algorithm.as_ref().ok_or_else(|| invalid("no algorithm".into()))?;
    let status = TemplateStatus::try_from(info.status).map_err(|v| invalid(format!("unknown status {v}")))?;
    let capabilities = info
        .scoped_capabilities
        .iter()
        .map(|c| {
            let spec = c.scope.as_ref().ok_or_else(|| invalid("a scoped capability has no scope".into()))?;
            let spec = scope::from_proto(spec).map_err(|e| invalid(e.message().to_owned()))?;
            let operations = c
                .operations
                .iter()
                .map(|&o| CryptoOperation::try_from(o).map_err(|v| invalid(format!("unknown operation {v}"))))
                .collect::<Result<_, _>>()?;
            Ok(Capability { spec, operations, security_guarantees: c.security_guarantees.as_ref().map(guarantees) })
        })
        .collect::<Result<_, Error>>()?;
    Template::new(TemplateParts {
        id: id.clone(),
        status,
        algorithm: model_algorithm(algorithm).map_err(|e| invalid(e.message().to_owned()))?,
        capabilities,
        security_guarantees: info.security_guarantees.as_ref().map(guarantees),
        standards: info.standards.clone(),
        key_material_family: info.key_material_family.clone(),
    })
}

/// The model's view of an algorithm: typed parameters for what something
/// here interprets, the arm's name for the rest.
#[allow(deprecated)] // TripleDes, Blowfish, Twofish: deprecated arms, still named
pub fn model_algorithm(a: &api::AlgorithmDetails) -> Result<Algorithm, Error> {
    fn known<E: TryFrom<i32, Error = i32>>(v: i32, what: &str) -> Result<E, Error> {
        E::try_from(v).map_err(|v| Error::new(Code::InvalidArgument, OP, format!("unknown {what} {v}")))
    }
    let arm = a.algorithm.as_ref().ok_or_else(|| Error::new(Code::InvalidArgument, OP, "no algorithm parameters"))?;
    Ok(match arm {
        Arm::AesGcm(p) => Algorithm::AesGcm { key_bits: p.key_size_bits, iv_bits: p.iv_size_bits, tag_bits: p.tag_size_bits },
        Arm::AesCbc(p) => Algorithm::AesCbc {
            key_bits: p.key_size_bits,
            iv_bits: p.iv_size_bits,
            padding: known(p.padding, "padding scheme")?,
        },
        Arm::AesCtr(p) => Algorithm::AesCtr {
            key_bits: p.key_size_bits,
            nonce_bits: p.nonce_size_bits,
            counter_bits: p.counter_bits,
        },
        Arm::Chacha20Poly1305(p) => Algorithm::ChaCha20Poly1305 {
            nonce_bits: p.nonce_size_bits,
            block_counter_bits: p.block_counter_bits,
            extended_nonce: p.extended_nonce,
        },
        Arm::Ecdsa(p) => Algorithm::Ecdsa {
            curve: known::<EllipticCurve>(p.curve, "elliptic curve")?,
            hash: known::<HashAlgorithm>(p.hash, "hash")?,
            signature_format: known(p.signature_format, "signature format")?,
            deterministic: p.deterministic,
        },
        Arm::Ed25519(p) => Algorithm::Ed25519 { variant: known(p.variant, "Ed25519 variant")? },
        Arm::MlDsa(p) => Algorithm::MlDsa {
            parameter_set: known::<MlDsaParameterSet>(p.parameter_set, "ML-DSA parameter set")?,
            deterministic: p.deterministic,
        },
        Arm::AesCcm(p) => Algorithm::AesCcm { key_bits: p.key_size_bits },
        Arm::AesKeyWrap(p) => Algorithm::AesKeyWrap { key_bits: p.key_size_bits },
        Arm::AesXts(p) => Algorithm::AesXts { key_bits: p.key_size_bits },
        Arm::Ed448(_) => Algorithm::Ed448,
        Arm::MlKem(p) => {
            Algorithm::MlKem { parameter_set: known::<MlKemParameterSet>(p.parameter_set, "ML-KEM parameter set")? }
        }
        Arm::RsaPss(p) => Algorithm::RsaPss { modulus_bits: p.key_size_bits },
        Arm::RsaPkcs1v15(p) => Algorithm::RsaPkcs1v15 { modulus_bits: p.key_size_bits },
        Arm::RsaOaep(p) => Algorithm::RsaOaep { modulus_bits: p.key_size_bits },
        Arm::X25519(_) => Algorithm::X25519,
        Arm::X448(_) => Algorithm::X448,
        Arm::Ecdh(p) => Algorithm::Ecdh { curve: known(p.curve, "elliptic curve")? },
        Arm::TripleDes(_) => Algorithm::Other("triple_des"),
        Arm::Blowfish(_) => Algorithm::Other("blowfish"),
        Arm::Twofish(_) => Algorithm::Other("twofish"),
        Arm::Dsa(_) => Algorithm::Other("dsa"),
        Arm::SlhDsa(_) => Algorithm::Other("slh_dsa"),
        Arm::Gost3410(_) => Algorithm::Other("gost3410"),
        Arm::Hkdf(_) => Algorithm::Other("hkdf"),
        Arm::Pbkdf2(_) => Algorithm::Other("pbkdf2"),
        Arm::Argon2(_) => Algorithm::Other("argon2"),
        Arm::Sp800108Kdf(_) => Algorithm::Other("sp800_108_kdf"),
        Arm::Tls12(_) => Algorithm::Other("tls12"),
        Arm::Hmac(_) => Algorithm::Other("hmac"),
        Arm::Kmac(_) => Algorithm::Other("kmac"),
        Arm::Cmac(_) => Algorithm::Other("cmac"),
        Arm::Gost3411(_) => Algorithm::Other("gost3411"),
        Arm::Poly1305(_) => Algorithm::Other("poly1305"),
        Arm::DiffieHellman(_) => Algorithm::Other("diffie_hellman"),
        Arm::X3dh(_) => Algorithm::Other("x3dh"),
        Arm::Camellia(_) => Algorithm::Other("camellia"),
        Arm::Aria(_) => Algorithm::Other("aria"),
        Arm::Seed(_) => Algorithm::Other("seed"),
        Arm::Gost28147(_) => Algorithm::Other("gost28147"),
        Arm::Hotp(_) => Algorithm::Other("hotp"),
        Arm::Totp(_) => Algorithm::Other("totp"),
        Arm::Custom(_) => Algorithm::Other("custom"),
        Arm::Hybrid(_) => Algorithm::Other("hybrid"),
    })
}

fn guarantees(g: &api::SecurityGuarantees) -> SecurityGuarantees {
    SecurityGuarantees {
        formal: g.formal.as_ref().map(|f| FormalSecurityNotions {
            ind_cpa: f.ind_cpa,
            ind_cca1: f.ind_cca1,
            ind_cca2: f.ind_cca2,
            nm_cpa: f.nm_cpa,
            int_ctxt: f.int_ctxt,
            int_ptxt: f.int_ptxt,
            euf_cma: f.euf_cma,
            suf_cma: f.suf_cma,
            prf: f.prf,
            preimage_resistant: f.preimage_resistant,
            second_preimage_resistant: f.second_preimage_resistant,
            collision_resistant: f.collision_resistant,
            ow_cca: f.ow_cca,
            ind_cca_kem: f.ind_cca_kem,
        }),
        practical: g.practical.as_ref().map(|p| PracticalSecurityOutcomes {
            confidentiality: p.confidentiality,
            integrity: p.integrity,
            authenticity: p.authenticity,
            non_repudiation: p.non_repudiation,
        }),
        bounds: g.bounds.as_ref().map(|b| OperationalBounds {
            authentication_strength_bits: b.authentication_strength_bits,
            max_messages_per_key: b.max_messages_per_key,
            max_plaintext_bytes_per_key: b.max_plaintext_bytes_per_key,
            attack_success_probability: b.attack_success_probability.clone(),
        }),
        additional_properties: g.additional_properties.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::template::template_material_profile;

    const STANDARD: &str = include_str!("../../../catalog/standard_algorithms.json");

    #[test]
    fn mismatched_key_is_rejected() {
        let json = r#"{"templates": {"a": {"templateId": "b"}}}"#;
        assert_eq!(parse(json).unwrap_err().code(), Code::InvalidArgument);
    }

    #[test]
    fn malformed_json_is_rejected() {
        assert_eq!(parse("{").unwrap_err().code(), Code::InvalidArgument);
    }

    #[test]
    fn unknown_values_and_missing_parts_are_rejected() {
        let (_, entries) = parse(STANDARD).unwrap();
        let base = entries.get("ed25519").unwrap().clone();
        let mut bad_op = base.clone();
        bad_op.scoped_capabilities[0].operations.push(999);
        let mut bad_variant = base.clone();
        if let Some(Arm::Ed25519(p)) = bad_variant.algorithm.as_mut().and_then(|a| a.algorithm.as_mut()) {
            p.variant = 99;
        }
        for broken in [
            api::TemplateInfo { status: 99, ..base.clone() },
            api::TemplateInfo { algorithm: None, ..base.clone() },
            api::TemplateInfo { algorithm: Some(api::AlgorithmDetails::default()), ..base.clone() },
            bad_op,
            bad_variant,
        ] {
            assert_eq!(template(&broken).unwrap_err().code(), Code::InvalidArgument);
        }
    }

    #[test]
    fn every_entry_is_kept_with_its_template() {
        let (templates, entries) = parse(STANDARD).unwrap();
        assert_eq!(templates.len(), 72);
        for t in &templates {
            let e = entries.get(t.id()).expect("an entry per template");
            assert_eq!(t.standards(), e.standards.as_slice());
            assert_eq!(t.capabilities().len(), e.scoped_capabilities.len());
        }
    }

    #[test]
    fn a_declared_material_family_matches_the_algorithm() {
        // template_material_profile fails Internal on a mismatch: the
        // catalog must never have one.
        let (templates, _) = parse(STANDARD).unwrap();
        for t in templates.iter().filter(|t| !t.key_material_family().is_empty()) {
            let r = template_material_profile(t);
            assert!(r.as_ref().map_or_else(|e| e.code() != Code::Internal, |_| true), "{}: {r:?}", t.id());
        }
    }
}
