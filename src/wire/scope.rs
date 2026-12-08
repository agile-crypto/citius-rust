//! A scope specification as the API message (`ScopeSpecification`): how a
//! key version's scope is stored, how a catalog declares a template's, and
//! what the C translation builds from a caller's. This is where numbers from
//! outside become model values: unknown ones are refused here.

use prost::Message;

use crate::domain::core::{Code, Error, PrimitiveProperties, Scope, ScopeSpecification, SecurityProperties};
use crate::proto::api::{self, scope_specification::ScopeSpec};

const OP: &str = "ScopeSpecification::from_proto";

/// The model value of an API enum number; an unknown number is refused.
fn known<E: TryFrom<i32>>(v: i32, what: &str) -> Result<E, Error> {
    E::try_from(v).map_err(|_| Error::new(Code::InvalidArgument, OP, format!("unknown {what} {v}")))
}

/// The protobuf encoding of the API message: how the file key store keeps a
/// key version's scope.
pub fn encode(s: &ScopeSpecification) -> Vec<u8> {
    to_proto(s).encode_to_vec()
}

/// Inverse of `encode`; refuses what does not decode or holds unknown values.
pub fn decode(b: &[u8]) -> Result<ScopeSpecification, Error> {
    let p = api::ScopeSpecification::decode(b)
        .map_err(|e| Error::new(Code::InvalidArgument, OP, format!("scope specification does not decode: {e}")))?;
    from_proto(&p)
}

/// The API message, inverse of `from_proto` (`from_proto(&to_proto(s))` is `s`).
/// Private: a crate-visible function returning a proto value would let any
/// layer hold one without naming its type (see wire::metadata::for_tests).
fn to_proto(s: &ScopeSpecification) -> api::ScopeSpecification {
    let security = s.security.map(|s| api::UniversalSecurityProperties {
        security_strength_bits: s.strength_bits,
        nist_security_level: s.nist_level as i32,
        quantum_safe: s.quantum_safe,
        nist_status: s.nist_status as i32,
        fips_approved: s.fips_approved,
    });
    let additional_properties = s.additional.clone();
    let props = &s.properties;
    let scope = s.scope.value();
    macro_rules! spec {
        ($variant:ident, $msg:ident { $($field:ident: $value:expr),* }) => {
            ScopeSpec::$variant(api::$msg { scope, security, additional_properties, $($field: $value),* })
        };
    }
    let spec = match s.scope {
        Scope::Signature(_) => spec!(Signature, SignatureScopeSpec {
            non_malleable: props.non_malleable,
            deterministic: props.deterministic,
            accepted_digest_hashes: props.accepted_digest_hashes.iter().map(|&h| h as i32).collect()
        }),
        Scope::Aead(_) => spec!(Aead, AeadScopeSpec { nonce_misuse_resistant: props.nonce_misuse_resistant }),
        Scope::KeyAgreement(_) => spec!(KeyAgreement, KeyAgreementScopeSpec { forward_secrecy: props.forward_secrecy }),
        Scope::Kdf(_) => spec!(Kdf, KdfScopeSpec { memory_hard: props.memory_hard }),
        Scope::Mac(_) => spec!(Mac, MacScopeSpec {}),
        Scope::Kem(_) => spec!(Kem, KemScopeSpec {}),
        Scope::Hash(_) => spec!(Hash, HashScopeSpec {}),
        Scope::KeyWrapping(_) => spec!(KeyWrapping, KeyWrappingScopeSpec {}),
        Scope::SymmetricCipher(_) => spec!(SymmetricCipher, SymmetricCipherScopeSpec {}),
        Scope::DiskEncryption(_) => spec!(DiskEncryption, DiskEncryptionScopeSpec {}),
        Scope::GenericSecret(_) => spec!(GenericSecret, GenericSecretScopeSpec {}),
    };
    api::ScopeSpecification { scope_spec: Some(spec) }
}

/// From the API message. Unknown enum values are refused.
pub fn from_proto(p: &api::ScopeSpecification) -> Result<ScopeSpecification, Error> {
    let spec = p
        .scope_spec
        .as_ref()
        .ok_or_else(|| Error::new(Code::InvalidArgument, OP, "scope specification has no scope"))?;

    let mut props = PrimitiveProperties::default();
    let (scope, security, additional) = match spec {
        ScopeSpec::Signature(s) => {
            props.non_malleable = s.non_malleable;
            props.deterministic = s.deterministic;
            props.accepted_digest_hashes = s
                .accepted_digest_hashes
                .iter()
                .map(|&h| known(h, "accepted digest hash"))
                .collect::<Result<_, _>>()?;
            (Scope::Signature(known(s.scope, "signature scope")?), &s.security, &s.additional_properties)
        }
        ScopeSpec::Aead(s) => {
            props.nonce_misuse_resistant = s.nonce_misuse_resistant;
            (Scope::Aead(known(s.scope, "AEAD scope")?), &s.security, &s.additional_properties)
        }
        ScopeSpec::Mac(s) => (Scope::Mac(known(s.scope, "MAC scope")?), &s.security, &s.additional_properties),
        ScopeSpec::Kem(s) => (Scope::Kem(known(s.scope, "KEM scope")?), &s.security, &s.additional_properties),
        ScopeSpec::KeyAgreement(s) => {
            props.forward_secrecy = s.forward_secrecy;
            (Scope::KeyAgreement(known(s.scope, "key agreement scope")?), &s.security, &s.additional_properties)
        }
        ScopeSpec::Kdf(s) => {
            props.memory_hard = s.memory_hard;
            (Scope::Kdf(known(s.scope, "KDF scope")?), &s.security, &s.additional_properties)
        }
        ScopeSpec::Hash(s) => (Scope::Hash(known(s.scope, "hash scope")?), &s.security, &s.additional_properties),
        ScopeSpec::KeyWrapping(s) => {
            (Scope::KeyWrapping(known(s.scope, "key wrapping scope")?), &s.security, &s.additional_properties)
        }
        ScopeSpec::SymmetricCipher(s) => (
            Scope::SymmetricCipher(known(s.scope, "symmetric cipher scope")?),
            &s.security,
            &s.additional_properties,
        ),
        ScopeSpec::GenericSecret(s) => {
            (Scope::GenericSecret(known(s.scope, "generic secret scope")?), &s.security, &s.additional_properties)
        }
        ScopeSpec::DiskEncryption(s) => {
            (Scope::DiskEncryption(known(s.scope, "disk encryption scope")?), &s.security, &s.additional_properties)
        }
        // Go's core.ScopeFromProto knows no asymmetric-encryption scope.
        ScopeSpec::AsymmetricEncryption(_) => {
            return Err(Error::new(Code::InvalidArgument, OP, "unrecognized scope: asymmetric encryption"));
        }
    };
    let security = security
        .as_ref()
        .map(|s| {
            Ok::<_, Error>(SecurityProperties {
                strength_bits: s.security_strength_bits,
                nist_level: known(s.nist_security_level, "NIST security level")?,
                quantum_safe: s.quantum_safe,
                nist_status: known(s.nist_status, "NIST status")?,
                fips_approved: s.fips_approved,
            })
        })
        .transpose()?;
    Ok(ScopeSpecification {
        scope,
        security,
        properties: props,
        additional: additional.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::domain::core::{HashAlgorithm, NistSecurityLevel, NistStatus, SignatureScope};

    #[test]
    fn from_proto_rejects_unknown_values_and_missing_scope() {
        let bad = api::ScopeSpecification {
            scope_spec: Some(ScopeSpec::Signature(api::SignatureScopeSpec { scope: 99, ..Default::default() })),
        };
        assert_eq!(from_proto(&bad).unwrap_err().code(), Code::InvalidArgument);
        let empty = api::ScopeSpecification { scope_spec: None };
        assert_eq!(from_proto(&empty).unwrap_err().code(), Code::InvalidArgument);
    }

    #[test]
    fn to_proto_inverts_from_proto() {
        let mut s = ScopeSpecification::any_of(Scope::Signature(SignatureScope::Prehashed));
        s.properties.non_malleable = Some(false);
        s.properties.deterministic = Some(true);
        s.properties.accepted_digest_hashes = vec![HashAlgorithm::Sha384, HashAlgorithm::Sha512];
        s.security = Some(SecurityProperties {
            strength_bits: 192,
            nist_level: NistSecurityLevel::NistSecurityLevel3,
            quantum_safe: Some(false),
            nist_status: NistStatus::Approved,
            fips_approved: None,
        });
        s.additional = BTreeMap::from([("k".into(), "v".into())]);
        let mut all = vec![s];
        for scope in Scope::ALL {
            all.push(ScopeSpecification::any_of(scope));
        }
        for s in all {
            assert_eq!(from_proto(&to_proto(&s)).unwrap(), s, "{:?}", s.scope);
        }
    }

    #[test]
    fn asymmetric_encryption_is_not_a_scope() {
        let p = api::ScopeSpecification {
            scope_spec: Some(ScopeSpec::AsymmetricEncryption(api::AsymmetricEncryptionScopeSpec {
                scope: api::AsymmetricEncryptionScope::Standard as i32,
                ..Default::default()
            })),
        };
        assert_eq!(from_proto(&p).unwrap_err().code(), Code::InvalidArgument);
    }
}
