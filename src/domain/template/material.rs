use super::Template;
use crate::domain::core::{Code, Error, MaterialProfile};

/// The material profile a template declares (Go: `KeyMaterialProfileFor`):
/// its `key_material_family`, which must be set and equal the family its
/// algorithm implies, with the shape that algorithm defines
/// (`Algorithm::material_profile`). Fails closed for a template that
/// declares no family, so its material is never retained by another
/// template.
///
/// Operation parameters such as hash, padding, nonce size or signature
/// encoding are deliberately not part of a profile: an ECDSA P-256 key
/// signs as well with SHA-256 as prehashed; an AES-256 key serves GCM, CBC
/// and CTR.
pub fn template_material_profile(t: &Template) -> Result<MaterialProfile, Error> {
    const OP: &str = "template_material_profile";
    let id = t.id();
    if t.key_material_family().is_empty() {
        return Err(Error::new(
            Code::IncompatibleParameters,
            OP,
            format!("template {id} declares no key_material_family, so its material cannot be retained"),
        ));
    }
    let derived = t.algorithm().material_profile().ok_or_else(|| {
        Error::new(Code::IncompatibleParameters, OP, "the key material of this algorithm cannot be reused")
    })?;
    if derived.family != t.key_material_family() {
        return Err(Error::new(
            Code::Internal,
            OP,
            format!(
                "template {id}: key_material_family {:?} does not match its algorithm's family {:?}",
                t.key_material_family(),
                derived.family
            ),
        ));
    }
    Ok(derived)
}

#[cfg(test)]
mod tests {
    use crate::domain::core::{
        Algorithm, EllipticCurve, Ed25519Variant, HashAlgorithm, MlDsaParameterSet, PaddingScheme, SignatureFormat,
    };

    fn ecdsa(curve: EllipticCurve, hash: HashAlgorithm) -> Algorithm {
        Algorithm::Ecdsa { curve, hash, signature_format: SignatureFormat::Der, deterministic: false }
    }

    fn gcm(key_bits: u32) -> Algorithm {
        Algorithm::AesGcm { key_bits, iv_bits: 96, tag_bits: 128 }
    }

    fn ml_dsa(parameter_set: MlDsaParameterSet) -> Algorithm {
        Algorithm::MlDsa { parameter_set, deterministic: false }
    }

    #[test]
    fn compatible_algorithms_share_a_profile() {
        let chacha = |extended_nonce| Algorithm::ChaCha20Poly1305 { nonce_bits: 96, block_counter_bits: 32, extended_nonce };
        for (a, b) in [
            (ecdsa(EllipticCurve::P256, HashAlgorithm::Sha256), ecdsa(EllipticCurve::P256, HashAlgorithm::Unspecified)),
            (Algorithm::Ed25519 { variant: Ed25519Variant::Pure }, Algorithm::Ed25519 { variant: Ed25519Variant::Ph }),
            (gcm(256), Algorithm::AesCbc { key_bits: 256, iv_bits: 128, padding: PaddingScheme::Pkcs7 }),
            (gcm(128), Algorithm::AesCtr { key_bits: 128, nonce_bits: 96, counter_bits: 32 }),
            (chacha(false), chacha(true)),
        ] {
            assert_eq!(a.material_profile().unwrap(), b.material_profile().unwrap(), "{a:?} / {b:?}");
        }
    }

    #[test]
    fn incompatible_algorithms_differ() {
        let chacha = Algorithm::ChaCha20Poly1305 { nonce_bits: 96, block_counter_bits: 32, extended_nonce: false };
        for (a, b) in [
            (ecdsa(EllipticCurve::P256, HashAlgorithm::Sha256), ecdsa(EllipticCurve::P384, HashAlgorithm::Sha384)),
            (ml_dsa(MlDsaParameterSet::MlDsa44), ml_dsa(MlDsaParameterSet::MlDsa65)),
            (gcm(128), gcm(256)),
            (Algorithm::Ed25519 { variant: Ed25519Variant::Pure }, ml_dsa(MlDsaParameterSet::MlDsa65)),
            (gcm(256), chacha),
        ] {
            assert_ne!(a.material_profile().unwrap(), b.material_profile().unwrap(), "{a:?} / {b:?}");
        }
    }

    #[test]
    fn other_algorithms_have_no_profile() {
        assert_eq!(Algorithm::Other("hmac").material_profile(), None);
    }
}
