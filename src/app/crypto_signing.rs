use std::collections::BTreeMap;

use super::crypto_orchestrator::{CryptoOrchestrator, Direction, Resolved, Sizes, no_output, non_empty, require_output};
use crate::domain::core::{Code, Error, Operation, ProviderRequirements, Scope, SignatureScope, hash_output_len};
use crate::wire::metadata::{self, MetadataEncoding};
use crate::domain::provider::{Encoding, Requirements, SignContext};
use crate::proto::api::{self, HashAlgorithm};

const OP: &str = "CryptoOrchestrator";

/// What is signed: a message the provider hashes (Sign), or a digest the
/// caller computed (DigestSign).
#[derive(Clone, Copy)]
pub enum SignInput<'a> {
    Message(&'a [u8]),
    Digest { digest: &'a [u8], hash: HashAlgorithm },
}

impl SignInput<'_> {
    fn operations(&self, verify: bool) -> (Operation, api::CryptoOperation) {
        match (self, verify) {
            (SignInput::Message(_), false) => (Operation::Sign, api::CryptoOperation::Sign),
            (SignInput::Message(_), true) => (Operation::Verify, api::CryptoOperation::Verify),
            (SignInput::Digest { .. }, false) => (Operation::DigestSign, api::CryptoOperation::DigestSign),
            (SignInput::Digest { .. }, true) => (Operation::DigestVerify, api::CryptoOperation::DigestVerify),
        }
    }

    /// The request-shape rules, before any lookup: a message is not empty; a
    /// digest names its hash and has that hash's length. The length check
    /// is what stops a SHA-1 digest passing as SHA-256 past a policy
    /// (agc_digest_sign_request), so it is the core's, not a provider's.
    fn check(&self) -> Result<(), Error> {
        match *self {
            SignInput::Message(m) => non_empty(m, "message"),
            SignInput::Digest { digest, hash } => {
                if hash == HashAlgorithm::Unspecified {
                    return Err(Error::new(Code::InvalidArgument, OP, "the digest's hash algorithm is required"));
                }
                let Some(len) = hash_output_len(hash) else {
                    return Err(Error::new(
                        Code::InvalidArgument,
                        OP,
                        format!("{hash:?} has no fixed digest length; digest signing needs one"),
                    ));
                };
                if digest.len() != len {
                    return Err(Error::new(
                        Code::InvalidArgument,
                        OP,
                        format!("a {hash:?} digest has {len} bytes, not {}", digest.len()),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// A sign or digest-sign request (agc_sign, agc_digest_sign).
pub struct SignRequest<'a> {
    pub key_name: &'a str,
    pub input: SignInput<'a>,
    pub context: SignContext,
    pub user_context: BTreeMap<String, String>,
}

pub struct Signed {
    pub signature: Vec<u8>,
    pub metadata: api::OperationMetadata,
}

/// A verify or digest-verify request (agc_verify, agc_digest_verify).
pub struct VerifyRequest<'a> {
    pub key_name: &'a str,
    pub input: SignInput<'a>,
    pub signature: &'a [u8],
    /// The version the signing metadata names; `None` is the current one.
    pub key_version: Option<u32>,
    pub context: SignContext,
    pub user_context: BTreeMap<String, String>,
}

/// The outcome of a verification that could be evaluated. `valid == false`
/// is the cryptographic answer, not an error (Go's rule); the FFI layer
/// turns it into AGC_ERR_CRYPTO_SIGNATURE_INVALID as well.
pub struct Verified {
    pub valid: bool,
    pub metadata: api::OperationMetadata,
}

impl CryptoOrchestrator {
    /// `with_resolved` for signing or verification: the lookup the input
    /// implies, then the checks the version must pass for it, then `then`.
    fn with_signing<R, E: From<Error>>(
        &self,
        key_name: &str,
        version: Option<u32>,
        input: &SignInput,
        context: &SignContext,
        verify: bool,
        then: impl FnOnce(Resolved<'_>) -> Result<R, E>,
    ) -> Result<R, E> {
        input.check()?;
        let (op, declared) = input.operations(verify);
        let direction = if verify { Direction::Receiving } else { Direction::Originating };
        self.with_resolved(key_name, version, direction, op, declared, |r| {
            Self::check_signing(&r, input, context)?;
            then(r)
        })
    }

    /// The checks a version must pass for this signing or verification:
    /// its scope (`Scope::check_signing`), and for a digest the hashes it
    /// accepts (`Version::check_digest_hash`) and the provider's own check.
    fn check_signing(r: &Resolved, input: &SignInput, context: &SignContext) -> Result<(), Error> {
        let digest = matches!(input, SignInput::Digest { .. });
        r.version().scope_spec().scope.check_signing(digest, matches!(context, SignContext::Domain(_)))?;
        if let SignInput::Digest { digest, hash } = *input {
            r.version().check_digest_hash(hash)?;
            r.signer()?.check_digest(r.algorithm(), digest, hash)?;
        }
        Ok(())
    }

    /// Signs with the key's current version (Go: Sign, DigestSign).
    #[cfg_attr(not(test), allow(dead_code, reason = "for Rust callers; the C API sizes first (*_admitting)"))]
    pub fn sign(&self, req: SignRequest) -> Result<Signed, Error> {
        self.with_signing(req.key_name, None, &req.input, &req.context, false, |r| Self::sign_resolved(&r, &req))
    }

    /// `sign` for a caller that must see the sizes first (the C API's size
    /// query): the longest signature and the encoded metadata, exactly.
    /// `admit` gets them after every check, before the key is touched or
    /// randomness drawn; its error ends the call. Sizes and signature come
    /// from one lookup of the key, so a concurrent change to it (another
    /// algorithm, a longer key version) cannot outgrow what was admitted.
    pub fn sign_admitting<E: From<Error>>(
        &self,
        req: SignRequest,
        enc: MetadataEncoding,
        admit: impl FnOnce(Sizes) -> Result<(), E>,
    ) -> Result<Signed, E> {
        self.with_signing(req.key_name, None, &req.input, &req.context, false, |r| {
            let signer = r.signer()?;
            let shape = signed_metadata(r.version().number(), signer.output_shape(r.algorithm())?, &req);
            admit(Sizes {
                artifact: signer.signature_len_bound(r.algorithm())?,
                metadata: metadata::encode(&shape, enc)?.len(),
            })?;
            Ok(Self::sign_resolved(&r, &req)?)
        })
    }

    fn sign_resolved(r: &Resolved, req: &SignRequest) -> Result<Signed, Error> {
        let signer = r.signer()?;
        let key = r.material()?;
        let (signature, output) = match req.input {
            SignInput::Message(m) => signer.sign(key, r.algorithm(), m, &req.context)?,
            SignInput::Digest { digest, hash } => {
                signer.sign_digest(key, r.algorithm(), digest, hash, &req.context)?
            }
        };
        require_output(&output)?;
        if signature.len() > signer.signature_len_bound(r.algorithm())? {
            return Err(Error::new(Code::ProviderContractViolation, OP, "the signature exceeds the provider's bound"));
        }
        let metadata = signed_metadata(r.version().number(), output, req);
        Ok(Signed { signature, metadata })
    }

    /// Verifies against the version the metadata names, or the current one
    /// (Go: Verify, DigestVerify).
    #[cfg_attr(not(test), allow(dead_code, reason = "for Rust callers; the C API sizes first (*_admitting)"))]
    pub fn verify(&self, req: VerifyRequest) -> Result<Verified, Error> {
        self.verify_admitting(req, None, |_| Ok::<(), Error>(()))
    }

    /// `verify` for a caller that wants the verification's metadata back
    /// and must size it first (`enc`); with `None` the metadata size is 0.
    /// As `sign_admitting`, one lookup serves both.
    pub fn verify_admitting<E: From<Error>>(
        &self,
        mut req: VerifyRequest,
        enc: Option<MetadataEncoding>,
        admit: impl FnOnce(Sizes) -> Result<(), E>,
    ) -> Result<Verified, E> {
        non_empty(req.signature, "signature")?;
        // Moved out first: the lookup below borrows the request.
        let user_context = std::mem::take(&mut req.user_context);
        self.with_signing(req.key_name, req.key_version, &req.input, &req.context, true, |r| {
            let metadata = match enc {
                Some(enc) => Self::metadata_len(r.version().number(), &user_context, enc)?,
                None => 0,
            };
            admit(Sizes { artifact: 0, metadata })?;
            let signer = r.signer()?;
            let key = r.material()?;
            let valid = match req.input {
                SignInput::Message(m) => signer.verify(key, r.algorithm(), m, req.signature, &req.context)?,
                SignInput::Digest { digest, hash } => {
                    signer.verify_digest(key, r.algorithm(), digest, hash, req.signature, &req.context)?
                }
            };
            let metadata = Self::metadata(r.version().number(), no_output(), user_context);
            Ok(Verified { valid, metadata })
        })
    }
}

/// A verification against a public key the caller supplies, with no stored
/// key (agc_verify_with_public_key).
pub struct PublicKeyVerifyRequest<'a> {
    pub public_key: &'a [u8],
    /// The encoding the caller declares; it must be the provider's.
    pub encoding: Encoding,
    pub message: &'a [u8],
    pub signature: &'a [u8],
    pub context: SignContext,
    pub template_id: &'a str,
    pub policy: &'a str,
    /// A provider the caller names; `None` selects one.
    pub provider_id: Option<String>,
    /// Added to the policy's, never relaxing them.
    pub provider_requirements: ProviderRequirements,
}

impl CryptoOrchestrator {
    /// Go's VerifyWithPublicKey: the policy allows verifying with the
    /// template; the template declares Verify for the scope the context
    /// implies; the provider is the one named, or the best one for the
    /// template under the policy's and the request's requirements; and the
    /// key is in the one encoding that provider parses for the template.
    /// Like Go, it checks no security floor: verification processes data
    /// that already exists.
    ///
    /// `Ok(false)` is an invalid signature, the answer and not an error (as
    /// for `Verified`). `chosen` is told the template and provider before
    /// the verification, so a caller can report them even then.
    pub fn verify_with_public_key(
        &self,
        req: PublicKeyVerifyRequest,
        chosen: impl FnOnce(&str, &str),
    ) -> Result<bool, Error> {
        const OP: &str = "CryptoOrchestrator::verify_with_public_key";
        non_empty(req.public_key, "public key")?;
        if req.template_id.is_empty() || req.policy.is_empty() {
            return Err(Error::new(Code::InvalidArgument, OP, "a template and a policy are required"));
        }
        SignInput::Message(req.message).check()?;
        non_empty(req.signature, "signature")?;

        self.policy.validate_operation(req.policy, Operation::Verify, Some(req.template_id))?;
        let template = self.templates.get(req.template_id).ok_or_else(|| {
            Error::new(Code::TemplateNotFound, OP, format!("template {} is not in the catalog", req.template_id))
        })?;
        let scope = Scope::Signature(match req.context {
            SignContext::None => SignatureScope::Standard,
            SignContext::Domain(_) => SignatureScope::WithContext,
        });
        if !template.supports_operation(&scope, api::CryptoOperation::Verify) {
            return Err(Error::new(
                Code::KeyOperationNotAllowed,
                OP,
                format!("template {} does not declare verification for {scope:?}", template.id()),
            ));
        }

        let implementation = self.policy.provider_requirements(req.policy)?.merge(&req.provider_requirements);
        let provider = self.providers.select(&Requirements {
            template_id: req.template_id.to_owned(),
            pinned: req.provider_id,
            implementation,
        })?;
        let signer = provider.as_signer().ok_or_else(|| {
            Error::new(Code::NotImplemented, OP, format!("provider {} cannot verify", provider.name()))
        })?;
        let algorithm = template.info().algorithm.as_ref().expect("templates always have an algorithm");
        let expected = signer.public_key_encoding(algorithm)?;
        if req.encoding != expected {
            return Err(Error::new(
                Code::InvalidArgument,
                OP,
                format!(
                    "provider {} takes {} public keys as {expected:?}, not {:?}",
                    provider.name(),
                    template.id(),
                    req.encoding
                ),
            ));
        }
        chosen(template.id(), provider.name());
        signer.verify_with_public_key(req.public_key, algorithm, req.message, req.signature, &req.context).map_err(
            |e| match e.code() {
                // The caller's key, not stored material.
                Code::InvalidKeyMaterial => {
                    let msg = format!("the public key is not a {expected:?} key for {}", template.id());
                    Error::new(Code::InvalidArgument, OP, msg)
                }
                _ => e,
            },
        )
    }
}

/// A signature's metadata. Digest signing records the hash in `digest_hash`,
/// which digest verification reads it from (Go: DigestSign); WIRE_V1 cannot
/// carry it, so sizing fails there before any signing work (DV-15).
fn signed_metadata(version: u32, output: api::ProviderOutput, req: &SignRequest) -> api::OperationMetadata {
    let mut md = CryptoOrchestrator::metadata(version, output, req.user_context.clone());
    if let SignInput::Digest { hash, .. } = req.input {
        md.digest_hash = hash as i32;
    }
    md
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use sha2::Digest;

    use super::*;
    use crate::domain::core::{
        AeadScope, KeyCreationSpec, KeyLifecycleState, ProviderRequirements, Scope, ScopeSpecification, SignatureScope,
    };
    use crate::adapters::providers::RustCrypto;
    use crate::adapters::storage::{InMemoryKeyRepository, InMemoryPolicyRepository, InMemoryTemplateRegistry};
    use crate::app::{KeyOrchestrator, TransformSpec};
    use crate::domain::key::KeyRepository;
    use crate::domain::policy::{Enforcer, Manager};
    use crate::domain::provider::ProviderRegistry;

    const POLICY: &str = r#"{"version": "1",
        "allowed_templates": ["ed25519", "ecdsa-p256-prehashed-der", "ml-dsa-44", "aes-256-gcm-128-96",
            "ecdsa-p256-sha256-der"],
        "allowed_operations": {"key_operations":
            ["create_key", "sign", "verify", "digest_sign", "digest_verify", "encrypt"]}}"#;

    struct World {
        keys: KeyOrchestrator,
        crypto: CryptoOrchestrator,
        repo: Arc<InMemoryKeyRepository>,
        policy: Arc<Enforcer>,
    }

    fn world() -> World {
        let repo = Arc::new(InMemoryKeyRepository::new());
        let templates = InMemoryTemplateRegistry::standard();
        let mut registry = ProviderRegistry::new();
        registry.register(Arc::new(RustCrypto)).unwrap();
        let providers = Arc::new(registry);
        let policy = Arc::new(Enforcer::new(Arc::new(InMemoryPolicyRepository::new())));
        policy.create_policy("p", POLICY).unwrap();
        World {
            keys: KeyOrchestrator::new(repo.clone(), templates.clone(), providers.clone(), policy.clone()),
            crypto: CryptoOrchestrator::new(repo.clone(), templates, providers, policy.clone()),
            repo,
            policy,
        }
    }

    fn create(w: &World, name: &str, template: &str, scope: SignatureScope) {
        w.keys
            .create_key(KeyCreationSpec {
                name: name.into(),
                policy: "p".into(),
                template_id: Some(template.into()),
                scope_spec: ScopeSpecification::any_of(Scope::Signature(scope)),
                provider_id: None,
                provider_requirements: ProviderRequirements::default(),
            })
            .unwrap();
    }

    fn sign<'a>(name: &'a str, input: SignInput<'a>, context: SignContext) -> SignRequest<'a> {
        SignRequest { key_name: name, input, context, user_context: BTreeMap::new() }
    }

    /// `sign_admitting` that records the sizes. A refusal before sizing
    /// never reaches `admit`, which a size query relies on.
    fn sign_sized(w: &World, req: SignRequest, enc: MetadataEncoding) -> Result<(Signed, Sizes), Error> {
        let mut sizes = None;
        let s = w.crypto.sign_admitting(req, enc, |z| {
            sizes = Some(z);
            Ok::<(), Error>(())
        })?;
        Ok((s, sizes.expect("admit saw the sizes")))
    }

    fn verify<'a>(name: &'a str, input: SignInput<'a>, s: &'a Signed, context: SignContext) -> VerifyRequest<'a> {
        VerifyRequest {
            key_name: name,
            input,
            signature: &s.signature,
            key_version: Some(s.metadata.key_version),
            context,
            user_context: BTreeMap::new(),
        }
    }

    fn code<T>(r: Result<T, Error>) -> Code {
        r.err().expect("an error").code()
    }

    #[test]
    #[cfg_attr(miri, ignore = "third-party signing is too slow under Miri")]
    fn sign_and_verify_with_metadata() {
        let w = world();
        create(&w, "k", "ed25519", SignatureScope::Standard);
        let mut req = sign("k", SignInput::Message(b"hello"), SignContext::None);
        req.user_context.insert("tenant".into(), "acme".into());
        let (s, sizes) = sign_sized(&w, req, MetadataEncoding::Protobuf).unwrap();
        assert_eq!(sizes.artifact, s.signature.len(), "Ed25519 signatures have one length");
        assert_eq!(sizes.metadata, metadata::encode(&s.metadata, MetadataEncoding::Protobuf).unwrap().len(), "exact");
        assert_eq!(s.metadata.provider_output.as_ref().unwrap().encoding, "raw");

        let v = w.crypto.verify(verify("k", SignInput::Message(b"hello"), &s, SignContext::None)).unwrap();
        assert!(v.valid);
        assert_eq!(v.metadata.key_version, 1);
        let v = w.crypto.verify(verify("k", SignInput::Message(b"hellO"), &s, SignContext::None)).unwrap();
        assert!(!v.valid, "a wrong message is invalid, not an error");
    }

    #[test]
    #[cfg_attr(miri, ignore = "third-party signing is too slow under Miri")]
    fn verification_uses_the_named_version_or_the_current_one() {
        let w = world();
        create(&w, "k", "ed25519", SignatureScope::Standard);
        let old = w.crypto.sign(sign("k", SignInput::Message(b"m"), SignContext::None)).unwrap();
        w.keys
            .transform_key(TransformSpec { key_name: "k".into(), retain: false, scope_spec: None, template_id: None })
            .unwrap();
        let mut req = verify("k", SignInput::Message(b"m"), &old, SignContext::None);
        assert!(w.crypto.verify(req).unwrap().valid, "version 1 still verifies");
        req = verify("k", SignInput::Message(b"m"), &old, SignContext::None);
        req.key_version = None;
        let v = w.crypto.verify(req).unwrap();
        assert!(!v.valid && v.metadata.key_version == 2, "the latest version is a different key");
        req = verify("k", SignInput::Message(b"m"), &old, SignContext::None);
        req.key_version = Some(9);
        assert_eq!(code(w.crypto.verify(req)), Code::KeyNotFound);
    }

    /// Accepted digest hashes per key version (Go: resolveDigestHashes and
    /// validateDigestHash): the template's list, or a narrower requested one.
    #[test]
    #[cfg_attr(miri, ignore = "third-party signing is too slow under Miri")]
    fn a_key_version_accepts_the_digest_hashes_it_recorded() {
        let w = world();
        let prehashed = Scope::Signature(SignatureScope::Prehashed);
        let spec = |name: &str, hashes: Vec<HashAlgorithm>| {
            let mut s = ScopeSpecification::any_of(prehashed);
            s.properties.accepted_digest_hashes = hashes;
            KeyCreationSpec {
                name: name.into(),
                policy: "p".into(),
                template_id: Some("ecdsa-p256-prehashed-der".into()),
                scope_spec: s,
                provider_id: None,
                provider_requirements: ProviderRequirements::default(),
            }
        };
        let all = w.keys.create_key(spec("all", vec![])).unwrap();
        assert_eq!(
            all.scope_spec.properties.accepted_digest_hashes,
            [HashAlgorithm::Sha256, HashAlgorithm::Sha384, HashAlgorithm::Sha512],
            "the template's list, preferred first"
        );
        let narrow = w.keys.create_key(spec("narrow", vec![HashAlgorithm::Sha384])).unwrap();
        assert_eq!(narrow.scope_spec.properties.accepted_digest_hashes, [HashAlgorithm::Sha384]);

        let d256 = sha2::Sha256::digest(b"m");
        let as256 = SignInput::Digest { digest: &d256, hash: HashAlgorithm::Sha256 };
        assert!(w.crypto.sign(sign("all", as256, SignContext::None)).is_ok());
        assert_eq!(code(w.crypto.sign(sign("narrow", as256, SignContext::None))), Code::InvalidArgument);
        let d384 = sha2::Sha384::digest(b"m");
        let as384 = SignInput::Digest { digest: &d384, hash: HashAlgorithm::Sha384 };
        assert!(w.crypto.sign(sign("narrow", as384, SignContext::None)).is_ok());

        // A requested hash the template does not offer is a requirement it
        // does not meet, so the template does not match (Go: pickTemplate).
        let err = w.keys.create_key(spec("weak", vec![HashAlgorithm::Sha224])).unwrap_err();
        assert_eq!(err.code(), Code::NoMatchingTemplate);
        // A list on a scope that signs messages.
        let mut message = spec("msg", vec![HashAlgorithm::Sha512]);
        message.template_id = Some("ed25519".into());
        message.scope_spec.scope = Scope::Signature(SignatureScope::Standard);
        assert_eq!(w.keys.create_key(message).unwrap_err().code(), Code::InvalidArgument);
    }

    #[test]
    #[cfg_attr(miri, ignore = "third-party signing is too slow under Miri")]
    fn digest_sign_checks_the_declared_hash() {
        let w = world();
        create(&w, "pre", "ecdsa-p256-prehashed-der", SignatureScope::Prehashed);
        let digest = sha2::Sha384::digest(b"m");
        let input = SignInput::Digest { digest: &digest, hash: HashAlgorithm::Sha384 };
        // The metadata records the hash, which only PROTOBUF can carry (DV-15).
        let wire = sign_sized(&w, sign("pre", input, SignContext::None), MetadataEncoding::WireV1);
        assert_eq!(code(wire), Code::InvalidArgument, "WIRE_V1 is refused before any signing work");
        let (s, sizes) = sign_sized(&w, sign("pre", input, SignContext::None), MetadataEncoding::Protobuf).unwrap();
        assert!(s.signature.len() <= sizes.artifact);
        assert_eq!(s.metadata.provider_output.as_ref().unwrap().encoding, "der");
        assert_eq!(s.metadata.digest_hash, HashAlgorithm::Sha384 as i32, "the hash is recorded");
        assert!(w.crypto.verify(verify("pre", input, &s, SignContext::None)).unwrap().valid);
        // The same bytes declared as another hash do not verify: the hash is bound.
        let as512 = SignInput::Digest { digest: &digest, hash: HashAlgorithm::Sha512 };
        assert_eq!(code(w.crypto.verify(verify("pre", as512, &s, SignContext::None))), Code::InvalidArgument);

        let short = SignInput::Digest { digest: &digest[..32], hash: HashAlgorithm::Sha384 };
        assert_eq!(code(w.crypto.sign(sign("pre", short, SignContext::None))), Code::InvalidArgument);
        let sha1 = [0u8; 20];
        #[allow(deprecated)]
        let weak = SignInput::Digest { digest: &sha1, hash: HashAlgorithm::Sha1 };
        let weak = sign_sized(&w, sign("pre", weak, SignContext::None), MetadataEncoding::WireV1);
        assert_eq!(code(weak), Code::InvalidArgument);
        let unspecified = SignInput::Digest { digest: &digest, hash: HashAlgorithm::Unspecified };
        assert_eq!(code(w.crypto.sign(sign("pre", unspecified, SignContext::None))), Code::InvalidArgument);
        let xof = SignInput::Digest { digest: &digest, hash: HashAlgorithm::Shake256 };
        assert_eq!(code(w.crypto.sign(sign("pre", xof, SignContext::None))), Code::InvalidArgument);
    }

    #[test]
    #[cfg_attr(miri, ignore = "third-party signing is too slow under Miri")]
    fn the_scope_decides_entry_point_and_context() {
        let w = world();
        create(&w, "ed", "ed25519", SignatureScope::Standard);
        create(&w, "pre", "ecdsa-p256-prehashed-der", SignatureScope::Prehashed);
        create(&w, "ml", "ml-dsa-44", SignatureScope::Standard);
        create(&w, "mlctx", "ml-dsa-44", SignatureScope::WithContext);
        let digest = sha2::Sha256::digest(b"m");
        let d = SignInput::Digest { digest: &digest, hash: HashAlgorithm::Sha256 };
        let m = SignInput::Message(b"m");
        let ctx = || SignContext::Domain(b"app".to_vec());

        // The template does not declare the other entry point.
        assert_eq!(code(w.crypto.sign(sign("ed", d, SignContext::None))), Code::KeyOperationNotAllowed);
        assert_eq!(code(w.crypto.sign(sign("pre", m, SignContext::None))), Code::KeyOperationNotAllowed);
        // A context exactly for the WITH_CONTEXT scope.
        assert_eq!(code(w.crypto.sign(sign("ml", m, ctx()))), Code::InvalidArgument);
        assert_eq!(code(w.crypto.sign(sign("mlctx", m, SignContext::None))), Code::InvalidArgument);
        let s = w.crypto.sign(sign("mlctx", m, ctx())).unwrap();
        assert!(w.crypto.verify(verify("mlctx", m, &s, ctx())).unwrap().valid);
        let other = SignContext::Domain(b"other".to_vec());
        assert!(!w.crypto.verify(verify("mlctx", m, &s, other)).unwrap().valid);
    }

    #[test]
    #[cfg_attr(miri, ignore = "third-party signing is too slow under Miri")]
    fn lifecycle_policy_and_key_kind_apply() {
        let w = world();
        create(&w, "k", "ed25519", SignatureScope::Standard);
        let s = w.crypto.sign(sign("k", SignInput::Message(b"m"), SignContext::None)).unwrap();

        // A suspended key verifies what exists but signs nothing new.
        let mut k = Arc::unwrap_or_clone(w.repo.get_by_name("k").unwrap().unwrap());
        k.transition(KeyLifecycleState::Suspended, std::time::SystemTime::now()).unwrap();
        w.repo.update(k).unwrap();
        assert_eq!(
            code(w.crypto.sign(sign("k", SignInput::Message(b"m"), SignContext::None))),
            Code::KeyOperationNotAllowed
        );
        assert!(w.crypto.verify(verify("k", SignInput::Message(b"m"), &s, SignContext::None)).unwrap().valid);

        // Verification is its own policy operation.
        w.policy
            .update_policy(
                "p",
                r#"{"version": "1", "allowed_templates": ["ed25519"],
                    "allowed_operations": {"key_operations": ["create_key", "sign"]}}"#,
                0,
            )
            .unwrap();
        assert_eq!(
            code(w.crypto.verify(verify("k", SignInput::Message(b"m"), &s, SignContext::None))),
            Code::PolicyViolation
        );

        // An encryption key does not sign.
        w.policy.update_policy("p", POLICY, 0).unwrap();
        w.keys
            .create_key(KeyCreationSpec {
                name: "aead".into(),
                policy: "p".into(),
                template_id: None,
                scope_spec: ScopeSpecification::any_of(Scope::Aead(AeadScope::Unspecified)),
                provider_id: None,
                provider_requirements: ProviderRequirements::default(),
            })
            .unwrap();
        assert_eq!(
            code(w.crypto.sign(sign("aead", SignInput::Message(b"m"), SignContext::None))),
            Code::KeyOperationNotAllowed
        );
    }

    #[test]
    fn request_shape_is_checked_first() {
        let w = world();
        assert_eq!(
            code(w.crypto.sign(sign("nope", SignInput::Message(b""), SignContext::None))),
            Code::InvalidArgument
        );
        assert_eq!(code(w.crypto.sign(sign("nope", SignInput::Message(b"m"), SignContext::None))), Code::KeyNotFound);
        let s = Signed { signature: vec![], metadata: Default::default() };
        assert_eq!(
            code(w.crypto.verify(verify("nope", SignInput::Message(b"m"), &s, SignContext::None))),
            Code::InvalidArgument
        );
    }

    #[test]
    fn sizing_and_the_operation_share_one_lookup() {
        use crate::app::crypto_orchestrator::tests::Counting;
        use std::sync::atomic::Ordering::Relaxed;
        let w = world();
        create(&w, "k", "ed25519", SignatureScope::Standard);
        let counting = Arc::new(Counting { inner: w.repo.clone(), lookups: Default::default() });
        let mut registry = ProviderRegistry::new();
        registry.register(Arc::new(RustCrypto)).unwrap();
        let crypto = CryptoOrchestrator::new(
            counting.clone(),
            InMemoryTemplateRegistry::standard(),
            Arc::new(registry),
            w.policy.clone(),
        );
        let admit = |_| Ok::<(), Error>(());
        let req = sign("k", SignInput::Message(b"m"), SignContext::None);
        let s = crypto.sign_admitting(req, MetadataEncoding::Protobuf, admit).unwrap();
        assert_eq!(counting.lookups.swap(0, Relaxed), 1, "sign");
        let req = verify("k", SignInput::Message(b"m"), &s, SignContext::None);
        assert!(crypto.verify_admitting(req, Some(MetadataEncoding::Protobuf), admit).unwrap().valid);
        assert_eq!(counting.lookups.swap(0, Relaxed), 1, "verify");
    }

    /// The public half of `name`'s current version, as agc_read_key reports it.
    fn public_key(w: &World, name: &str) -> (Vec<u8>, Encoding) {
        w.keys.read_key(name, None).unwrap().public_key.expect("an asymmetric key has a public half")
    }

    fn by_public_key<'a>(
        key: &'a (Vec<u8>, Encoding),
        template_id: &'a str,
        message: &'a [u8],
        signature: &'a [u8],
        context: SignContext,
    ) -> PublicKeyVerifyRequest<'a> {
        PublicKeyVerifyRequest {
            public_key: &key.0,
            encoding: key.1,
            message,
            signature,
            context,
            template_id,
            policy: "p",
            provider_id: None,
            provider_requirements: ProviderRequirements::default(),
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "third-party signing is too slow under Miri")]
    fn a_signature_verifies_with_the_public_key_alone() {
        let w = world();
        for (template, scope, context) in [
            ("ed25519", SignatureScope::Standard, SignContext::None),
            ("ecdsa-p256-sha256-der", SignatureScope::Standard, SignContext::None),
            ("ml-dsa-44", SignatureScope::Standard, SignContext::None),
            ("ml-dsa-44", SignatureScope::WithContext, SignContext::Domain(b"app".to_vec())),
        ] {
            let name = format!("{template}-{scope:?}");
            create(&w, &name, template, scope);
            let s = w.crypto.sign(sign(&name, SignInput::Message(b"hello"), context.clone())).unwrap();
            let key = public_key(&w, &name);

            let mut chosen = None;
            let req = by_public_key(&key, template, b"hello", &s.signature, context.clone());
            let valid = w.crypto.verify_with_public_key(req, |t, p| chosen = Some((t.to_owned(), p.to_owned())));
            assert!(valid.unwrap(), "{name}");
            assert_eq!(chosen, Some((template.to_owned(), "rustcrypto".to_owned())));

            let req = by_public_key(&key, template, b"hellO", &s.signature, context);
            assert!(!w.crypto.verify_with_public_key(req, |_, _| ()).unwrap(), "{name}: invalid, not an error");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "third-party signing is too slow under Miri")]
    fn verifying_with_a_public_key_checks_key_template_and_policy() {
        let w = world();
        create(&w, "k", "ed25519", SignatureScope::Standard);
        let s = w.crypto.sign(sign("k", SignInput::Message(b"hello"), SignContext::None)).unwrap();
        let key = public_key(&w, "k");
        let ok = || by_public_key(&key, "ed25519", b"hello", &s.signature, SignContext::None);
        let run = |req| w.crypto.verify_with_public_key(req, |_, _| ());

        // The provider takes Ed25519 public keys as SPKI only.
        let raw = (key.0.clone(), Encoding::Raw);
        let as_raw = PublicKeyVerifyRequest { public_key: &raw.0, encoding: raw.1, ..ok() };
        assert_eq!(code(run(as_raw)), Code::InvalidArgument);
        // A key that does not parse is the caller's error.
        assert_eq!(code(run(PublicKeyVerifyRequest { public_key: b"not a key", ..ok() })), Code::InvalidArgument);
        assert_eq!(code(run(PublicKeyVerifyRequest { public_key: b"", ..ok() })), Code::InvalidArgument);
        // Ed25519 declares no context-bearing scope; a prehashed template no
        // message verification.
        let with_context = PublicKeyVerifyRequest { context: SignContext::Domain(b"app".to_vec()), ..ok() };
        assert_eq!(code(run(with_context)), Code::KeyOperationNotAllowed);
        let prehashed = PublicKeyVerifyRequest { template_id: "ecdsa-p256-prehashed-der", ..ok() };
        assert_eq!(code(run(prehashed)), Code::KeyOperationNotAllowed);
        // The policy decides the template and the operation.
        assert_eq!(code(run(PublicKeyVerifyRequest { template_id: "ml-dsa-65", ..ok() })), Code::PolicyViolation);
        w.policy.create_policy("sign-only", r#"{"version": "1", "allowed_templates": ["ed25519"],
            "allowed_operations": {"key_operations": ["sign"]}}"#).unwrap();
        assert_eq!(code(run(PublicKeyVerifyRequest { policy: "sign-only", ..ok() })), Code::PolicyViolation);
        assert_eq!(code(run(PublicKeyVerifyRequest { policy: "none", ..ok() })), Code::PolicyNotFound);
        // A named provider is used or the call fails.
        let pinned = PublicKeyVerifyRequest { provider_id: Some("hsm".into()), ..ok() };
        assert!(run(pinned).is_err());
        assert!(run(ok()).unwrap());
    }
}
