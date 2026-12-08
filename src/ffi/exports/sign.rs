//! agc_crypto.h — Sign / Verify, DigestSign / DigestVerify, and the sizing
//! helpers agc_hash_algorithm_output_len and agc_metadata_max_encoded_len.

use std::ffi::c_char;

use super::crypto::{put, short};
use crate::app::{CryptoOrchestrator, Encoding, PublicKeyVerifyRequest, SignInput, SignRequest, VerifyRequest};
use crate::bindings::*;
use crate::domain::core::{Code, Error, hash_output_len};
use crate::wire::metadata::{self, MetadataEncoding};
use crate::app::SignContext;
use crate::ffi::error::FfiError;
use crate::ffi::exports::core::context;
use crate::ffi::guard::{guard, guard_value};
use crate::ffi::translation::{encoding, kv_list, optional_str, provider_requirements, required_str, slice};
use crate::ffi::versioned;
use crate::proto::api::HashAlgorithm;

/// The caller's signature parameters. The oneof is required.
///
/// # Safety
/// `p` is NULL or a versioned struct readable for its struct_size.
unsafe fn sign_params(p: *const agc_sign_params) -> Result<SignContext, FfiError> {
    // SAFETY: forwarded from this function's contract.
    let p = unsafe { versioned::read(p, "params") }?;
    match p.kind {
        agc_sign_params_kind_AGC_SIGN_PARAMS_NO_CONTEXT => Ok(SignContext::None),
        agc_sign_params_kind_AGC_SIGN_PARAMS_DOMAIN_CONTEXT => {
            // SAFETY: kind selects the domain_context member, a byte array
            // and a byte; every bit pattern is valid.
            let d = unsafe { p.u.domain_context };
            // context_len is a u8, so the 255-byte bound is structural.
            Ok(SignContext::Domain(d.context[..usize::from(d.context_len)].to_vec()))
        }
        agc_sign_params_kind_AGC_SIGN_PARAMS_VENDOR => Err(FfiError::NotImplemented("vendor signature parameters")),
        agc_sign_params_kind_AGC_SIGN_PARAMS_NONE => {
            Err(FfiError::invalid("params.kind is required (NONE is not a choice)"))
        }
        other => Err(FfiError::invalid(format!("params.kind {other} is not a signature parameter kind"))),
    }
}

/// The hash a digest request declares. UNSPECIFIED passes through for the
/// core to refuse with the other request-shape rules; OTHER is refused there
/// too (no fixed length), so its OID is not consulted.
fn hash(h: agc_hash_algorithm) -> Result<HashAlgorithm, FfiError> {
    i32::try_from(h)
        .ok()
        .and_then(|v| HashAlgorithm::try_from(v).ok())
        .ok_or_else(|| FfiError::invalid(format!("hash_algorithm {h} is not a hash algorithm")))
}

/// The common half of agc_sign and agc_digest_sign: size, then sign.
fn sign_into(
    crypto: &CryptoOrchestrator,
    request: SignRequest,
    enc: MetadataEncoding,
    out: &mut agc_sign_response,
) -> Result<(), FfiError> {
    // SIZE QUERIES: every length is set, and a NULL or short region stops
    // the call before the key is touched or randomness drawn. The signature
    // length is a bound (DER-encoded ECDSA varies); the metadata's is exact.
    // The sizes and the signature come from one lookup of the key.
    let s = crypto.sign_admitting(request, enc, |sizes| {
        out.signature_len = sizes.artifact;
        out.metadata_len = sizes.metadata;
        if short(out.signature, sizes.artifact) || short(out.metadata, sizes.metadata) {
            return Err(FfiError::BufferTooSmall { needed: sizes.artifact.max(sizes.metadata) });
        }
        Ok(())
    })?;
    let md = metadata::encode(&s.metadata, enc)?;
    out.signature_len = s.signature.len();
    out.metadata_len = md.len();
    put(out.signature, &s.signature)?;
    put(out.metadata, &md)?;
    out.key_version = s.metadata.key_version;
    Ok(())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn agc_sign(
    ctx: *mut agc_ctx,
    req: *const agc_sign_request,
    resp: *mut agc_sign_response,
) -> agc_rc {
    guard(|| {
        // SAFETY: ctx is NULL or a live context (agc_core.h contract).
        let ctx = unsafe { context(ctx) }?;
        // SAFETY: req is NULL or the caller's struct with struct_size readable bytes.
        let r = unsafe { versioned::read(req, "req") }?;
        // SAFETY: resp is NULL or the caller's struct with struct_size accessible bytes.
        let mut out = unsafe { versioned::read(resp, "resp") }?;
        let enc = encoding(r.metadata_encoding, "metadata_encoding")?;
        let request = SignRequest {
            // SAFETY: the pointers and slices in req
            // are NULL or valid for the call (agc_crypto.h contract).
            key_name: unsafe { required_str(r.key_name, "key_name") }?,
            // SAFETY: as above.
            input: SignInput::Message(unsafe { slice(r.input, "input") }?),
            // SAFETY: as above.
            context: unsafe { sign_params(r.params) }?,
            // SAFETY: as above.
            user_context: unsafe { kv_list(&r.user_context, "user_context") }?,
        };
        let result = sign_into(&ctx.crypto, request, enc, &mut out);
        // SAFETY: resp passed versioned::read above.
        unsafe { versioned::write_back(resp, &out) };
        result
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn agc_digest_sign(
    ctx: *mut agc_ctx,
    req: *const agc_digest_sign_request,
    resp: *mut agc_sign_response,
) -> agc_rc {
    guard(|| {
        // SAFETY: ctx is NULL or a live context (agc_core.h contract).
        let ctx = unsafe { context(ctx) }?;
        // SAFETY: req is NULL or the caller's struct with struct_size readable bytes.
        let r = unsafe { versioned::read(req, "req") }?;
        // SAFETY: resp is NULL or the caller's struct with struct_size accessible bytes.
        let mut out = unsafe { versioned::read(resp, "resp") }?;
        let enc = encoding(r.metadata_encoding, "metadata_encoding")?;
        let request = SignRequest {
            // SAFETY: as in agc_sign, the pointers in req are NULL or valid.
            key_name: unsafe { required_str(r.key_name, "key_name") }?,
            input: SignInput::Digest {
                // SAFETY: as above.
                digest: unsafe { slice(r.digest, "digest") }?,
                hash: hash(r.hash_algorithm)?,
            },
            // SAFETY: as above.
            context: unsafe { sign_params(r.params) }?,
            // SAFETY: as above.
            user_context: unsafe { kv_list(&r.user_context, "user_context") }?,
        };
        let result = sign_into(&ctx.crypto, request, enc, &mut out);
        // SAFETY: resp passed versioned::read above.
        unsafe { versioned::write_back(resp, &out) };
        result
    })
}

/// What a verify request's signing metadata says.
struct VerifyMetadata {
    /// The response's encoding: the request's, or WIRE_V1 without one.
    encoding: MetadataEncoding,
    /// The version to verify against; `None` is the latest.
    key_version: Option<u32>,
    /// The hash a digest signature was made over; `None` without metadata.
    digest_hash: Option<i32>,
}

/// The signing metadata a verify request carries. `{NULL, 0}` means the
/// latest version, and the response is in WIRE_V1 (agc_verify_response).
///
/// # Safety
/// `md` is valid for the call (agc_crypto.h contract).
unsafe fn verify_metadata(md: agc_slice) -> Result<VerifyMetadata, FfiError> {
    // SAFETY: forwarded from this function's contract.
    let bytes = unsafe { slice(md, "metadata") }?;
    let Some(&first) = bytes.first() else {
        return Ok(VerifyMetadata { encoding: MetadataEncoding::WireV1, key_version: None, digest_hash: None });
    };
    let encoding = MetadataEncoding::from_byte(first)
        .ok_or_else(|| FfiError::invalid("metadata must begin with its encoding byte"))?;
    let md = metadata::decode(encoding, bytes)?;
    if md.key_version == 0 {
        return Err(FfiError::invalid("the metadata names no key version"));
    }
    Ok(VerifyMetadata { encoding, key_version: Some(md.key_version), digest_hash: Some(md.digest_hash) })
}

/// The common half of agc_verify and agc_digest_verify, on a response whose
/// `valid` is already 0.
fn verify_into(
    crypto: &CryptoOrchestrator,
    request: VerifyRequest,
    enc: MetadataEncoding,
    out: &mut agc_verify_response,
) -> Result<(), FfiError> {
    // The metadata output is optional: {NULL, 0} opts out; it is not a size
    // query. A short region stops the call before the key is touched.
    let wants_md = !(out.metadata.data.is_null() && out.metadata.cap == 0);
    let v = crypto.verify_admitting(request, wants_md.then_some(enc), |sizes| {
        if wants_md {
            out.metadata_len = sizes.metadata;
            if short(out.metadata, sizes.metadata) {
                return Err(FfiError::BufferTooSmall { needed: sizes.metadata });
            }
        }
        Ok(())
    })?;
    out.key_version = v.metadata.key_version;
    if !v.valid {
        out.metadata_len = 0;
        return Err(FfiError::SignatureInvalid);
    }
    if wants_md {
        let md = metadata::encode(&v.metadata, enc)?;
        out.metadata_len = md.len();
        put(out.metadata, &md)?;
    }
    out.valid = 1;
    Ok(())
}

/// Reads `resp` and records `valid = 0` in it before anything else can
/// fail (the D9 contract), then runs `body` and writes the response back.
///
/// # Safety
/// `resp` is NULL or the caller's struct with struct_size accessible bytes.
unsafe fn fail_closed(
    resp: *mut agc_verify_response,
    body: impl FnOnce(&mut agc_verify_response) -> Result<(), FfiError>,
) -> Result<(), FfiError> {
    // SAFETY: forwarded from this function's contract.
    let mut out = unsafe { versioned::read(resp, "resp") }?;
    out.valid = 0;
    out.metadata_len = 0;
    out.key_version = 0;
    // SAFETY: resp passed versioned::read above.
    unsafe { versioned::write_back(resp, &out) };
    let result = body(&mut out);
    debug_assert!(result.is_ok() == (out.valid == 1), "valid is 1 exactly on success");
    // SAFETY: as above.
    unsafe { versioned::write_back(resp, &out) };
    result
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn agc_verify(
    ctx: *mut agc_ctx,
    req: *const agc_verify_request,
    resp: *mut agc_verify_response,
) -> agc_rc {
    guard(|| {
        let body = |out: &mut agc_verify_response| {
            // SAFETY: ctx is NULL or a live context (agc_core.h contract).
            let ctx = unsafe { context(ctx) }?;
            // SAFETY: req is NULL or the caller's struct with struct_size readable bytes.
            let r = unsafe { versioned::read(req, "req") }?;
            // SAFETY: the pointers and slices in req are NULL or valid for the call.
            let md = unsafe { verify_metadata(r.metadata) }?;
            let request = VerifyRequest {
                // SAFETY: as above.
                key_name: unsafe { required_str(r.key_name, "key_name") }?,
                // SAFETY: as above.
                input: SignInput::Message(unsafe { slice(r.input, "input") }?),
                // SAFETY: as above.
                signature: unsafe { slice(r.signature, "signature") }?,
                key_version: md.key_version,
                // SAFETY: as above.
                context: unsafe { sign_params(r.params) }?,
                // SAFETY: as above.
                user_context: unsafe { kv_list(&r.user_context, "user_context") }?,
            };
            verify_into(&ctx.crypto, request, md.encoding, out)
        };
        // SAFETY: resp is NULL or the caller's struct (agc_crypto.h contract).
        unsafe { fail_closed(resp, body) }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn agc_digest_verify(
    ctx: *mut agc_ctx,
    req: *const agc_digest_verify_request,
    resp: *mut agc_verify_response,
) -> agc_rc {
    guard(|| {
        let body = |out: &mut agc_verify_response| {
            // SAFETY: ctx is NULL or a live context (agc_core.h contract).
            let ctx = unsafe { context(ctx) }?;
            // SAFETY: req is NULL or the caller's struct with struct_size readable bytes.
            let r = unsafe { versioned::read(req, "req") }?;
            // SAFETY: the pointers and slices in req are NULL or valid for the call.
            let md = unsafe { verify_metadata(r.metadata) }?;
            // The hash comes from the signing metadata (DigestVerifyRequest
            // has none of its own since api v0.3.0), so it is required.
            let digest_hash = md.digest_hash.ok_or_else(|| {
                FfiError::invalid("metadata is required: it names the hash the digest was signed with")
            })?;
            let request = VerifyRequest {
                // SAFETY: as above.
                key_name: unsafe { required_str(r.key_name, "key_name") }?,
                input: SignInput::Digest {
                    // SAFETY: as above.
                    digest: unsafe { slice(r.digest, "digest") }?,
                    hash: hash(digest_hash as u32)?,
                },
                // SAFETY: as above.
                signature: unsafe { slice(r.signature, "signature") }?,
                key_version: md.key_version,
                // SAFETY: as above.
                context: unsafe { sign_params(r.params) }?,
                // SAFETY: as above.
                user_context: unsafe { kv_list(&r.user_context, "user_context") }?,
            };
            verify_into(&ctx.crypto, request, md.encoding, out)
        };
        // SAFETY: resp is NULL or the caller's struct (agc_crypto.h contract).
        unsafe { fail_closed(resp, body) }
    })
}

/// The encoding a caller declares for a public key: the two a provider can
/// take one in (agc_verify_with_public_key_request).
fn public_key_format(f: agc_key_format) -> Result<Encoding, FfiError> {
    match f {
        agc_key_format_AGC_KEY_FORMAT_SPKI => Ok(Encoding::SpkiDer),
        agc_key_format_AGC_KEY_FORMAT_RAW => Ok(Encoding::Raw),
        agc_key_format_AGC_KEY_FORMAT_UNSPECIFIED => Err(FfiError::invalid("public_key_format is required")),
        other => Err(FfiError::invalid(format!("public_key_format {other} is not one a public key is taken in"))),
    }
}

/// `s` into a fixed array, NUL-terminated. Catalog and provider ids are
/// short; one that does not fit is the library's fault, not the caller's.
fn put_id(dst: &mut [c_char], s: &str) -> Result<(), FfiError> {
    if s.len() >= dst.len() {
        let msg = format!("{s:?} does not fit the response's {}-byte field", dst.len());
        return Err(Error::new(Code::Internal, "agc_verify_with_public_key", msg).into());
    }
    for (d, b) in dst.iter_mut().zip(s.bytes()) {
        *d = b as c_char;
    }
    dst[s.len()] = 0;
    Ok(())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn agc_verify_with_public_key(
    ctx: *mut agc_ctx,
    req: *const agc_verify_with_public_key_request,
    resp: *mut agc_verify_with_public_key_response,
) -> agc_rc {
    guard(|| {
        // SAFETY: resp is NULL or the caller's struct with struct_size accessible bytes.
        let mut out = unsafe { versioned::read(resp, "resp") }?;
        // Fail closed before anything else can fail (D9).
        out.valid = 0;
        out.template_id[0] = 0;
        out.provider_id[0] = 0;
        // SAFETY: resp passed versioned::read above.
        unsafe { versioned::write_back(resp, &out) };
        let result = (|| {
            // SAFETY: ctx is NULL or a live context (agc_core.h contract).
            let ctx = unsafe { context(ctx) }?;
            // SAFETY: req is NULL or the caller's struct with struct_size readable bytes.
            let r = unsafe { versioned::read(req, "req") }?;
            // Not consumed by any provider yet; rejected rather than dropped,
            // as for agc_create_key.
            if r.provider_configuration.count != 0 {
                return Err(FfiError::NotImplemented("provider_configuration"));
            }
            // SAFETY: the pointers and slices in req are NULL or valid for the
            // call (agc_crypto.h contract).
            let _audit_only = unsafe { kv_list(&r.user_context, "user_context") }?;
            let request = PublicKeyVerifyRequest {
                // SAFETY: as above.
                public_key: unsafe { slice(r.public_key, "public_key") }?,
                encoding: public_key_format(r.public_key_format)?,
                // SAFETY: as above.
                message: unsafe { slice(r.input, "input") }?,
                // SAFETY: as above.
                signature: unsafe { slice(r.signature, "signature") }?,
                // SAFETY: as above.
                context: unsafe { sign_params(r.params) }?,
                // SAFETY: as above.
                template_id: unsafe { required_str(r.template_id, "template_id") }?,
                // SAFETY: as above.
                policy: unsafe { required_str(r.policy_name, "policy_name") }?,
                // SAFETY: as above.
                provider_id: unsafe { optional_str(r.provider_id, "provider_id") }?.map(str::to_owned),
                // SAFETY: as above.
                provider_requirements: unsafe { provider_requirements(r.provider_requirements) }?,
            };
            let mut ids = Ok(());
            let valid = ctx.crypto.verify_with_public_key(request, |template, provider| {
                ids = put_id(&mut out.template_id, template).and_then(|()| put_id(&mut out.provider_id, provider));
            })?;
            ids?;
            if !valid {
                return Err(FfiError::SignatureInvalid);
            }
            out.valid = 1;
            Ok(())
        })();
        debug_assert!(result.is_ok() == (out.valid == 1), "valid is 1 exactly on success");
        // SAFETY: as above.
        unsafe { versioned::write_back(resp, &out) };
        result
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn agc_hash_algorithm_output_len(h: agc_hash_algorithm) -> usize {
    guard_value(0, || hash(h).ok().and_then(hash_output_len).unwrap_or(0))
}

/// 0 when the key is unknown or the arguments are unusable; the reason is
/// in agc_last_error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn agc_metadata_max_encoded_len(
    ctx: *mut agc_ctx,
    key_name: *const c_char,
    enc: agc_encoding,
    user_context: agc_kv_list,
) -> usize {
    // Set only on success, so every failure returns 0.
    let mut len = 0;
    guard(|| {
        // SAFETY: ctx is NULL or a live context (agc_core.h contract).
        let ctx = unsafe { context(ctx) }?;
        // SAFETY: key_name is NULL or a NUL-terminated string (agc_metadata.h contract).
        let key_name = unsafe { required_str(key_name, "key_name") }?;
        let enc = encoding(enc, "enc")?;
        // SAFETY: user_context follows the kv_list contract.
        let user_context = unsafe { kv_list(&user_context, "user_context") }?;
        len = ctx.crypto.metadata_max_len(key_name, enc, &user_context)?;
        Ok(())
    });
    len
}
