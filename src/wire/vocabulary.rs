//! Compile-time proof that the model's enums (`domain::core::vocabulary`)
//! and the API's enums of the same names agree, value for value and number
//! for number. An exhaustive match fails to compile when the API gains a
//! value, and an assertion fails when a number differs.

use crate::domain::core as model;
use crate::proto::api;

macro_rules! agree {
    ($($name:ident { $($v:ident),+ $(,)? })+) => {$(
        #[allow(deprecated)]
        const _: () = {
            #[allow(dead_code)]
            const fn every_api_value_is_in_the_model(a: api::$name) -> model::$name {
                match a { $(api::$name::$v => model::$name::$v,)+ }
            }
            $(assert!(api::$name::$v as i32 == model::$name::$v as i32);)+
        };
    )+};
}

agree! {
    SignatureScope { Unspecified, Standard, WithContext, Prehashed, PrehashedWithContext }
    AeadScope { Unspecified, Standard, Deterministic, Streaming }
    MacScope { Unspecified, Standard, Streaming }
    KemScope { Unspecified, Standard, Hybrid }
    KeyAgreementScope { Unspecified, Standard, Hybrid }
    KdfScope { Unspecified, ExtractExpand, Password, Agreement, Counter, Tls, Gost, Vendor }
    HashScope { Unspecified, Standard, Xof }
    KeyWrappingScope { Unspecified, Standard, WithPadding }
    SymmetricCipherScope { Unspecified, Block, Stream }
    DiskEncryptionScope { Unspecified, Standard }
    GenericSecretScope { Unspecified, Standard }
    NistSecurityLevel {
        Unspecified, NistSecurityLevel1, NistSecurityLevel2, NistSecurityLevel3, NistSecurityLevel4, NistSecurityLevel5,
    }
    NistStatus { Unspecified, Approved, Recommended, Acceptable, Deprecated, Forbidden }
    KeyLifecycleState { Unspecified, PreActive, Active, Suspended, Deactivated, Compromised, Destroyed, DestroyedCompromised }
    TemplateStatus { Unspecified, Active, Acceptable, Deprecated, Forbidden, Experimental }
    CryptoOperation {
        Unspecified, CreateKey, ReadKey, DeleteKey, RotateKey, TransformKey, ImportKey, ExportKey, UpdateKeyPolicy,
        MigrateKey, Encrypt, Decrypt, UpdateKeyState, Sign, Verify, DigestSign, DigestVerify, WrapKey, UnwrapKey,
        DeriveKey, GenerateMac, VerifyMac, Digest, Encapsulate, Decapsulate, KeyAgreement, GenerateRandom, SeedRandom,
        DigestEncrypt, DecryptDigest, SignEncrypt, DecryptVerify,
    }
    HashAlgorithm {
        Unspecified, Sha256, Sha384, Sha512, Sha512256, Sha224, Sha512224, Sha3256, Sha3384, Sha3512, Sha3224, Shake128,
        Shake256, Blake2b256, Blake2b384, Blake2b512, Blake2s256, Blake2s160, Blake2s224, Blake3, GostR341194,
        GostR34112012256, GostR34112012512, Sha1, Md5, Other,
    }
    EllipticCurve {
        Unspecified, P256, P384, P521, Curve25519, Curve448, Secp256k1, BrainpoolP256r1, BrainpoolP384r1,
        BrainpoolP512r1, BrainpoolP256t1, BrainpoolP384t1, BrainpoolP512t1, K163, B163, K233, B233, K283, B283, K409,
        B409, K571, B571,
    }
    SignatureFormat { Unspecified, Der, IeeeP1363, Raw }
    PaddingScheme { Unspecified, None, Pkcs7, Iso7816, X923, Zero }
    Ed25519Variant { Unspecified, Pure, Ctx, Ph }
    MlDsaParameterSet { Unspecified, MlDsa44, MlDsa65, MlDsa87 }
    MlKemParameterSet { Unspecified, MlKem512, MlKem768, MlKem1024 }
    KeyOrigin { Unspecified, Generated, Imported, Derived, Unwrapped }
    ProviderType { Unspecified, Software, Hsm, CloudKms, Remote }
    MigrationStrategy { Unspecified, ProviderSwitch, ExtractAndImport, WrappedTransfer, RekeyAndArchive, RekeyAndDestroy }
}
