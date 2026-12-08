//! The model's own enumerations. They have the numbers of the API's enums
//! of the same names (caas.crypto.v1), so a value crosses the boundary as
//! its number (`as i32`, `TryFrom<i32>`) at no cost, but the model does not
//! change when the generated code does: `wire::vocabulary` checks at compile
//! time that both sides still agree.

/// Defines a model enum with explicit numbers; the first value is the
/// default, as in protobuf. `TryFrom<i32>` gives back an unknown number.
macro_rules! vocabulary {
    ($($(#[$m:meta])* $name:ident { $first:ident = $n0:literal $(, $v:ident = $n:literal)* $(,)? })+) => {$(
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
        #[repr(i32)]
        pub enum $name {
            #[default]
            $first = $n0,
            $($v = $n,)*
        }

        impl TryFrom<i32> for $name {
            type Error = i32;
            fn try_from(v: i32) -> Result<Self, i32> {
                match v {
                    $n0 => Ok($name::$first),
                    $($n => Ok($name::$v),)*
                    _ => Err(v),
                }
            }
        }
    )+};
}

vocabulary! {
    /// The variants of the signature scope family.
    SignatureScope { Unspecified = 0, Standard = 1, WithContext = 2, Prehashed = 3, PrehashedWithContext = 4 }
    AeadScope { Unspecified = 0, Standard = 1, Deterministic = 2, Streaming = 3 }
    MacScope { Unspecified = 0, Standard = 1, Streaming = 2 }
    KemScope { Unspecified = 0, Standard = 1, Hybrid = 2 }
    KeyAgreementScope { Unspecified = 0, Standard = 1, Hybrid = 2 }
    KdfScope {
        Unspecified = 0, ExtractExpand = 1, Password = 2, Agreement = 3, Counter = 4, Tls = 5, Gost = 6, Vendor = 7,
    }
    HashScope { Unspecified = 0, Standard = 1, Xof = 2 }
    KeyWrappingScope { Unspecified = 0, Standard = 1, WithPadding = 2 }
    SymmetricCipherScope { Unspecified = 0, Block = 1, Stream = 2 }
    DiskEncryptionScope { Unspecified = 0, Standard = 1 }
    GenericSecretScope { Unspecified = 0, Standard = 1 }
    /// NIST post-quantum security categories 1-5.
    NistSecurityLevel {
        Unspecified = 0,
        NistSecurityLevel1 = 1,
        NistSecurityLevel2 = 2,
        NistSecurityLevel3 = 3,
        NistSecurityLevel4 = 4,
        NistSecurityLevel5 = 5,
    }
    /// An algorithm's standing with NIST.
    NistStatus { Unspecified = 0, Approved = 1, Recommended = 2, Acceptable = 3, Deprecated = 4, Forbidden = 5 }
    /// A key's lifecycle state (NIST SP 800-57).
    KeyLifecycleState {
        Unspecified = 0,
        PreActive = 1,
        Active = 2,
        Suspended = 3,
        Deactivated = 4,
        Compromised = 5,
        Destroyed = 6,
        DestroyedCompromised = 7,
    }
    /// A template's standing in the catalog.
    TemplateStatus { Unspecified = 0, Active = 1, Acceptable = 2, Deprecated = 3, Forbidden = 4, Experimental = 5 }
    /// What a template allows and a provider performs.
    CryptoOperation {
        Unspecified = 0,
        CreateKey = 1,
        ReadKey = 2,
        DeleteKey = 3,
        RotateKey = 4,
        TransformKey = 5,
        ImportKey = 6,
        ExportKey = 7,
        UpdateKeyPolicy = 8,
        MigrateKey = 9,
        Encrypt = 10,
        Decrypt = 11,
        UpdateKeyState = 12,
        Sign = 20,
        Verify = 21,
        DigestSign = 22,
        DigestVerify = 23,
        WrapKey = 30,
        UnwrapKey = 31,
        DeriveKey = 40,
        GenerateMac = 50,
        VerifyMac = 51,
        Digest = 60,
        Encapsulate = 70,
        Decapsulate = 71,
        KeyAgreement = 80,
        GenerateRandom = 90,
        SeedRandom = 91,
        DigestEncrypt = 100,
        DecryptDigest = 101,
        SignEncrypt = 102,
        DecryptVerify = 103,
    }
    /// A hash function. SHA-1 and MD5 are legacy: they keep a defined
    /// digest length but no template here signs with them.
    HashAlgorithm {
        Unspecified = 0,
        Sha256 = 1,
        Sha384 = 2,
        Sha512 = 3,
        Sha512256 = 4,
        Sha224 = 5,
        Sha512224 = 6,
        Sha3256 = 10,
        Sha3384 = 11,
        Sha3512 = 12,
        Sha3224 = 13,
        Shake128 = 20,
        Shake256 = 21,
        Blake2b256 = 30,
        Blake2b384 = 31,
        Blake2b512 = 32,
        Blake2s256 = 33,
        Blake2s160 = 34,
        Blake2s224 = 35,
        Blake3 = 40,
        GostR341194 = 50,
        GostR34112012256 = 51,
        GostR34112012512 = 52,
        Sha1 = 100,
        Md5 = 101,
        Other = 200,
    }
    EllipticCurve {
        Unspecified = 0,
        P256 = 1,
        P384 = 2,
        P521 = 3,
        Curve25519 = 10,
        Curve448 = 11,
        Secp256k1 = 20,
        BrainpoolP256r1 = 30,
        BrainpoolP384r1 = 31,
        BrainpoolP512r1 = 32,
        BrainpoolP256t1 = 33,
        BrainpoolP384t1 = 34,
        BrainpoolP512t1 = 35,
        K163 = 40,
        B163 = 41,
        K233 = 42,
        B233 = 43,
        K283 = 44,
        B283 = 45,
        K409 = 46,
        B409 = 47,
        K571 = 48,
        B571 = 49,
    }
    /// How a signature is encoded (ECDSA).
    SignatureFormat { Unspecified = 0, Der = 1, IeeeP1363 = 2, Raw = 3 }
    /// Block cipher padding (CBC).
    PaddingScheme { Unspecified = 0, None = 1, Pkcs7 = 2, Iso7816 = 3, X923 = 4, Zero = 5 }
    /// Pure Ed25519, Ed25519ctx or Ed25519ph (RFC 8032).
    Ed25519Variant { Unspecified = 0, Pure = 1, Ctx = 2, Ph = 3 }
    /// FIPS 204 parameter sets.
    MlDsaParameterSet { Unspecified = 0, MlDsa44 = 1, MlDsa65 = 2, MlDsa87 = 3 }
    /// FIPS 203 parameter sets.
    MlKemParameterSet { Unspecified = 0, MlKem512 = 1, MlKem768 = 2, MlKem1024 = 3 }
    /// Where a key version's material came from.
    KeyOrigin { Unspecified = 0, Generated = 1, Imported = 2, Derived = 3, Unwrapped = 4 }
    /// What kind of system a provider is.
    ProviderType { Unspecified = 0, Software = 1, Hsm = 2, CloudKms = 3, Remote = 4 }
    /// How a key moves to another provider.
    MigrationStrategy {
        Unspecified = 0,
        ProviderSwitch = 1,
        ExtractAndImport = 2,
        WrappedTransfer = 3,
        RekeyAndArchive = 4,
        RekeyAndDestroy = 5,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_round_trip_and_unknown_ones_come_back() {
        assert_eq!(KdfScope::try_from(KdfScope::Gost as i32), Ok(KdfScope::Gost));
        assert_eq!(KeyLifecycleState::try_from(99), Err(99));
        assert_eq!(NistStatus::default(), NistStatus::Unspecified);
    }
}
