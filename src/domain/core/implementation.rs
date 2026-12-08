//! What a provider claims about its implementation (API:
//! `ImplementationProperties`): certifications, audits and engineering
//! properties. Reported with providers and key versions; a provider must
//! not claim what an audit would contradict (DEVIATIONS.md G17).

use std::collections::BTreeMap;
use std::time::SystemTime;

/// Every `Option<bool>` is a claim: `None` means "not stated", which is not
/// the same as `Some(false)`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImplementationProperties {
    pub fips_140: Option<Fips140Certification>,
    pub common_criteria_certified: Option<bool>,
    pub audits: Vec<AuditReport>,
    pub formally_verified: Option<bool>,
    pub verification_framework: String,
    pub memory_safe_language: Option<bool>,
    pub implementation_language: String,
    pub constant_time: Option<bool>,
    pub side_channel_hardened: Option<bool>,
    pub hardware_accelerated: Option<bool>,
    pub hardware_features: Vec<String>,
    pub no_known_cve: Option<bool>,
    pub unpatched_cves: Vec<String>,
    pub additional: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Fips140Certification {
    pub certified: bool,
    /// The FIPS 140 security level, 1-4; 0 when not stated.
    pub level: i32,
    pub certificate_number: String,
    pub module_name: String,
    pub validation_date: Option<SystemTime>,
    pub expiration_date: Option<SystemTime>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuditReport {
    pub auditor: String,
    pub report_date: Option<SystemTime>,
    pub report_id: String,
    pub scope: String,
    pub findings_summary: String,
    pub report_url: String,
}
