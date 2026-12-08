use crate::domain::core::{
    Algorithm, Code, CryptoOperation, Error, Scope, ScopeSpecification, SecurityProperties, SignatureScope,
    TemplateStatus,
};

use super::SecurityGuarantees;

/// An algorithm template: a fully specified algorithm, the scopes it serves
/// and the operations it allows in each. Immutable reference data.
///
/// The model's view of a catalog entry (Go's `template.Template` wraps the
/// API's `TemplateInfo`): what selection, policy and providers read. What
/// the C API reports about a template beyond that (display name,
/// description, CycloneDX properties, every algorithm parameter) stays with
/// the catalog loader. The scoped capabilities are checked once, when the
/// template is created, so a malformed catalog fails at load time and not
/// on a request.
#[derive(Debug, Clone)]
pub struct Template {
    id: String,
    status: TemplateStatus,
    algorithm: Algorithm,
    capabilities: Vec<Capability>,
    security_guarantees: Option<SecurityGuarantees>,
    standards: Vec<String>,
    key_material_family: String,
}

/// One scope a template serves, the operations it allows there, and what
/// it guarantees there if that differs from the template's own guarantees.
#[derive(Debug, Clone)]
pub struct Capability {
    pub spec: ScopeSpecification,
    pub operations: Vec<CryptoOperation>,
    pub security_guarantees: Option<SecurityGuarantees>,
}

/// What a template is made from (a catalog entry, or a test).
#[derive(Debug, Clone)]
pub struct TemplateParts {
    pub id: String,
    pub status: TemplateStatus,
    pub algorithm: Algorithm,
    pub capabilities: Vec<Capability>,
    /// The guarantees of every scope that declares none of its own.
    pub security_guarantees: Option<SecurityGuarantees>,
    /// The standards the template conforms to ("FIPS 186-5", ...).
    pub standards: Vec<String>,
    /// The family its key material belongs to ("AES", "ECDSA"); empty if
    /// the material may never serve another template.
    pub key_material_family: String,
}

impl Template {
    pub fn new(p: TemplateParts) -> Result<Self, Error> {
        const OP: &str = "Template::new";
        let invalid = |msg: String| Error::new(Code::InvalidArgument, OP, format!("template {:?}: {msg}", p.id));
        if p.id.is_empty() {
            return Err(invalid("template_id is empty".into()));
        }
        if p.capabilities.is_empty() {
            return Err(invalid("no scoped capabilities".into()));
        }
        for c in &p.capabilities {
            // Go's catalog rule (ValidateAcceptedDigestHashes): a
            // prehashed scope says which digest hashes it accepts.
            if is_prehashed(c.spec.scope) && c.spec.properties.accepted_digest_hashes.is_empty() {
                return Err(invalid(format!("prehashed scope {:?} must list accepted_digest_hashes", c.spec.scope)));
            }
        }
        Ok(Template {
            id: p.id,
            status: p.status,
            algorithm: p.algorithm,
            capabilities: p.capabilities,
            security_guarantees: p.security_guarantees,
            standards: p.standards,
            key_material_family: p.key_material_family,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn status(&self) -> TemplateStatus {
        self.status
    }

    pub fn algorithm(&self) -> &Algorithm {
        &self.algorithm
    }

    pub fn standards(&self) -> &[String] {
        &self.standards
    }

    pub fn key_material_family(&self) -> &str {
        &self.key_material_family
    }

    /// The template's own guarantees: those of every scope that declares
    /// none of its own.
    pub fn security_guarantees(&self) -> Option<&SecurityGuarantees> {
        self.security_guarantees.as_ref()
    }

    /// Whether intent-based selection may pick this template. Deprecated,
    /// forbidden and experimental templates are never picked implicitly.
    pub fn is_selectable(&self) -> bool {
        matches!(self.status(), TemplateStatus::Active | TemplateStatus::Acceptable)
    }

    pub fn capabilities(&self) -> &[Capability] {
        &self.capabilities
    }

    /// Whether any of the template's scopes satisfies `want` (Go: MatchesScope).
    pub fn matches(&self, want: &ScopeSpecification) -> bool {
        self.capabilities.iter().any(|c| c.spec.satisfies(want))
    }

    /// The concrete scope this template serves for `want`: the scope of its
    /// first capability that satisfies it. Resolves "any scope of the kind".
    pub fn scope_for(&self, want: &ScopeSpecification) -> Option<Scope> {
        self.capabilities.iter().find(|c| c.spec.satisfies(want)).map(|c| c.spec.scope)
    }

    /// The scope specification a new key version of this template records
    /// for `want` (Go: `resolveDigestHashes`): for a prehashed signature
    /// scope, the digest hashes it accepts are the requested list, which may
    /// narrow the template's, or the template's own when the request names
    /// none. A list on any other scope is refused.
    pub fn resolve_digest_hashes(&self, mut want: ScopeSpecification) -> Result<ScopeSpecification, Error> {
        const OP: &str = "Template::resolve_digest_hashes";
        check_requested_digest_hashes(&want)?;
        if !is_prehashed(want.scope) {
            return Ok(want);
        }
        let offered = self
            .capabilities
            .iter()
            .find(|c| c.spec.scope == want.scope)
            .map(|c| &c.spec.properties.accepted_digest_hashes)
            .filter(|h| !h.is_empty())
            .ok_or_else(|| {
                Error::new(
                    Code::Internal,
                    OP,
                    format!("template {} lists no accepted digest hash for {:?}", self.id(), want.scope),
                )
            })?;
        if let Some(h) = want.properties.accepted_digest_hashes.iter().find(|h| !offered.contains(h)) {
            return Err(Error::new(
                Code::InvalidArgument,
                OP,
                format!("template {} does not accept digest hash {h:?} for {:?}", self.id(), want.scope),
            ));
        }
        if want.properties.accepted_digest_hashes.is_empty() {
            want.properties.accepted_digest_hashes = offered.clone();
        }
        Ok(want)
    }

    /// The security properties of the first capability that satisfies `want`:
    /// what the template provides for that intent.
    pub fn security_for(&self, want: &ScopeSpecification) -> Option<SecurityProperties> {
        self.capabilities.iter().find(|c| c.spec.satisfies(want)).and_then(|c| c.spec.security)
    }

    /// Whether the template allows `operation` in `scope` (Go: SupportsOperation).
    pub fn supports_operation(&self, scope: &Scope, operation: CryptoOperation) -> bool {
        self.capabilities.iter().any(|c| &c.spec.scope == scope && c.operations.contains(&operation))
    }

    /// The security guarantees the template gives for `scope` (Go:
    /// `template.SecurityGuaranteesFor`): those its scoped capability for the
    /// scope declares, or else the template's own, the fallback the proto
    /// defines. None when neither declares any, or when the template does not
    /// serve the scope.
    pub fn security_guarantees_for(&self, scope: &Scope) -> Option<&SecurityGuarantees> {
        let c = self.capabilities.iter().find(|c| &c.spec.scope == scope)?;
        c.security_guarantees.as_ref().or(self.security_guarantees.as_ref())
    }
}

/// A requested digest-hash list belongs to a prehashed scope (Go:
/// validateRequestedDigestHashes, run before a template is chosen, so the
/// caller learns the request is wrong rather than that nothing matches).
pub fn check_requested_digest_hashes(want: &ScopeSpecification) -> Result<(), Error> {
    if !is_prehashed(want.scope) && !want.properties.accepted_digest_hashes.is_empty() {
        return Err(Error::new(
            Code::InvalidArgument,
            "check_requested_digest_hashes",
            format!("accepted_digest_hashes applies only to prehashed signature scopes, not {:?}", want.scope),
        ));
    }
    Ok(())
}

/// The scopes that sign a caller's digest (Go: `Scope.IsPrehashed`).
pub fn is_prehashed(scope: Scope) -> bool {
    matches!(
        scope,
        Scope::Signature(SignatureScope::Prehashed | SignatureScope::PrehashedWithContext)
    )
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// The parts of a minimal valid template serving `scope`, for tests.
    pub fn parts(id: &str, scope: Scope, status: TemplateStatus) -> TemplateParts {
        TemplateParts {
            id: id.into(),
            status,
            algorithm: Algorithm::Other("test"),
            capabilities: vec![Capability {
                spec: ScopeSpecification::any_of(scope),
                operations: vec![CryptoOperation::Sign],
                security_guarantees: None,
            }],
            security_guarantees: None,
            standards: Vec::new(),
            key_material_family: String::new(),
        }
    }

    /// A minimal valid template serving `scope`, for tests.
    pub fn template(id: &str, scope: Scope, status: TemplateStatus) -> Template {
        Template::new(parts(id, scope, status)).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{parts, template};
    use super::*;
    use crate::domain::core::{HashAlgorithm, SignatureScope, TemplateStatus};
    use crate::domain::template::FormalSecurityNotions;

    #[test]
    fn invalid_templates_are_rejected_at_creation() {
        let base = parts("t", Scope::Signature(SignatureScope::Standard), TemplateStatus::Active);
        let prehashed = parts("t", Scope::Signature(SignatureScope::Prehashed), TemplateStatus::Active);
        for broken in [
            TemplateParts { id: String::new(), ..base.clone() },
            TemplateParts { capabilities: vec![], ..base.clone() },
            prehashed.clone(),
        ] {
            assert_eq!(Template::new(broken).unwrap_err().code(), Code::InvalidArgument);
        }
        let mut listed = prehashed;
        listed.capabilities[0].spec.properties.accepted_digest_hashes = vec![HashAlgorithm::Sha256];
        assert!(Template::new(listed).is_ok(), "a prehashed scope that lists its digest hashes");
    }

    #[test]
    fn only_active_and_acceptable_are_selectable() {
        let t = |s| template("t", Scope::Signature(SignatureScope::Standard), s).is_selectable();
        assert!(t(TemplateStatus::Active) && t(TemplateStatus::Acceptable));
        assert!(!t(TemplateStatus::Deprecated) && !t(TemplateStatus::Forbidden));
        assert!(!t(TemplateStatus::Experimental) && !t(TemplateStatus::Unspecified));
    }

    #[test]
    fn security_guarantees_are_the_scope_s_else_the_template_s() {
        let standard = Scope::Signature(SignatureScope::Standard);
        let claim = |euf| SecurityGuarantees {
            formal: Some(FormalSecurityNotions { euf_cma: Some(euf), ..Default::default() }),
            ..Default::default()
        };
        let mut p = parts("t", standard, TemplateStatus::Active);
        let t = Template::new(p.clone()).unwrap();
        assert_eq!(t.security_guarantees_for(&standard), None, "neither declares any");

        p.security_guarantees = Some(claim(false));
        let t = Template::new(p.clone()).unwrap();
        assert_eq!(t.security_guarantees_for(&standard), Some(&claim(false)), "the template's own");
        assert_eq!(t.security_guarantees_for(&Scope::Signature(SignatureScope::Prehashed)), None, "scope not served");

        p.capabilities[0].security_guarantees = Some(claim(true));
        let t = Template::new(p).unwrap();
        assert_eq!(t.security_guarantees_for(&standard), Some(&claim(true)), "the scope's override the template's");
    }

    #[test]
    fn supports_only_declared_operations_in_declared_scopes() {
        let t = template("t", Scope::Signature(SignatureScope::Standard), TemplateStatus::Active);
        let standard = Scope::Signature(SignatureScope::Standard);
        assert!(t.supports_operation(&standard, CryptoOperation::Sign));
        assert!(!t.supports_operation(&standard, CryptoOperation::Verify));
        assert!(!t.supports_operation(&Scope::Signature(SignatureScope::Prehashed), CryptoOperation::Sign));
    }
}
