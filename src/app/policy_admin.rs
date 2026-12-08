use std::sync::Arc;

use crate::domain::core::{Code, Error, ScopeSpecification};
use crate::domain::key::KeyRepository;
use crate::domain::policy::{Manager, Policy};
use crate::domain::template::TemplateRegistry;

/// Policy administration (the CryptoPolicyService use cases). An application
/// service rather than the policy engine itself because deleting a policy
/// must look at keys: a policy still bound to keys cannot be deleted
/// (agc_policy.h, referential integrity).
pub struct PolicyAdmin {
    policies: Arc<dyn Manager>,
    keys: Arc<dyn KeyRepository>,
    templates: Arc<dyn TemplateRegistry>,
}

/// The templates a policy allows (Go: ListAllowedAlgorithms).
#[derive(Debug, PartialEq, Eq)]
pub struct AllowedAlgorithms {
    /// The version evaluated.
    pub policy_version: i64,
    /// In the policy's order of preference.
    pub allowed: Vec<String>,
    /// Allowed only for receiving. The rules language has no way to say
    /// this, so it is always empty here (as in Go).
    pub legacy: Vec<String>,
}

impl PolicyAdmin {
    pub fn new(policies: Arc<dyn Manager>, keys: Arc<dyn KeyRepository>, templates: Arc<dyn TemplateRegistry>) -> Self {
        PolicyAdmin { policies, keys, templates }
    }

    /// `format` "" or "json": the one rules language this library parses
    /// (Go: checkFormat).
    pub fn create(&self, name: &str, document: &str, format: &str) -> Result<Policy, Error> {
        check_format(format, "PolicyAdmin::create")?;
        self.policies.create_policy(name, document)
    }

    pub fn get(&self, name: &str) -> Result<Policy, Error> {
        self.policies.get_policy(name)
    }

    pub fn update(&self, name: &str, document: &str, format: &str, expected_version: i64) -> Result<Policy, Error> {
        check_format(format, "PolicyAdmin::update")?;
        self.policies.update_policy(name, document, expected_version)
    }

    pub fn list(&self) -> Result<Vec<Policy>, Error> {
        self.policies.list_policies()
    }

    /// The policies in `folder` at any depth (Go: ListPoliciesWithPrefix):
    /// names are paths separated by `/`, and "test" holds "test/a" and
    /// "test/x/b" but not "test" itself or "testing". Trailing slashes do
    /// not matter; "" is every policy.
    pub fn list_in(&self, folder: &str) -> Result<Vec<Policy>, Error> {
        let folder = folder.trim_end_matches('/');
        let mut all = self.list()?;
        if !folder.is_empty() {
            all.retain(|p| p.name().strip_prefix(folder).is_some_and(|rest| rest.starts_with('/')));
        }
        Ok(all)
    }

    /// The templates the policy allows, in its order, and with `filter`
    /// only those that serve that intent, matched as key creation matches
    /// its scope (Go leaves the filter as a TODO). Version and templates
    /// come from one read of the policy.
    pub fn allowed_algorithms(
        &self,
        name: &str,
        filter: Option<&ScopeSpecification>,
    ) -> Result<AllowedAlgorithms, Error> {
        if name.is_empty() {
            return Err(Error::new(Code::InvalidArgument, "PolicyAdmin::allowed_algorithms", "a policy is required"));
        }
        let p = self.policies.get_policy(name)?;
        let serves = |id: &String| filter.is_none_or(|want| self.templates.get(id).is_some_and(|t| t.matches(want)));
        Ok(AllowedAlgorithms {
            policy_version: p.version(),
            allowed: p.rules().allowed_templates().iter().filter(|id| serves(id)).cloned().collect(),
            legacy: Vec::new(),
        })
    }

    /// Known gap: a key created between the check and the delete is bound to
    /// a policy that no longer exists. Its operations then fail with
    /// `PolicyNotFound` (fail closed). A transactional store closes the gap.
    pub fn delete(&self, name: &str) -> Result<(), Error> {
        let bound = self.keys.list()?.iter().filter(|k| k.policy() == name).count();
        if bound > 0 {
            return Err(Error::new(
                Code::PolicyViolation,
                "PolicyAdmin::delete",
                format!("policy {name} is still bound to {bound} key(s)"),
            ));
        }
        self.policies.delete_policy(name)
    }
}

/// The format every stored policy has: the JSON rules language.
pub const POLICY_FORMAT: &str = "json";

fn check_format(format: &str, op: &'static str) -> Result<(), Error> {
    if format.is_empty() || format == POLICY_FORMAT {
        return Ok(());
    }
    Err(Error::new(
        Code::InvalidArgument,
        op,
        format!("unsupported policy format {format:?}: only {POLICY_FORMAT:?} is supported"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::storage::{InMemoryKeyRepository, InMemoryPolicyRepository, InMemoryTemplateRegistry};
    use crate::domain::core::{AeadScope, Scope, SignatureScope};
    use crate::domain::key::testing::key;
    use crate::domain::policy::Enforcer;

    fn admin(keys: Arc<InMemoryKeyRepository>) -> PolicyAdmin {
        let policies = Arc::new(Enforcer::new(Arc::new(InMemoryPolicyRepository::new())));
        PolicyAdmin::new(policies, keys, InMemoryTemplateRegistry::standard())
    }

    fn names(policies: Vec<Policy>) -> Vec<String> {
        policies.iter().map(|p| p.name().to_owned()).collect()
    }

    #[test]
    fn a_folder_lists_what_is_under_it_at_any_depth() {
        let admin = admin(Arc::new(InMemoryKeyRepository::new()));
        for name in ["test", "test/a", "test/x/b", "testing", "prod/ns1/p"] {
            admin.create(name, "{}", "").unwrap();
        }
        let under = |folder: &str| {
            let mut n = names(admin.list_in(folder).unwrap());
            n.sort();
            n
        };
        assert_eq!(under("test"), ["test/a", "test/x/b"]);
        assert_eq!(under("test/"), ["test/a", "test/x/b"]);
        assert_eq!(under("test/x"), ["test/x/b"]);
        assert_eq!(under("prod"), ["prod/ns1/p"]);
        assert!(under("tes").is_empty());
        assert_eq!(under("").len(), 5);
    }

    #[test]
    fn allowed_algorithms_keep_the_policy_order_and_the_filter_narrows_them() {
        let admin = admin(Arc::new(InMemoryKeyRepository::new()));
        let doc = r#"{"version": "1", "allowed_templates": ["ml-dsa-65", "aes-256-gcm-128-96", "ed25519"]}"#;
        admin.create("p", doc, "").unwrap();
        admin.update("p", doc, "", 0).unwrap();

        let all = admin.allowed_algorithms("p", None).unwrap();
        assert_eq!(
            all,
            AllowedAlgorithms {
                policy_version: 2,
                allowed: vec!["ml-dsa-65".into(), "aes-256-gcm-128-96".into(), "ed25519".into()],
                legacy: vec![],
            }
        );
        let signing = ScopeSpecification::any_of(Scope::Signature(SignatureScope::Standard));
        assert_eq!(admin.allowed_algorithms("p", Some(&signing)).unwrap().allowed, ["ml-dsa-65", "ed25519"]);
        let aead = ScopeSpecification::any_of(Scope::Aead(AeadScope::Standard));
        assert_eq!(admin.allowed_algorithms("p", Some(&aead)).unwrap().allowed, ["aes-256-gcm-128-96"]);

        assert_eq!(admin.allowed_algorithms("missing", None).unwrap_err().code(), Code::PolicyNotFound);
    }

    #[test]
    fn a_policy_bound_to_keys_cannot_be_deleted() {
        let keys = Arc::new(InMemoryKeyRepository::new());
        let admin = admin(keys.clone());
        admin.create("p", "{}", "").unwrap();
        admin.create("unused", "{}", "").unwrap();
        let k = keys.create(key("k1", "k")).unwrap(); // bound to policy "p"

        let err = admin.delete("p").unwrap_err();
        assert_eq!(err.code(), Code::PolicyViolation);
        assert!(err.message().contains("1 key"), "{}", err.message());
        admin.delete("unused").unwrap();

        keys.delete(k.id()).unwrap();
        admin.delete("p").unwrap();
    }
}
