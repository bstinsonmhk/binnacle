//! Names exempt from blocking.

use super::{Exempt, Origin, Rule};
use crate::{block::AllowRules, dns::Question};

/// The configured allow rules.
#[derive(Debug, Default)]
pub struct Allowlist {
    rules: AllowRules,
}

impl Allowlist {
    /// Allows what the rules match.
    pub fn new(rules: AllowRules) -> Self {
        Self { rules }
    }
}

impl Exempt for Allowlist {
    fn allows(&self, question: &Question) -> Option<Rule> {
        self.rules.find(&question.name).map(|id| Rule {
            id,
            // Flags stand in for the seed file until there is one.
            origin: Origin::Seed,
        })
    }
}
