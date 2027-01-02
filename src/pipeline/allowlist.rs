//! Names exempt from blocking.

use std::collections::BTreeSet;

use super::{Exempt, Origin, Rule};
use crate::{block::AllowRules, dns::Question};

/// The configured allow rules.
#[derive(Debug, Default)]
pub struct Allowlist {
    rules: AllowRules,
    /// Those that were added while running.
    runtime: BTreeSet<String>,
}

impl Allowlist {
    /// Allows what the rules match.
    pub fn new(rules: AllowRules) -> Self {
        Self {
            rules,
            runtime: BTreeSet::new(),
        }
    }

    /// Says which of the rules were added while running.
    pub fn with_runtime(mut self, runtime: BTreeSet<String>) -> Self {
        self.runtime = runtime;
        self
    }
}

impl Exempt for Allowlist {
    fn allows(&self, question: &Question) -> Option<Rule> {
        self.rules.find(&question.name).map(|id| Rule {
            // Flags count as the seed file.
            origin: if self.runtime.contains(&*id) {
                Origin::Runtime
            } else {
                Origin::Seed
            },
            id,
        })
    }
}
