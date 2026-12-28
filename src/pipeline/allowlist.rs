//! Names exempt from blocking. Arrives in milestone 2.
//!
//! An allowed name still has to be resolved, so this stage never replies. It
//! sets [`QueryContext::allowed`] instead.

use super::{Filter, QueryContext};
use crate::dns::Reply;

/// Placeholder that allows nothing explicitly.
#[derive(Debug)]
pub struct Allowlist;

impl Filter for Allowlist {
    fn check(&self, _context: &mut QueryContext) -> Option<Reply> {
        None
    }
}
