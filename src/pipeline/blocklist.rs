//! Blocked names. Arrives in milestone 2.

use super::{Filter, QueryContext};
use crate::dns::Reply;

/// Placeholder that blocks nothing.
#[derive(Debug)]
pub struct Blocklist;

impl Filter for Blocklist {
    fn check(&self, _context: &mut QueryContext) -> Option<Reply> {
        None
    }
}
