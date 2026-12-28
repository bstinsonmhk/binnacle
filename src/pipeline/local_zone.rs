//! Names this server is authoritative for. Arrives in milestone 4.

use super::{Filter, QueryContext};
use crate::dns::Reply;

/// Placeholder with no zones.
#[derive(Debug)]
pub struct LocalZone;

impl Filter for LocalZone {
    fn check(&self, _context: &mut QueryContext) -> Option<Reply> {
        None
    }
}
