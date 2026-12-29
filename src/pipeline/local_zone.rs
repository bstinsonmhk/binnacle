//! Names this server is authoritative for.

use std::sync::Arc;

use super::{Filter, QueryContext};
use crate::{
    dns::Reply,
    zone::{Answer, Zones},
};

/// Answers from the zones of the seed file.
#[derive(Debug, Default)]
pub struct LocalZone {
    zones: Arc<Zones>,
}

impl LocalZone {
    /// Answers from these zones.
    pub fn new(zones: Arc<Zones>) -> Self {
        Self { zones }
    }
}

impl Filter for LocalZone {
    fn check(&self, context: &mut QueryContext) -> Option<Reply> {
        match self.zones.answer(&context.question) {
            Answer::Pass => None,
            Answer::Reply(reply) => Some(reply),
            Answer::Partly(part) => {
                context.local_part = Some(part);
                None
            }
        }
    }
}
