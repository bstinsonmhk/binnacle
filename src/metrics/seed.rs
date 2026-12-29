//! Metrics about the seed file. They exist only if there is one.
//!
//! | Name | Type | Labels |
//! | --- | --- | --- |
//! | `binnacle_seed_info` | gauge, always 1 | `version`, `hash` |
//! | `binnacle_seed_loads_total` | counter | `result`: `loaded`, `rejected` |
//! | `binnacle_seed_last_load_success` | gauge | |
//! | `binnacle_seed_restart_needed` | gauge | |

use std::sync::{Arc, Mutex, PoisonError};

use prometheus_client::{
    encoding::EncodeLabelSet,
    metrics::{counter::Counter, family::Family, gauge::Gauge},
    registry::Registry,
};

use crate::seed::{FORMAT_VERSION, Seed};

#[derive(Clone, Debug, PartialEq, Eq, Hash, EncodeLabelSet)]
struct InfoLabels {
    version: u32,
    hash: Arc<str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, EncodeLabelSet)]
struct ResultLabel {
    result: &'static str,
}

/// What happened to the seed file.
#[derive(Debug, Default)]
pub struct SeedMetrics {
    info: Family<InfoLabels, Gauge>,
    shown: Mutex<Option<InfoLabels>>,
    loads: Family<ResultLabel, Counter>,
    last_success: Gauge,
    restart_needed: Gauge,
}

impl SeedMetrics {
    /// Registers all of them.
    pub fn new(registry: &mut Registry) -> Self {
        let all = Self::default();
        registry.register(
            "seed_info",
            "The content of the seed file in use. Missing if there is none, because the file \
             was wrong from the start",
            all.info.clone(),
        );
        registry.register(
            "seed_loads",
            "New contents of the seed file, by whether they were put to use",
            all.loads.clone(),
        );
        registry.register(
            "seed_last_load_success",
            "1 if the seed file as it is now is in use, 0 if it was rejected",
            all.last_success.clone(),
        );
        registry.register(
            "seed_restart_needed",
            "1 if the seed file has settings that need a restart to have an effect",
            all.restart_needed.clone(),
        );
        // From zero: Prometheus cannot see a counter's first step otherwise.
        for result in ["loaded", "rejected"] {
            drop(all.loads.get_or_create(&ResultLabel { result }));
        }
        all
    }

    /// Shows this seed as the one in use.
    pub fn in_use(&self, seed: &Seed) {
        let labels = InfoLabels {
            version: FORMAT_VERSION,
            hash: Arc::clone(seed.hash()),
        };
        let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(before) = shown.take().filter(|before| *before != labels) {
            self.info.remove(&before);
        }
        self.info.get_or_create(&labels).set(1);
        *shown = Some(labels);
    }

    /// Counts a new content of the file.
    pub fn count(&self, worked: bool) {
        let result = if worked { "loaded" } else { "rejected" };
        self.loads.get_or_create(&ResultLabel { result }).inc();
        self.last_success.set(worked.into());
    }

    /// Notes whether a restart would change anything.
    pub fn needs_restart(&self, needed: bool) {
        self.restart_needed.set(needed.into());
    }
}
