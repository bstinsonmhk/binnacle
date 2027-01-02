//! Changes made while the server runs, on top of the flags, the variables and the seed
//! file.
//!
//! **Git stays the source of truth.** An [`Override`] is in memory only and lasts until it
//! is cleared, the server stops, or the configuration below says the same without it. Then
//! it has reached the seed file and ends. Until then it wins, also over a later version of
//! the seed file. So every override that exists is a difference from Git ("drift").
//!
//! A change of an override and a new seed file take the same way: under one lock, all
//! stages are built and swapped in at once. So neither can undo the other, and no query
//! sees a mix. An override that ends because of a new seed file ends in the same swap that
//! brings that file into use, so there is no moment at which neither of them applies.
//!
//! Local zones cannot be changed here yet. Milestone 7 adds that, next to [`Change`].

mod overrides;

use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::SystemTime,
};

pub use overrides::{Change, MAX_OVERRIDES, Override, Rejected, Setting};

use crate::{
    block::Blocklists,
    config::Effective,
    pipeline::{Allowlist, Blocklist, LocalZone, Pipeline, PrivateAnswers, Stages},
    zone::Zones,
};

/// What holds without any override.
pub(crate) struct Base {
    pub(crate) zones: Arc<Zones>,
    pub(crate) effective: Effective,
    pub(crate) lists: Arc<Blocklists>,
}

impl Base {
    /// The stages without any override.
    pub(crate) fn stages(&self) -> Stages {
        self.stages_with(&self.effective, &[], BTreeSet::new())
    }

    /// The stages for these settings, which the overrides are part of already.
    fn stages_with(
        &self,
        effective: &Effective,
        overrides: &[Override],
        off: BTreeSet<Arc<str>>,
    ) -> Stages {
        let added = overrides.iter().filter_map(|it| match &it.change {
            Change::Allow { rule, on: true } => Some(rule.to_string()),
            _ => None,
        });
        let allow = effective.allow.iter().cloned().collect();
        let exempt = effective.private_answers.iter().cloned().collect();
        let blocklist = Blocklist::new(Arc::clone(&self.lists), effective.answer);
        Stages {
            local_zone: Box::new(LocalZone::new(Arc::clone(&self.zones))),
            allowlist: Box::new(Allowlist::new(allow).with_runtime(added.collect())),
            blocklist: Box::new(blocklist.without(off)),
            private_answers: PrivateAnswers::new(exempt, effective.answer.ttl),
        }
    }
}

/// What a request to change something did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Done {
    /// The override is in use.
    Overridden,
    /// The configuration says this without an override, so the one before has ended.
    Cleared,
    /// It was so already.
    Unchanged,
}

/// The overrides, and the way to change what queries see.
pub struct Runtime {
    pipeline: Arc<Pipeline>,
    /// Held while stages are built and swapped, never while anything is read or awaited.
    state: Mutex<State>,
}

struct State {
    base: Base,
    /// At most one for each setting.
    overrides: Vec<Override>,
    /// What both say together.
    effective: Effective,
    /// Lists that were turned off and have left the configuration since. They can go on
    /// blocking until others have taken their place (see `LiveLists`), but not these.
    retired: BTreeSet<Arc<str>>,
}

impl Runtime {
    /// Starts without overrides. The pipeline has to use the stages of `base`.
    pub(crate) fn new(pipeline: Arc<Pipeline>, base: Base) -> Self {
        Self {
            pipeline,
            state: Mutex::new(State {
                effective: base.effective.clone(),
                base,
                overrides: Vec::new(),
                retired: BTreeSet::new(),
            }),
        }
    }

    /// Changes one setting from the next query on. `by` says who wants that.
    pub fn set(&self, change: Change, by: &str) -> Result<Done, Rejected> {
        let mut state = self.lock();
        change.check(&state.base.effective)?;
        let setting = change.setting();
        let place = state.overrides.iter().position(|it| it.is_for(&setting));
        let before = place.and_then(|place| state.overrides.get(place));
        let redundant = state.base.effective.says(&change);
        let same = before.map_or(redundant, |before| before.change == change);
        if same {
            return Ok(Done::Unchanged);
        }
        let mut overrides = state.overrides.clone();
        overrides.retain(|it| !it.is_for(&setting));
        if !redundant {
            if overrides.len() >= MAX_OVERRIDES {
                return Err(Rejected::TooMany);
            }
            overrides.push(Override {
                change: change.clone(),
                by: by.to_owned(),
                since: SystemTime::now(),
            });
        }
        self.apply(&mut state, overrides);
        tracing::info!(%change, by, "changed a setting while running");
        Ok(if redundant {
            Done::Cleared
        } else {
            Done::Overridden
        })
    }

    /// Ends the override of this setting. Returns `false` if there is none.
    pub fn clear(&self, setting: &Setting, by: &str) -> bool {
        self.clear_where(by, |it| it.is_for(setting)) > 0
    }

    /// Ends all overrides and returns how many there were.
    pub fn clear_all(&self, by: &str) -> usize {
        self.clear_where(by, |_| true)
    }

    fn clear_where(&self, by: &str, ends: impl Fn(&Override) -> bool) -> usize {
        let mut state = self.lock();
        let (ended, left): (Vec<_>, Vec<_>) = state.overrides.iter().cloned().partition(ends);
        if !ended.is_empty() {
            self.apply(&mut state, left);
        }
        for Override { change, .. } in &ended {
            tracing::info!(%change, by, "cleared a change made while running");
        }
        ended.len()
    }

    /// All overrides, the oldest first.
    pub fn overrides(&self) -> Vec<Override> {
        self.lock().overrides.clone()
    }

    /// The settings in use, overrides included.
    pub fn effective(&self) -> Effective {
        self.lock().effective.clone()
    }

    /// Puts a new configuration below the overrides and ends those that it makes
    /// redundant.
    pub(crate) fn rebase(&self, base: Base) {
        let mut state = self.lock();
        let (ended, left): (Vec<_>, Vec<_>) = state
            .overrides
            .iter()
            .cloned()
            .partition(|it| base.effective.says(&it.change));
        let off = ended.iter().filter_map(|it| it.change.list_turned_off());
        let mut retired: BTreeSet<_> = off.cloned().collect();
        retired.append(&mut state.retired);
        if !retired.is_empty() {
            let present: BTreeSet<_> = base.lists.status().into_iter().map(|it| it.id).collect();
            retired.retain(|list| present.contains(list) && !base.effective.has_list(list));
        }
        state.retired = retired;
        state.base = base;
        self.apply(&mut state, left);

        for Override { change, .. } in &ended {
            tracing::info!(
                %change,
                "a change made while running has ended, because the seed file says the same now"
            );
        }
        if !state.overrides.is_empty() {
            tracing::warn!(
                count = state.overrides.len(),
                "changes made while running are not in the seed file, and win over it"
            );
        }
        for Override { change, by, .. } in &state.overrides {
            tracing::info!(%change, by, "this change made while running stays in use");
        }
    }

    /// Builds everything, then swaps it in.
    fn apply(&self, state: &mut State, overrides: Vec<Override>) {
        let effective = state.base.effective.with(&overrides);
        let off = overrides
            .iter()
            .filter_map(|it| it.change.list_turned_off());
        let off = off.chain(&state.retired).cloned().collect();
        let stages = state.base.stages_with(&effective, &overrides, off);
        self.pipeline.replace(stages);
        state.effective = effective;
        state.overrides = overrides;
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests;
