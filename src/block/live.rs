//! Blocklists that can be added and removed while the server runs.

use std::{
    collections::hash_map::RandomState,
    path::{Path, PathBuf},
    sync::Arc,
};

use tokio::task::JoinSet;

use super::{Blocklists, Fetcher, List, RefreshPolicy, Refresher, Source};

/// Keeps the lists that the configuration names, and refreshes each on its own, so that
/// a change leaves the others alone.
///
/// **Blocking does not stop because of a change.** If a new list has no copy yet, those
/// that it may replace go on blocking until it has one, however long that takes.
pub struct LiveLists {
    policy: RefreshPolicy,
    max_bytes: usize,
    state: Option<PathBuf>,
    current: Arc<Blocklists>,
    /// Lists that are not being refreshed yet.
    waiting: Vec<(Source, Refresher)>,
    /// One task for each list. Dropping a set stops it.
    tasks: Vec<(Source, JoinSet<()>)>,
}

impl LiveLists {
    /// No lists yet. Copies are kept below `state`, or not at all.
    pub fn new(policy: RefreshPolicy, max_bytes: usize, state: Option<&Path>) -> Self {
        Self {
            policy,
            max_bytes,
            state: state.map(Path::to_owned),
            current: Arc::new(Blocklists::new(Vec::new())),
            waiting: Vec::new(),
            tasks: Vec::new(),
        }
    }

    /// Changes to these lists. The ones that were there before keep their content, and
    /// saved copies of the new ones are loaded. This reads files and computes, so it
    /// must not run on a thread that serves queries.
    ///
    /// The lists before stay as they are, for the queries that still use them.
    pub fn replace(&mut self, sources: &[Source]) -> Arc<Blocklists> {
        let keys = &self.current.keys;
        let before = self.current.active();
        let find = |source: &Source| before.iter().find(|list| list.source == *source).cloned();
        let mut added = Vec::new();
        let lists: Vec<_> = sources
            .iter()
            .map(|source| {
                find(source).unwrap_or_else(|| {
                    let list = Arc::new(List::new(source.clone()));
                    added.push(Arc::clone(&list));
                    list
                })
            })
            .collect();

        self.waiting.retain(|(source, _)| sources.contains(source));
        self.tasks.retain(|(source, _)| sources.contains(source));
        for list in &lists {
            let source = &list.source;
            // A list that was only kept and is wanted again has no task either.
            let is_new = !self.waiting.iter().any(|(known, _)| known == source)
                && !self.tasks.iter().any(|(known, _)| known == source);
            if is_new {
                let mut refresher = self.refresher(list, keys);
                if list.current.load().is_none() {
                    refresher.load_saved();
                }
                self.waiting.push((source.clone(), refresher));
            }
        }

        let mut next = Blocklists::with_lists(lists, keys.clone());
        next.awaited = added;
        // Those that lists are kept for already, if they are still wanted. Not a list
        // that merely never worked: removing another one has nothing to do with it.
        if !self.current.kept.load().is_empty() {
            let still = self.current.awaited.iter();
            let still = still.filter(|list| sources.contains(&list.source));
            next.awaited.extend(still.cloned());
        }
        let removed = before
            .into_iter()
            .filter(|list| !sources.contains(&list.source) && list.current.load().is_some());
        next.kept.store(Arc::new(removed.collect()));
        if next.is_waiting() {
            for list in next.kept.load().iter() {
                tracing::warn!(
                    list = &*list.id,
                    "this blocklist is no longer configured, but keeps blocking until the new \
                     ones are downloaded"
                );
            }
        } else {
            next.kept.store(Arc::default());
        }
        self.current = Arc::new(next);
        Arc::clone(&self.current)
    }

    fn refresher(&self, list: &Arc<List>, keys: &RandomState) -> Refresher {
        let alone = Blocklists::with_lists(vec![Arc::clone(list)], keys.clone());
        Refresher::new(
            Arc::new(alone),
            self.policy.clone(),
            self.max_bytes,
            self.state.as_deref(),
        )
    }

    /// Starts to refresh the lists that are new. Needs a runtime.
    pub fn refresh(&mut self, fetcher: &Arc<Fetcher>) {
        for (source, refresher) in self.waiting.drain(..) {
            self.tasks
                .push((source, refresher.start(Arc::clone(fetcher))));
        }
    }

    /// Lets go of removed lists once the new ones are there. Call it now and then.
    pub fn tidy(&self) {
        if !self.current.kept.load().is_empty() && !self.current.is_waiting() {
            self.current.kept.store(Arc::default());
            tracing::info!("the new blocklists are in use, so the removed ones no longer are");
        }
    }
}

impl Blocklists {
    /// Whether a new list still has no copy.
    fn is_waiting(&self) -> bool {
        self.awaited
            .iter()
            .any(|list| list.current.load().is_none())
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use super::*;
    use crate::{block::parse::parse, config::BlockingConfig};

    fn source(name: &str) -> Source {
        format!("https://{name}.example/").parse().unwrap()
    }

    fn live() -> LiveLists {
        LiveLists::new(BlockingConfig::default().refresh, 1000, None)
    }

    /// Gives a list its first copy, which blocks the name of its server under `.test`.
    fn download(lists: &Blocklists, name: &str) {
        let list = lists.lists.iter().find(|list| list.source == source(name));
        let text = format!("{name}.test\n");
        let parsed = parse(text.as_bytes(), crate::block::Format::Auto, 10, &lists.keys);
        list.unwrap().replace(parsed.unwrap(), SystemTime::now());
    }

    fn blocks(lists: &Blocklists, name: &str) -> bool {
        let name = format!("{name}.test.").parse().unwrap();
        !lists.matching(&name).is_empty()
    }

    #[test]
    fn a_change_keeps_the_content_of_the_lists_that_stay() {
        let mut live = live();
        let first = live.replace(&[source("a"), source("b")]);
        download(&first, "a");
        download(&first, "b");
        let second = live.replace(&[source("b")]);
        assert!(blocks(&second, "b") && !blocks(&second, "a"));
        // A query that began before the change is not disturbed.
        assert!(blocks(&first, "a"));
        assert_eq!(second.status().len(), 1);
        assert!(live.replace(&[]).status().is_empty());
    }

    #[test]
    fn a_replaced_list_blocks_until_the_new_one_is_there() {
        let mut live = live();
        download(&live.replace(&[source("a")]), "a");
        let lists = live.replace(&[source("b")]);
        live.tidy();
        assert!(blocks(&lists, "a"));
        assert_eq!(lists.status().len(), 2);
        // Another change meanwhile does not end it either.
        let lists = live.replace(&[source("b"), source("c")]);
        download(&lists, "c");
        live.tidy();
        assert!(blocks(&lists, "a") && blocks(&lists, "c"));

        download(&lists, "b");
        live.tidy();
        assert!(!blocks(&lists, "a") && blocks(&lists, "b"));
        assert_eq!(lists.status().len(), 2);
    }

    #[test]
    fn a_removed_list_does_not_wait_for_one_that_was_there_before() {
        let mut live = live();
        let lists = live.replace(&[source("a"), source("broken")]);
        download(&lists, "a");
        assert!(blocks(&lists, "a"));
        assert!(!blocks(&live.replace(&[source("broken")]), "a"));
    }
}
