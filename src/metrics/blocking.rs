//! Metrics about blocking.
//!
//! | Name | Type | Labels |
//! | --- | --- | --- |
//! | `binnacle_blocked_queries_total` | counter | `list` |
//! | `binnacle_allowed_queries_total` | counter | |
//! | `binnacle_blocklist_names` | gauge | `list` |
//! | `binnacle_blocklist_bytes` | gauge | `list` |
//! | `binnacle_blocklist_rejected_entries` | gauge | `list` |
//! | `binnacle_blocklist_age_seconds` | gauge | `list` |
//! | `binnacle_blocklist_doublings_total` | counter | `list` |
//! | `binnacle_blocklist_fetches_total` | counter | `list`, `result` |
//! | `binnacle_blocklist_last_fetch_success` | gauge | `list` |
//!
//! `list` is the [label](crate::block::Source::label) of a list, so there are as many values as the operator
//! configured. Nothing that a list or a client says becomes a label.

use std::{
    collections::HashSet,
    sync::{Arc, Mutex, PoisonError, atomic::Ordering::Relaxed},
};

use prometheus_client::{
    encoding::EncodeLabelSet,
    metrics::{counter::Counter, family::Family, gauge::Gauge},
    registry::Registry,
};

use crate::{
    block::{Blocklists, FetchResult, ListStatus},
    pipeline::{Outcome, QueryRecord, Verdict},
};

#[derive(Clone, Debug, PartialEq, Eq, Hash, EncodeLabelSet)]
struct ListLabel {
    list: Arc<str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, EncodeLabelSet)]
struct FetchLabels {
    list: Arc<str>,
    result: &'static str,
}

type PerList = Family<ListLabel, Gauge>;

/// The metrics, and the lists that most of them describe.
#[derive(Default)]
pub(super) struct BlockingMetrics {
    lists: Mutex<Option<Arc<Blocklists>>>,
    /// The labels that the gauges have now.
    shown: Mutex<HashSet<Arc<str>>>,
    blocked: Family<ListLabel, Counter>,
    allowed: Counter,
    names: PerList,
    bytes: PerList,
    rejected: PerList,
    age: PerList,
    last_success: PerList,
    doublings: Family<ListLabel, Counter>,
    fetches: Family<FetchLabels, Counter>,
}

impl BlockingMetrics {
    /// Registers all of them.
    pub(super) fn new(registry: &mut Registry) -> Self {
        let all = Self::default();
        registry.register(
            "blocked_queries",
            "Queries blocked, by the first list that has the name",
            all.blocked.clone(),
        );
        registry.register(
            "allowed_queries",
            "Queries that an allow rule matched, whether or not a list has the name",
            all.allowed.clone(),
        );
        for (name, help, gauge) in [
            (
                "blocklist_names",
                "Names in each blocklist, 0 if there is no copy of it",
                &all.names,
            ),
            (
                "blocklist_bytes",
                "Memory used by the names of each blocklist",
                &all.bytes,
            ),
            (
                "blocklist_rejected_entries",
                "Entries of each blocklist that made no sense and were skipped",
                &all.rejected,
            ),
            (
                "blocklist_age_seconds",
                "Time since the server last confirmed that our copy of each blocklist is \
                 current. Missing if there is no copy",
                &all.age,
            ),
            (
                "blocklist_last_fetch_success",
                "1 if the last attempt to refresh each blocklist worked, 0 if not. Missing \
                 before the first",
                &all.last_success,
            ),
        ] {
            registry.register(name, help, gauge.clone());
        }
        registry.register(
            "blocklist_doublings",
            "New versions with more than twice the names of the one before, which may be an \
             attack",
            all.doublings.clone(),
        );
        registry.register(
            "blocklist_fetches",
            "Attempts to refresh each blocklist, by result",
            all.fetches.clone(),
        );
        all
    }

    /// Reports on these lists from now on.
    pub(super) fn watch(&self, lists: Arc<Blocklists>) {
        for status in lists.status() {
            // From zero: Prometheus cannot see a counter's first step otherwise.
            drop(self.blocked.get_or_create(&ListLabel { list: status.id }));
        }
        *self.lists.lock().unwrap_or_else(PoisonError::into_inner) = Some(lists);
    }

    /// Counts one finished query.
    pub(super) fn observe(&self, record: &QueryRecord) {
        if record.policy.verdict == Verdict::Allowed {
            self.allowed.inc();
        }
        if record.outcome == Outcome::Blocked
            && let Some(list) = &record.list
        {
            let list = Arc::clone(list);
            self.blocked.get_or_create(&ListLabel { list }).inc();
        }
    }

    /// Removes the gauges of lists that are no longer in use. The counters stay, because
    /// what they counted did happen.
    fn forget_all_but(&self, status: &[ListStatus]) {
        let now = status.iter().map(|status| Arc::clone(&status.id)).collect();
        let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        for list in shown.difference(&now) {
            let label = ListLabel {
                list: Arc::clone(list),
            };
            for gauge in [
                &self.names,
                &self.bytes,
                &self.rejected,
                &self.age,
                &self.last_success,
            ] {
                gauge.remove(&label);
            }
        }
        *shown = now;
    }

    /// Reads the state of the lists, before the metrics are shown.
    pub(super) fn update(&self) {
        let lists = self.lists.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(status) = lists.as_ref().map(|lists| lists.status()) else {
            return;
        };
        drop(lists);
        self.forget_all_but(&status);
        for status in status {
            let label = ListLabel {
                list: Arc::clone(&status.id),
            };
            let set = |family: &PerList, value: u64| {
                let value = i64::try_from(value).unwrap_or(i64::MAX);
                family.get_or_create(&label).set(value);
            };
            set(&self.names, status.names as u64);
            set(&self.bytes, status.bytes as u64);
            set(&self.rejected, status.rejected);
            // Never backwards, even if two scrapes overlap.
            self.doublings
                .get_or_create(&label)
                .inner()
                .fetch_max(status.doubled, Relaxed);
            if let Some(age) = status.age {
                set(&self.age, age.as_secs());
            }
            if let Some(last) = status.last {
                let worked = matches!(last, FetchResult::Updated | FetchResult::NotModified);
                set(&self.last_success, worked.into());
            }
            for (result, count) in status.attempts {
                let labels = FetchLabels {
                    list: Arc::clone(&status.id),
                    result: result_label(result),
                };
                self.fetches
                    .get_or_create(&labels)
                    .inner()
                    .fetch_max(count, Relaxed);
            }
        }
    }
}

fn result_label(result: FetchResult) -> &'static str {
    match result {
        FetchResult::Updated => "updated",
        FetchResult::NotModified => "not_modified",
        FetchResult::Failed => "failed",
        FetchResult::Refused => "refused",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cache::CachingResolver,
        metrics::Metrics,
        pipeline::{
            Allowlist, BlockedAnswer, Blocklist, Pipeline, QueryContext, Stages, Transport,
        },
    };

    const URL: &str = "https://lists.example/ads?token=s3cret";
    const LIST: &str = "https://lists.example#2c829937";

    #[tokio::test]
    async fn blocking_shows_in_the_metrics() {
        let answers = CachingResolver::new(Arc::new(crate::resolve::Unimplemented));
        let lists = Arc::new(Blocklists::with_content(&[(URL, "ads.test\n<junk>\n")]));
        let metrics = Metrics::new(answers.clone()).with_blocklists(Arc::clone(&lists));
        let shows = |line: &str| {
            let text = metrics.render().unwrap();
            assert!(text.lines().any(|l| l == line), "no {line:?} in:\n{text}");
        };
        shows(&format!(
            r#"binnacle_blocked_queries_total{{list="{LIST}"}} 0"#
        ));
        shows("binnacle_allowed_queries_total 0");
        let last = "binnacle_blocklist_last_fetch_success{";
        assert!(!metrics.render().unwrap().contains(last));

        let rules = ["ok.ads.test".parse().unwrap()].into_iter().collect();
        let stages = Stages {
            allowlist: Box::new(Allowlist::new(rules)),
            blocklist: Box::new(Blocklist::new(Arc::clone(&lists), BlockedAnswer::default())),
            ..Stages::default()
        };
        let pipeline = Pipeline::with_stages(answers, stages);
        for name in ["ads.test.", "www.ads.test.", "ok.ads.test.", "other.test."] {
            let context = QueryContext::new(
                [127, 0, 0, 1].into(),
                Transport::Udp,
                crate::dns::Question {
                    name: name.parse().unwrap(),
                    record_type: hickory_proto::rr::RecordType::A,
                    class: hickory_proto::rr::DNSClass::IN,
                },
                crate::dns::QueryFlags::default(),
            );
            let (_, record) = pipeline.run(context).await;
            metrics.observe(&record);
        }
        lists.note_attempt(0, FetchResult::Updated);
        lists.note_attempt(0, FetchResult::Failed);
        lists.note_doubling(0);

        shows(&format!(
            r#"binnacle_blocked_queries_total{{list="{LIST}"}} 2"#
        ));
        shows("binnacle_allowed_queries_total 1");
        shows(r#"binnacle_queries_total{type="A",rcode="NOERROR",outcome="blocked"} 2"#);
        for (name, value) in [
            ("names", 1),
            ("rejected_entries", 1),
            ("age_seconds", 0),
            ("last_fetch_success", 0),
            ("doublings_total", 1),
        ] {
            shows(&format!(
                r#"binnacle_blocklist_{name}{{list="{LIST}"}} {value}"#
            ));
        }
        for (result, value) in [
            ("updated", 1),
            ("not_modified", 0),
            ("failed", 1),
            ("refused", 0),
        ] {
            shows(&format!(
                r#"binnacle_blocklist_fetches_total{{list="{LIST}",result="{result}"}} {value}"#
            ));
        }
    }

    #[test]
    fn a_list_without_a_copy_shows_no_names_and_no_age() {
        let answers = CachingResolver::new(Arc::new(crate::resolve::Unimplemented));
        let lists = Blocklists::new(vec![URL.parse().unwrap()]);
        let metrics = Metrics::new(answers).with_blocklists(Arc::new(lists));
        let text = metrics.render().unwrap();
        assert!(text.contains(&format!(r#"binnacle_blocklist_names{{list="{LIST}"}} 0"#)));
        assert!(!text.contains("binnacle_blocklist_age_seconds{"), "{text}");
    }
}
