use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

use async_trait::async_trait;
use futures_util::FutureExt;
use hickory_proto::{
    op::ResponseCode,
    rr::{DNSClass, RData, Record, RecordType},
};
use tokio::sync::Semaphore;

use super::*;
use crate::{
    block::testing::Names,
    cache::CachingResolver,
    config::{Invocation, load},
    dns::{DnssecStatus, QueryFlags, Question, Reply},
    pipeline::{BlockedForm, Origin, QueryContext, QueryRecord, Transport},
    resolve::{ResolveError, ResolveStats, Resolver},
    seed::Seed,
};

const ADS: &str = "https://ads.example/";
const MORE: &str = "https://more.example/";

/// Two lists, and a name on each.
const SEED: &str = "
version: 1
allow: [{name: fine.ads.test}]
private_answers: [{name: home.test}]
blocklists: [{url: 'https://ads.example/'}, {url: 'https://more.example/'}]
blocking: {ttl: 10}
";

fn label(url: &str) -> Arc<str> {
    url.parse::<crate::block::Source>().unwrap().label().into()
}

/// What these flags and this seed file say together. Of the lists, these are there.
fn base_with(args: &[&str], seed: &str, lists: &[(&str, &str)]) -> Base {
    let found = load(args.iter().map(|arg| (*arg).to_owned()), |_| None::<String>);
    let Ok(Invocation::Run(config)) = found else {
        panic!("expected a configuration, got {found:?}")
    };
    let seed = Seed::parse(seed.as_bytes(), Path::new("seed.yaml")).unwrap();
    Base {
        zones: Arc::new(Zones::new(&seed)),
        effective: Effective::new(&config, Some(&seed)),
        lists: Arc::new(Blocklists::with_content(lists)),
    }
}

fn base(seed: &str) -> Base {
    base_with(&[], seed, &[(ADS, "ads.test\n"), (MORE, "more.test\n")])
}

fn start_with(base: Base, answers: CachingResolver) -> Runtime {
    let pipeline = Pipeline::with_stages(answers, base.stages());
    Runtime::new(Arc::new(pipeline), base)
}

fn start(base: Base) -> Runtime {
    let public = DnssecStatus::Insecure;
    let names = Names::default()
        .with("ads.test", public, &["192.0.2.1"])
        .with("fine.ads.test", public, &["192.0.2.2"])
        .with("more.test", public, &["192.0.2.3"])
        .with("home.test", public, &["10.0.0.1"])
        .with("rebind.test", public, &["10.0.0.2"]);
    start_with(base, names.resolver())
}

fn context(name: &str) -> QueryContext {
    let question = Question {
        name: format!("{name}.").parse().unwrap(),
        record_type: RecordType::A,
        class: DNSClass::IN,
    };
    let client = "127.0.0.1".parse().unwrap();
    QueryContext::new(client, Transport::Udp, question, QueryFlags::default())
}

/// The answer in one line, such as `NoError 192.0.2.1`, or the TTL of a refusal.
fn shown(reply: &Reply) -> String {
    let code = reply.response_code;
    match (reply.answers.first(), reply.authorities.first()) {
        (Some(record), _) => format!("{code:?} {}", record.data),
        (None, Some(soa)) => format!("{code:?} nothing for {}", soa.ttl),
        (None, None) => format!("{code:?}"),
    }
}

async fn ask_all(runtime: &Runtime, name: &str) -> (String, QueryRecord) {
    let (reply, record) = runtime.pipeline.run(context(name)).await;
    (shown(&reply), record)
}

async fn ask(runtime: &Runtime, name: &str) -> String {
    ask_all(runtime, name).await.0
}

fn allow(rule: &str, on: bool) -> Change {
    let rule = rule.parse().unwrap();
    Change::Allow { rule, on }
}

fn private(rule: &str, on: bool) -> Change {
    let rule = rule.parse().unwrap();
    Change::PrivateAnswer { rule, on }
}

fn list(url: &str, on: bool) -> Change {
    let list = label(url);
    Change::Blocklist { list, on }
}

#[tokio::test]
async fn every_change_has_an_effect_at_once_and_can_be_cleared() {
    let runtime = start(base(SEED));
    for (change, name, before, after) in [
        (
            Change::BlockResponse(BlockedForm::NxDomain),
            "ads.test",
            "NoError 0.0.0.0",
            "NXDomain nothing for 10",
        ),
        (
            Change::BlockTtl(0),
            "rebind.test",
            "NoError nothing for 10",
            "NoError nothing for 0",
        ),
        (
            allow("ads.test", true),
            "ads.test",
            "NoError 0.0.0.0",
            "NoError 192.0.2.1",
        ),
        (
            private("rebind.test", true),
            "rebind.test",
            "NoError nothing for 10",
            "NoError 10.0.0.2",
        ),
        (
            private("home.test", false),
            "home.test",
            "NoError 10.0.0.1",
            "NoError nothing for 10",
        ),
        (
            list(ADS, false),
            "ads.test",
            "NoError 0.0.0.0",
            "NoError 192.0.2.1",
        ),
    ] {
        assert_eq!(ask(&runtime, name).await, before, "before {change}");
        assert_eq!(runtime.set(change.clone(), "me"), Ok(Done::Overridden));
        assert_eq!(ask(&runtime, name).await, after, "after {change}");
        let found = runtime.overrides();
        assert_eq!(found.len(), 1);
        assert_eq!((&found[0].change, &*found[0].by), (&change, "me"));
        assert!(runtime.effective().says(&change));

        assert!(runtime.clear(&change.setting(), "me"));
        assert_eq!(ask(&runtime, name).await, before, "cleared {change}");
        assert!(!runtime.clear(&change.setting(), "me"));
        assert!(runtime.overrides().is_empty());
        assert_eq!(runtime.effective(), base(SEED).effective);
    }
}

#[tokio::test]
async fn an_allow_of_the_seed_file_can_be_turned_off() {
    let domains = format!("domains={ADS}");
    let seed = SEED.replace(
        "{url: 'https://ads.example/'}",
        "{url: 'https://ads.example/', format: domains}",
    );
    let runtime = start(base_with(&[], &seed, &[(&domains, "ads.test\n")]));
    let (answer, record) = ask_all(&runtime, "fine.ads.test").await;
    assert_eq!(answer, "NoError 192.0.2.2");
    assert_eq!(record.policy.rule.unwrap().origin, Origin::Seed);
    runtime.set(allow("Fine.Ads.test.", false), "me").unwrap();
    assert_eq!(ask(&runtime, "fine.ads.test").await, "NoError 0.0.0.0");

    // One that is added is told apart in the record of the query.
    runtime.set(allow("*.ads.test", true), "me").unwrap();
    let (answer, record) = ask_all(&runtime, "fine.ads.test").await;
    assert_eq!(answer, "NoError 192.0.2.2");
    assert_eq!(record.policy.rule.unwrap().origin, Origin::Runtime);
    assert_eq!(runtime.clear_all("me"), 2);
    assert_eq!(ask(&runtime, "ads.test").await, "NoError 0.0.0.0");
}

#[test]
fn a_list_that_is_off_is_not_named_in_the_record_of_a_query() {
    let lists = [(ADS, "both.test\n"), (MORE, "both.test\n")];
    let runtime = start(base_with(&[], SEED, &lists));
    runtime.set(list(ADS, false), "me").unwrap();
    let (answer, record) = ask_all(&runtime, "both.test").now_or_never().unwrap();
    assert_eq!(answer, "NoError 0.0.0.0");
    assert_eq!(record.policy.lists, [label(MORE)]);
}

#[test]
fn a_change_that_says_what_the_seed_file_says_is_no_override() {
    let runtime = start(base(SEED));
    for change in [
        Change::BlockResponse(BlockedForm::NullAddress),
        Change::BlockTtl(10),
        allow("FINE.ads.test", true),
        allow("other.test", false),
        private("home.test", true),
        list(ADS, true),
    ] {
        assert_eq!(runtime.set(change, "me"), Ok(Done::Unchanged));
    }
    assert!(runtime.overrides().is_empty());

    assert_eq!(runtime.set(Change::BlockTtl(5), "me"), Ok(Done::Overridden));
    let first = runtime.overrides();
    // Nothing new, so it stays as old as it is.
    assert_eq!(runtime.set(Change::BlockTtl(5), "you"), Ok(Done::Unchanged));
    assert_eq!(runtime.overrides(), first);
    assert_eq!(
        runtime.set(Change::BlockTtl(6), "you"),
        Ok(Done::Overridden)
    );
    let second = runtime.overrides();
    assert_eq!((second.len(), &*second[0].by), (1, "you"));
    assert_eq!(runtime.set(Change::BlockTtl(10), "me"), Ok(Done::Cleared));
    assert!(runtime.overrides().is_empty());
    assert_eq!(runtime.effective().answer.ttl, 10);
}

#[test]
fn a_refused_change_changes_nothing() {
    let runtime = start(base(SEED));
    runtime.set(Change::BlockTtl(86_400), "me").unwrap();
    for number in 1..MAX_OVERRIDES {
        let change = allow(&format!("n{number}.test"), true);
        assert_eq!(runtime.set(change, "me"), Ok(Done::Overridden));
    }
    let before = (runtime.overrides(), runtime.effective());
    for (change, reason) in [
        (Change::BlockTtl(86_401), Rejected::Ttl),
        (list("https://other.example/", false), Rejected::UnknownList),
        (list("https://other.example/", true), Rejected::UnknownList),
        (allow("one.more.test", true), Rejected::TooMany),
    ] {
        assert_eq!(runtime.set(change, "me"), Err(reason));
        assert_eq!((runtime.overrides(), runtime.effective()), before);
    }
    // There is still room to change or end one.
    assert_eq!(runtime.set(Change::BlockTtl(1), "me"), Ok(Done::Overridden));
    assert_eq!(runtime.set(Change::BlockTtl(10), "me"), Ok(Done::Cleared));
}

#[tokio::test]
async fn an_override_wins_over_new_seed_files_until_one_says_the_same() {
    let runtime = start(base(SEED));
    runtime.set(Change::BlockTtl(20), "me").unwrap();
    runtime.set(allow("ads.test", true), "me").unwrap();
    let since = runtime.overrides();

    runtime.rebase(base(&SEED.replace("ttl: 10", "ttl: 30")));
    assert_eq!(ask(&runtime, "rebind.test").await, "NoError nothing for 20");
    assert_eq!(ask(&runtime, "ads.test").await, "NoError 192.0.2.1");
    assert_eq!(runtime.overrides(), since);

    // One of the two is in the file now. The other is not touched.
    runtime.rebase(base(&SEED.replace("ttl: 10", "ttl: 20")));
    assert_eq!(ask(&runtime, "rebind.test").await, "NoError nothing for 20");
    assert_eq!(runtime.overrides(), since[1..]);

    // What has ended does not come back.
    runtime.rebase(base(SEED));
    assert_eq!(ask(&runtime, "rebind.test").await, "NoError nothing for 10");
    assert_eq!(ask(&runtime, "ads.test").await, "NoError 192.0.2.1");

    // An allow may be written in another way.
    let same = SEED.replace("allow: [", "allow: [{name: ADS.test}, ");
    runtime.rebase(base(&same));
    assert!(runtime.overrides().is_empty());
    assert_eq!(ask(&runtime, "ads.test").await, "NoError 192.0.2.1");
}

/// The seed file says the same, but a flag keeps it from having an effect. Without the
/// override, the setting would jump back to the flag.
#[test]
fn an_override_stays_while_a_flag_hides_the_seed_file() {
    let flag = ["--block-ttl=5"];
    let runtime = start(base_with(&flag, SEED, &[]));
    runtime.set(Change::BlockTtl(20), "me").unwrap();
    let seed = SEED.replace("ttl: 10", "ttl: 20");
    runtime.rebase(base_with(&flag, &seed, &[]));
    assert_eq!(runtime.effective().answer.ttl, 20);
    assert_eq!(runtime.overrides().len(), 1);
}

/// A removed list can go on blocking until others have taken its place. If it was off,
/// it must not come back for that time.
#[tokio::test]
async fn a_list_that_was_off_stays_off_when_it_leaves_the_seed_file() {
    let runtime = start(base(SEED));
    runtime.set(list(ADS, false), "me").unwrap();
    let without = SEED.replace("{url: 'https://ads.example/'}, ", "");
    // Twice, because the file can change again meanwhile.
    for _ in 0..2 {
        // The lists still hold the one that the file no longer has.
        runtime.rebase(base(&without));
        assert_eq!(ask(&runtime, "ads.test").await, "NoError 192.0.2.1");
        assert_eq!(ask(&runtime, "more.test").await, "NoError 0.0.0.0");
        assert!(runtime.overrides().is_empty());
    }
    // Back in the file, it is an ordinary list.
    runtime.rebase(base(SEED));
    assert_eq!(ask(&runtime, "ads.test").await, "NoError 0.0.0.0");
}

/// Answers with a private address, as soon as it may.
struct Slow {
    asked: Semaphore,
    may_answer: Semaphore,
}

#[async_trait]
impl Resolver for Slow {
    async fn resolve(
        &self,
        question: &Question,
        _: &Arc<ResolveStats>,
    ) -> Result<Reply, ResolveError> {
        self.asked.add_permits(1);
        self.may_answer.acquire().await.unwrap().forget();
        let mut reply = Reply::empty(ResponseCode::NoError);
        reply.answers.push(Record::from_rdata(
            (&question.name).into(),
            0,
            RData::A("10.0.0.2".parse().unwrap()),
        ));
        Ok(reply)
    }
}

/// The allowlist is asked before the lookup and the exceptions for private addresses
/// after it. A change in between must not reach the query.
#[tokio::test]
async fn a_query_in_progress_keeps_the_settings_that_it_began_with() {
    let slow = Arc::new(Slow {
        asked: Semaphore::new(0),
        may_answer: Semaphore::new(0),
    });
    let answers = CachingResolver::new(Arc::clone(&slow) as Arc<dyn Resolver>);
    let runtime = Arc::new(start_with(base(SEED), answers));
    let asking = Arc::clone(&runtime);
    let query = tokio::spawn(async move { ask(&asking, "rebind.test").await });
    slow.asked.acquire().await.unwrap().forget();
    runtime.set(private("rebind.test", true), "me").unwrap();
    runtime.set(Change::BlockTtl(99), "me").unwrap();
    slow.may_answer.add_permits(2);
    assert_eq!(query.await.unwrap(), "NoError nothing for 10");
    assert_eq!(ask(&runtime, "rebind.test").await, "NoError 10.0.0.2");
}

/// Ends the loop of a client also if the test fails, which would wait for it otherwise.
struct Stop<'a>(&'a AtomicBool);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Relaxed);
    }
}

/// The TTL only ever grows here: first as an override, then in the seed file. If there
/// were a moment with neither of them, or with one of them lost, it would fall back.
#[test]
fn there_is_no_moment_between_an_override_and_the_seed_file() {
    let runtime = start(base(SEED));
    let done = AtomicBool::new(false);
    let ttl = || {
        let (reply, _) = runtime
            .pipeline
            .run(context("ads.test"))
            .now_or_never()
            .unwrap();
        reply.answers[0].ttl
    };
    let (asked, backwards) = std::thread::scope(|scope| {
        let client = scope.spawn(|| {
            let (mut asked, mut last, mut backwards) = (0, 0, 0);
            while !done.load(Relaxed) {
                let now = ttl();
                backwards += usize::from(now < last);
                last = now;
                asked += 1;
            }
            (asked, backwards)
        });
        let stop = Stop(&done);
        for next in 11..1000 {
            runtime.set(Change::BlockTtl(next), "me").unwrap();
            runtime.rebase(base(&SEED.replace("ttl: 10", &format!("ttl: {next}"))));
        }
        drop(stop);
        client.join().unwrap()
    });
    assert!(asked > 1000, "{asked}");
    assert_eq!(backwards, 0, "of {asked}");
    assert_eq!(ttl(), 999);
}

#[test]
fn changes_and_new_seed_files_at_the_same_time_do_not_undo_each_other() {
    const ROUNDS: u32 = 300;
    let runtime = start(base(SEED));
    std::thread::scope(|scope| {
        for client in 0..3 {
            let runtime = &runtime;
            scope.spawn(move || {
                for round in 0..ROUNDS {
                    let change = allow(&format!("n{round}.c{client}.test"), true);
                    runtime.set(change, "me").unwrap();
                }
            });
        }
        for round in 0..ROUNDS {
            let ttl = format!("ttl: {round}");
            runtime.rebase(base(&SEED.replace("ttl: 10", &ttl)));
        }
    });
    assert_eq!(runtime.overrides().len(), 3 * ROUNDS as usize);
    let effective = runtime.effective();
    assert_eq!(effective.answer.ttl, ROUNDS - 1);
    assert_eq!(effective.allow.len(), 3 * ROUNDS as usize + 1);
}
