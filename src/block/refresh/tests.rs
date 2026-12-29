use std::{
    fs,
    sync::{Mutex, atomic::Ordering::Relaxed},
};

use hickory_proto::rr::LowerName;

use super::{
    super::{FetchPolicy, testing::*},
    *,
};

/// One list on a server that sends whatever the test wants.
struct Lab {
    server: ListServer,
    response: Arc<Mutex<Scripted>>,
    state: Directory,
}

/// One start of the program.
struct Run {
    lists: Arc<Blocklists>,
    shared: Arc<Shared>,
    known: Option<Validators>,
}

impl Lab {
    async fn new() -> Self {
        let response = Arc::new(Mutex::new(Scripted::list("")));
        let next = Arc::clone(&response);
        Self {
            server: ListServer::http(move |_| next.lock().unwrap().clone()).await,
            response,
            state: Directory::new(),
        }
    }

    fn respond(&self, response: Scripted) {
        *self.response.lock().unwrap() = response;
    }

    fn refresher(&self, max_names: usize) -> Refresher {
        let policy = RefreshPolicy {
            every: Duration::from_millis(50),
            max_names,
            min_percent: 50,
        };
        let source = self.server.url("/list").parse().unwrap();
        let lists = Arc::new(Blocklists::new(vec![source]));
        let mut refresher = Refresher::new(lists, policy, 10_000, Some(self.state.path()));
        refresher.load_saved();
        refresher
    }

    fn start(&self) -> Run {
        let refresher = self.refresher(100);
        let known = refresher.known[0].clone();
        Run {
            lists: Arc::clone(&refresher.lists),
            shared: Arc::new(Shared {
                lists: refresher.lists,
                policy: refresher.policy,
                saved: refresher.saved,
                fetcher: Arc::new(fetcher()),
            }),
            known,
        }
    }
}

fn fetcher() -> Fetcher {
    let policy = FetchPolicy {
        max_bytes: 10_000,
        timeout: Duration::from_secs(5),
        allow_http: true,
        allow_nets: vec!["127.0.0.0/8".parse().unwrap()],
    };
    Fetcher::new(policy, Names::default().resolver()).unwrap()
}

impl Run {
    async fn refresh(&mut self) -> Result<FetchResult, RefreshError> {
        let list = &self.lists.lists[0];
        self.shared.refresh(0, list, &mut self.known).await
    }

    fn blocks(&self, name: &str) -> bool {
        blocks(&self.lists, name)
    }
}

fn blocks(lists: &Blocklists, name: &str) -> bool {
    let name: LowerName = name.parse().unwrap();
    !lists.matching(&name).is_empty()
}

fn names(count: usize) -> String {
    (0..count).map(|n| format!("n{n}.test\n")).collect()
}

#[tokio::test]
async fn a_restart_uses_the_saved_copy_and_asks_only_for_changes() {
    let lab = Lab::new().await;
    let mut first = lab.start();
    assert!(!first.blocks("n0.test."));
    lab.respond(Scripted::new(
        "200 OK",
        &["ETag: \"1\""],
        names(3).as_bytes(),
    ));
    assert_eq!(first.refresh().await.unwrap(), FetchResult::Updated);
    assert!(first.blocks("n0.test."));

    // Nobody has been asked yet.
    let mut second = lab.start();
    assert!(second.blocks("www.n2.test."));
    assert_eq!(second.lists.status()[0].names, 3);
    second.lists.lists[0].confirmed.store(1, Relaxed);
    lab.respond(Scripted::new("304 Not Modified", &[], b""));
    assert_eq!(second.refresh().await.unwrap(), FetchResult::NotModified);
    assert!(second.blocks("n0.test."));
    assert!(second.lists.status()[0].age.unwrap() < Duration::from_secs(60));
    let requests = lab.server.requests.lock().unwrap();
    assert!(requests[1].contains("if-none-match: \"1\""));
}

#[tokio::test]
async fn whatever_goes_wrong_the_last_good_copy_stays() {
    let lab = Lab::new().await;
    let mut run = lab.start();
    lab.respond(Scripted::list(&names(10)));
    run.refresh().await.unwrap();

    let large = "a".repeat(10_001);
    for (response, result) in [
        (
            Scripted::new("500 Oops", &[], b"evil.test"),
            FetchResult::Failed,
        ),
        (Scripted::redirect("http://10.0.0.1/"), FetchResult::Failed),
        (Scripted::list(""), FetchResult::Refused),
        (
            Scripted::list("<html>\n<p>Please log in</p>"),
            FetchResult::Refused,
        ),
        (Scripted::list(&names(4)), FetchResult::Refused),
        (Scripted::list(&names(101)), FetchResult::Refused),
        (Scripted::list(&large), FetchResult::Refused),
    ] {
        lab.respond(response);
        let error = run.refresh().await.unwrap_err();
        assert_eq!(error.result(), result, "{error}");
        assert_eq!(run.lists.status()[0].names, 10, "{error}");
        assert!(run.blocks("n9.test."));
        // On disk too.
        assert!(lab.start().blocks("n9.test."));
    }
    // Half of it is still accepted.
    lab.respond(Scripted::list(&names(5)));
    run.refresh().await.unwrap();
    assert!(!run.blocks("n9.test."));
    assert!(!lab.start().blocks("n9.test."));
}

#[tokio::test]
async fn an_unusable_state_directory_does_not_stop_a_list_from_working() {
    let lab = Lab::new().await;
    // A file where the directory should be.
    fs::write(lab.state.path().join("blocklists"), b"").unwrap();
    let mut run = lab.start();
    lab.respond(Scripted::list(&names(3)));
    assert_eq!(run.refresh().await.unwrap(), FetchResult::Updated);
    assert!(run.blocks("n0.test."));
}

#[tokio::test]
async fn lower_limits_apply_to_the_saved_copy() {
    let lab = Lab::new().await;
    lab.respond(Scripted::list(&names(10)));
    lab.start().refresh().await.unwrap();
    assert!(blocks(&lab.refresher(10).lists, "n0.test."));
    assert!(!blocks(&lab.refresher(9).lists, "n0.test."));
}

#[tokio::test]
async fn lists_are_refreshed_on_schedule_until_the_end() {
    let lab = Lab::new().await;
    lab.respond(Scripted::new("500 Oops", &[], b""));
    let refresher = lab.refresher(100);
    let lists = Arc::clone(&refresher.lists);
    let tasks = refresher.start(Arc::new(fetcher()));
    let eventually = async |condition: &dyn Fn() -> bool| {
        for _ in 0..500 {
            if condition() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("nothing happened: {:?}", lists.status());
    };
    let failures = || lists.status()[0].attempts[2].1;
    eventually(&|| failures() >= 2).await;
    assert_eq!(lists.status()[0].last, Some(FetchResult::Failed));

    lab.respond(Scripted::list("first.test\n"));
    eventually(&|| blocks(&lists, "first.test.")).await;
    lab.respond(Scripted::list("second.test\n"));
    eventually(&|| blocks(&lists, "second.test.")).await;
    assert!(!blocks(&lists, "first.test."));

    drop(tasks);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = lab.server.requests.lock().unwrap().len();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(lab.server.requests.lock().unwrap().len(), before);
}

#[test]
fn a_new_version_may_lose_only_so_many_names() {
    for (before, after, percent, fine) in [
        (0, 1, 50, true),
        (10, 5, 50, true),
        (10, 4, 50, false),
        (10, 1, 0, true),
        (10, 9, 100, false),
        (10, 10, 100, true),
        (usize::MAX, usize::MAX, 100, true),
    ] {
        assert_eq!(!is_too_small(before, after, percent), fine);
    }
}

/// What each version leads to, and how many names are in use after it.
#[tokio::test]
async fn a_smaller_version_is_believed_the_third_time() {
    use FetchResult::{Failed, NotModified, Refused, Updated};
    let list = |count: usize| Scripted::list(&names(count));
    let broken = || Scripted::new("500 Oops", &[], b"");
    for steps in [
        vec![
            (list(20), Refused, 100),
            (list(20), Refused, 100),
            (list(20), Updated, 20),
        ],
        // Similar is enough, and a failure says nothing about the list.
        vec![
            (list(20), Refused, 100),
            (broken(), Failed, 100),
            (list(30), Refused, 100),
            (list(16), Updated, 16),
        ],
        // Each is similar to the one before, but not to all.
        vec![
            (list(10), Refused, 100),
            (list(18), Refused, 100),
            (list(34), Refused, 100),
            (list(34), Refused, 100),
            (list(34), Updated, 34),
        ],
        // Not in a row.
        vec![
            (list(20), Refused, 100),
            (list(20), Refused, 100),
            (list(90), Updated, 90),
            (list(20), Refused, 90),
            (list(20), Refused, 90),
            (list(0), Refused, 90),
            (list(20), Refused, 90),
            (list(20), Refused, 90),
            (Scripted::new("304 Not Modified", &[], b""), NotModified, 90),
            (list(20), Refused, 90),
        ],
    ] {
        let lab = Lab::new().await;
        let mut run = lab.start();
        let first = names(100);
        lab.respond(Scripted::new("200 OK", &["ETag: \"1\""], first.as_bytes()));
        run.refresh().await.unwrap();
        // The later versions have no ETag, and a 304 is only valid with one.
        let known = run.known.clone();
        for (step, (response, expected, count)) in steps.into_iter().enumerate() {
            run.known.clone_from(&known);
            lab.respond(response);
            let result = run.refresh().await;
            let result = result.unwrap_or_else(|error| error.result());
            assert_eq!(result, expected, "step {step}");
            assert_eq!(run.lists.status()[0].names, count, "step {step}");
        }
    }
}

#[tokio::test]
async fn a_list_that_more_than_doubles_is_counted() {
    let lab = Lab::new().await;
    let mut run = lab.start();
    // The first version grows from nothing, which means nothing.
    for (count, doubled) in [(10, 0), (20, 0), (41, 1), (41, 1), (83, 2)] {
        lab.respond(Scripted::list(&names(count)));
        run.refresh().await.unwrap();
        assert_eq!(run.lists.status()[0].doubled, doubled, "{count}");
    }
}

#[test]
fn waits_grow_to_an_hour_and_vary_a_little() {
    assert_eq!(retry_after(0), Duration::from_secs(10));
    assert_eq!(retry_after(3), Duration::from_secs(80));
    assert_eq!(retry_after(u32::MAX), LONGEST_RETRY);
    let day = Duration::from_secs(86_400);
    assert_eq!(vary(day, 0).as_secs(), 77_760);
    assert_eq!(vary(day, 200).as_secs(), 95_040);
    assert_ne!(random(), random());
}

/// The first line of a copy holds the full URL, and the one it was redirected to,
/// with any token in them. The query log beside it is for its user alone.
#[tokio::test]
async fn a_saved_copy_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let lab = Lab::new().await;
    lab.respond(Scripted::list(&names(3)));
    lab.start().refresh().await.unwrap();
    let mut found = 0;
    for entry in fs::read_dir(lab.state.path().join("blocklists")).unwrap() {
        let entry = entry.unwrap();
        let mode = entry.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{:?} has mode {mode:o}", entry.path());
        found += 1;
    }
    assert_eq!(found, 1);
}

/// A server that is compromised for one refresh must not decide for good. Growth is
/// not limited, so padding makes the honest list look "shrunken" ever after.
#[tokio::test]
async fn a_poisoned_version_does_not_outlive_the_attack() {
    let lab = Lab::new().await;
    let mut run = lab.start();
    let honest = Scripted::list(&names(10));
    lab.respond(honest.clone());
    run.refresh().await.unwrap();
    lab.respond(Scripted::list(&format!("bank.example\n{}", names(30))));
    run.refresh().await.unwrap();
    assert!(run.blocks("www.bank.example."));

    // The attack is over. The server has been honest for ten refreshes, and the
    // program was started again.
    lab.respond(honest);
    for _ in 0..10 {
        let _ = run.refresh().await;
    }
    let mut again = lab.start();
    let last = again.refresh().await;
    assert!(!again.blocks("www.bank.example."), "{last:?}");
}

/// The label is an unsalted hash of the path, and the format of the path is often
/// public. So a short secret in it can be found by trying, from `/metrics` alone.
///
/// Accepted and documented: anybody can compute the label of a URL with `sha256sum`,
/// which a hash with a key would prevent. A token has to be long and random.
#[test]
#[ignore = "cannot pass while the hash has no key, which is decided"]
fn a_label_does_not_give_away_a_short_secret() {
    let source = |id: u32| -> super::super::Source {
        format!("https://dns.example/{id:06x}/list")
            .parse()
            .unwrap()
    };
    let secret = 0x0f_3a7c;
    let label = source(secret).label();
    let candidates: Vec<u32> = (0..0x10_0000)
        .filter(|id| source(*id).label() == label)
        .collect();
    assert_ne!(candidates, [secret], "found the only candidate");
}

/// Reading a list is not covered by `--blocklist-timeout`, and keeps one of the two
/// places. The largest list allowed, with text that costs the most to read.
///
/// How long that takes depends on the machine and on what else it does. That reading
/// stops at a limit is tested in `parse.rs`, and that costly names are refused
/// before they are decoded in `name.rs`, both without a clock.
#[test]
#[ignore = "a measurement; run it with --release on a machine that is idle"]
fn a_list_cannot_take_long_to_read() {
    // Any valid name costs one of the two million, so these are refused at the end.
    let mut slow = String::new();
    let mut plain = String::new();
    while slow.len() < 64 << 20 {
        for n in 0..250_u32 {
            slow.push(char::from_u32(0x4e00 + (n * 7919) % 20_000).unwrap());
        }
        slow.push_str(".example\n");
    }
    while plain.len() < 64 << 20 {
        plain.push_str("some-longer-name-of-a-tracker.example!\n");
    }
    for (what, text) in [("plain", plain), ("international", slow)] {
        let started = std::time::Instant::now();
        let keys = RandomState::new();
        let _ = parse(
            text.as_bytes(),
            super::super::Format::Auto,
            2_000_000,
            &keys,
        );
        let took = started.elapsed();
        eprintln!("{what}: {took:?}");
        assert!(took < Duration::from_secs(10), "{what}: {took:?}");
    }
}

/// If a version cannot be saved, the older copy on disk must not be marked as
/// confirmed by the answers about the newer one, and the saving has to be made up for.
#[tokio::test]
async fn a_version_that_was_not_saved_is_not_forgotten() {
    let lab = Lab::new().await;
    let mut run = lab.start();
    lab.respond(Scripted::new("200 OK", &["ETag: \"1\""], b"old.test\n"));
    run.refresh().await.unwrap();
    // The disk is full for one refresh.
    let directory = lab.state.path().join("blocklists");
    let copy = fs::read_dir(&directory).unwrap().next().unwrap().unwrap();
    let old = SystemTime::now() - Duration::from_secs(30 * 86_400);
    let file = fs::File::options().write(true).open(copy.path()).unwrap();
    file.set_modified(old).unwrap();
    lab.respond(Scripted::new("200 OK", &["ETag: \"2\""], b"new.test\n"));
    // A file in place of the directory, because permissions do not stop root.
    let aside = lab.state.path().join("aside");
    fs::rename(&directory, &aside).unwrap();
    fs::write(&directory, "").unwrap();
    run.refresh().await.unwrap();
    fs::remove_file(&directory).unwrap();
    fs::rename(&aside, &directory).unwrap();
    // Like any server, it says "not modified" only to those who have the version.
    lab.respond(if run.known.is_some() {
        Scripted::new("304 Not Modified", &[], b"")
    } else {
        Scripted::new("200 OK", &["ETag: \"2\""], b"new.test\n")
    });
    run.refresh().await.unwrap();

    let again = lab.start();
    let age = again.lists.status()[0].age.unwrap();
    assert!(
        again.blocks("new.test.") || age > Duration::from_secs(86_400),
        "the copy of last month is presented as {age:?} old"
    );
}
