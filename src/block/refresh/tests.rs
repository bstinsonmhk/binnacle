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
                fetcher: fetcher(),
                downloads: Semaphore::new(1),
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
    let tasks = refresher.start(fetcher());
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
        assert_eq!(check_size(before, after, percent).is_ok(), fine);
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
