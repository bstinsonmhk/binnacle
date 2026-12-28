//! Lists that change, fail and come back while the server runs.

use std::{
    fs,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    thread::sleep,
    time::{Duration, Instant},
};

use hickory_proto::rr::RecordType;

use crate::{
    common::{self, Server},
    fake::{
        Files, lab_with,
        lists::{ListServer, Page, domains, hosts},
    },
    filtering::{
        ask_promptly, check_blocked, check_not_blocked, check_resolves, eventually, is_blocked,
        start, wait_blocked,
    },
    interface::{Settings, files, metric, read_metric},
};

const A: RecordType = RecordType::A;
const SECOND: Duration = Duration::from_secs(1);
/// For a few fetches of a list that is fetched every second, and then some.
const A_WHILE: Duration = Duration::from_secs(20);

/// `count` names: `canary`, which tells this version of the list from others, and
/// more that every version has.
fn numbered(canary: &str, count: usize) -> Vec<String> {
    let more = (1..count).map(|n| format!("n{n}.lists.invalid"));
    [canary.to_owned()].into_iter().chain(more).collect()
}

/// `steady` is on every version of the list, so it must be blocked in every
/// single answer; `www.plain.test.` is on none.
#[test]
fn r01_a_refresh_swaps_the_content_without_a_gap() {
    let version = |n: usize| {
        let mut names = numbered(&format!("v{n}.invalid"), 2_000);
        names.push("steady.invalid".to_owned());
        hosts(&names)
    };
    let web = ListServer::with("/ads", version(0));
    let settings = Settings::new().list(&web.url("/ads")).refresh(SECOND);
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    let server = &lab.server;
    wait_blocked(server, "v0.invalid.");
    check_resolves(server, "www.plain.test.", "192.0.2.6");

    /// Stops the other threads, also when a check in this one fails.
    struct Done<'a>(&'a AtomicBool);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.store(true, Relaxed);
        }
    }
    let done = AtomicBool::new(false);
    let asked = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for (name, blocked) in [("steady.invalid.", true), ("www.plain.test.", false)] {
            for _ in 0..2 {
                let (asked, done) = (&asked, &done);
                scope.spawn(move || {
                    while !done.load(Relaxed) {
                        let reply = ask_promptly(server, name);
                        assert_eq!(is_blocked(&reply), blocked, "{reply}");
                        asked.fetch_add(1, Relaxed);
                    }
                });
            }
        }
        let _done = Done(&done);
        for n in 1..=4 {
            web.publish("/ads", version(n));
            wait_blocked(server, &format!("v{n}.invalid."));
            check_not_blocked(server, &format!("v{}.invalid.", n - 1));
        }
    });
    let asked = asked.load(Relaxed);
    assert!(asked > 100, "{asked} questions are too few to notice a gap");
}

/// A name that is already cached is blocked as soon as it is listed, and works
/// again as soon as it is not.
#[test]
fn r02_the_cache_does_not_outlive_a_decision() {
    let web = ListServer::with("/ads", hosts(&["v1.invalid"]));
    let settings = Settings::new()
        .list(&web.url("/ads"))
        .refresh(SECOND)
        // One entry after two is a shrunken list.
        .min_percent(0);
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    let server = &lab.server;
    wait_blocked(server, "v1.invalid.");
    check_resolves(server, "www.plain.test.", "192.0.2.6");
    web.publish("/ads", hosts(&["v2.invalid", "www.plain.test"]));
    wait_blocked(server, "v2.invalid.");
    check_blocked(server, "www.plain.test.", A);
    web.publish("/ads", hosts(&["v3.invalid"]));
    wait_blocked(server, "v3.invalid.");
    check_resolves(server, "www.plain.test.", "192.0.2.6");
}

/// 304 means that the copy at hand is good, so it stays and counts as fresh.
#[test]
fn r03_not_modified_keeps_the_list() {
    let web = ListServer::with("/ads", hosts(&["v1.invalid", "ads.invalid"]));
    let settings = Settings::new().list(&web.url("/ads")).refresh(SECOND);
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    wait_blocked(&lab.server, "v1.invalid.");
    // 304 if the client asks for that, and then in any case.
    for always in [false, true] {
        if always {
            web.publish("/ads", Page::NotModified);
        }
        for _ in 0..3 {
            web.wait_for_more("/ads", 1, A_WHILE);
            check_blocked(&lab.server, "ads.invalid.", A);
        }
    }
    let age = read_metric(&lab.server, metric::AGE, &web.label("/ads")).expect("no age metric");
    assert!(age < 4.0, "confirmed a moment ago, but {age} s old");
}

/// Not agreed anywhere, but lists have megabytes and their servers are run by
/// volunteers: ask for a list only if it has changed.
#[test]
fn r03_a_refresh_asks_for_changes_only() {
    let web = ListServer::with("/ads", hosts(&["v1.invalid"]));
    let settings = Settings::new().list(&web.url("/ads")).refresh(SECOND);
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    wait_blocked(&lab.server, "v1.invalid.");
    web.wait_for_more("/ads", 2, A_WHILE);
    let hits = web.hits("/ads");
    let last = hits.last().unwrap();
    assert!(last.conditional() && last.status == 304, "{last:#?}");
}

/// Decision 23. The very first answers count: the copy is loaded at the start.
#[test]
fn r04_the_last_good_copy_survives_a_restart() {
    let files = Files::new();
    let state = files.directory("state");
    let mut web = ListServer::with("/hosts", hosts(&["v1.invalid", "ent.plain.test"]));
    web.publish("/domains", domains(&["v2.invalid", "plain.lab"]));
    let settings = Settings::new()
        .list(&web.url("/hosts"))
        .list(&web.url("/domains"))
        .state(&state);
    let Some(mut lab) = start(settings.clone().launch()) else {
        return;
    };
    wait_blocked(&lab.server, "v1.invalid.");
    wait_blocked(&lab.server, "v2.invalid.");
    web.stop();
    // So that the age of the copy is more than a second.
    sleep(SECOND * 2);
    lab.restart(settings.launch());
    check_blocked(&lab.server, "ent.plain.test.", A);
    check_blocked(&lab.server, "www.plain.lab.", A);
    // Each copy still matches in the way of its format.
    check_resolves(&lab.server, "a.b.ent.plain.test.", "192.0.2.7");
    let age = read_metric(&lab.server, metric::AGE, "").expect("no age for a loaded copy");
    assert!((1.0..60.0).contains(&age), "{age}");
}

/// Somebody else's bytes in the state directory: no crash, and the next download
/// repairs it.
#[test]
fn r05_a_damaged_copy_is_replaced() {
    let directory = Files::new();
    let state = directory.directory("state");
    let web = ListServer::with("/ads", hosts(&["v1.invalid", "ads.invalid"]));
    let settings = Settings::new()
        .list(&web.url("/ads"))
        .refresh(SECOND)
        .state(&state);
    let Some(mut lab) = start(settings.clone().launch()) else {
        return;
    };
    wait_blocked(&lab.server, "v1.invalid.");
    for damage in [&b""[..], b"\0\xff\xfe garbage \0\n", &[b'a'; 100_000]] {
        assert!(lab.server.stop().success());
        let mut copies = files(&state);
        copies.retain(|path| !belongs_to_the_log(path));
        assert!(!copies.is_empty(), "no copy was saved");
        for copy in copies {
            fs::write(copy, damage).unwrap();
        }
        let started = lab.try_another(settings.clone().launch());
        lab.server = started.unwrap_or_else(|(status, log)| {
            panic!("does not start ({status}): {}", log.join("\n"))
        });
        check_resolves(&lab.server, "www.plain.test.", "192.0.2.6");
        wait_blocked(&lab.server, "ads.invalid.");
    }
}

fn belongs_to_the_log(path: &Path) -> bool {
    let name = path.to_string_lossy();
    name.ends_with("-wal")
        || name.ends_with("-shm")
        || fs::read(path).unwrap().starts_with(b"SQLite format 3\0")
}

/// Publishes a page in place of a good list and checks that the list stays in
/// use through two fetches, that a failure is counted, and that a good download
/// is taken again afterwards.
#[track_caller]
fn check_survives(what: &str, page: impl Fn(&ListServer) -> Page) {
    let web = ListServer::with("/ads", hosts(&numbered("v1.invalid", 100)));
    let settings = Settings::new()
        .list(&web.url("/ads"))
        .refresh(SECOND)
        .fetch_timeout(Duration::from_secs(2));
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    let server = &lab.server;
    wait_blocked(server, "v1.invalid.");
    let failures = || -> f64 {
        let read = |result| read_metric(server, metric::FETCHES, result).unwrap_or(0.0);
        metric::UNUSED.into_iter().map(read).sum()
    };
    let before = failures();
    web.publish("/ads", page(&web));
    web.wait_for_more("/ads", 2, A_WHILE);
    eventually(what, || {
        let more = failures() - before;
        (more >= 1.0)
            .then_some(())
            .ok_or("no failure was counted".to_owned())
    });
    for name in ["v1.invalid.", "n1.lists.invalid.", "n99.lists.invalid."] {
        check_blocked(server, name, A);
    }
    for name in ["bad.invalid.", "not-a-list.plain.test."] {
        check_not_blocked(server, name);
    }
    web.publish("/ads", hosts(&numbered("v2.invalid", 100)));
    wait_blocked(server, "v2.invalid.");
    check_not_blocked(server, "v1.invalid.");
}

#[test]
fn r06_error_pages_do_not_replace_a_list() {
    for status in [404, 500] {
        check_survives("an error", |_| Page::Status(status));
    }
}

/// The login page of a hotel or a parked domain: 200, and no list.
#[test]
fn r06_a_web_page_does_not_replace_a_list() {
    let html = "<!DOCTYPE html>\n<html><body>\nPlease log in\n</body></html>\n";
    check_survives("a web page", |_| Page::text(html));
}

#[test]
fn r06_an_empty_page_does_not_replace_a_list() {
    check_survives("nothing", |_| Page::text(""));
}

/// A page without a single name is a mistake even if lists may shrink at will.
#[test]
fn r06_an_empty_page_is_refused_whatever_the_size_rule() {
    let web = ListServer::with("/ads", hosts(&["v1.invalid"]));
    let settings = Settings::new()
        .list(&web.url("/ads"))
        .refresh(SECOND)
        .min_percent(0);
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    wait_blocked(&lab.server, "v1.invalid.");
    for page in ["", "# only a comment\n"] {
        web.publish("/ads", Page::text(page));
        web.wait_for_more("/ads", 2, A_WHILE);
        check_blocked(&lab.server, "v1.invalid.", A);
    }
}

/// Most of a list whose first name is `bad.invalid`, so that only the missing end
/// shows that something is wrong.
fn most_of_a_list() -> (Arc<[u8]>, usize) {
    let Page::Body(body) = hosts(&numbered("bad.invalid", 100)) else {
        panic!("another kind of page or number of rows")
    };
    let most = body.len() * 9 / 10;
    (body, most)
}

#[test]
fn r07_a_download_cut_short_does_not_replace_a_list() {
    let (body, most) = most_of_a_list();
    check_survives("cut short", |_| Page::CutShort(body.clone(), most));
}

#[test]
fn r07_a_chunked_download_cut_short_does_not_replace_a_list() {
    let (body, most) = most_of_a_list();
    check_survives("cut short", |_| Page::CutShortChunked(body.clone(), most));
}

#[test]
fn r08_a_silent_server_does_not_hold_up_a_list_for_ever() {
    check_survives("silence", |_| Page::Silent);
}

#[test]
fn r09_a_redirect_loop_ends() {
    check_survives("a loop", |web| Page::Redirect(web.url("/ads")));
}

/// The limit is 50% of the previous size, and a setting.
#[test]
fn r10_a_shrunken_list_is_not_believed() {
    let web = ListServer::with("/ads", hosts(&numbered("v1.invalid", 100)));
    let settings = Settings::new().list(&web.url("/ads")).refresh(SECOND);
    let Some(mut lab) = start(settings.clone().launch()) else {
        return;
    };
    wait_blocked(&lab.server, "v1.invalid.");
    web.publish("/ads", hosts(&numbered("small.invalid", 40)));
    web.wait_for_more("/ads", 2, A_WHILE);
    sleep(Duration::from_millis(300));
    check_blocked(&lab.server, "v1.invalid.", A);
    check_blocked(&lab.server, "n99.lists.invalid.", A);
    check_not_blocked(&lab.server, "small.invalid.");
    // Smaller, but not suspicious.
    web.publish("/ads", hosts(&numbered("v2.invalid", 60)));
    wait_blocked(&lab.server, "v2.invalid.");
    check_not_blocked(&lab.server, "v1.invalid.");

    lab.restart(settings.min_percent(5).launch());
    wait_blocked(&lab.server, "v2.invalid.");
    web.publish("/ads", hosts(&numbered("v3.invalid", 10)));
    wait_blocked(&lab.server, "v3.invalid.");
}

/// A restart is no way around that check: the size of the saved copy counts.
#[test]
fn r10_a_list_that_shrank_during_a_restart_is_not_believed() {
    let files = Files::new();
    let state = files.directory("state");
    let web = ListServer::with("/ads", hosts(&numbered("v1.invalid", 100)));
    let settings = Settings::new()
        .list(&web.url("/ads"))
        .refresh(SECOND)
        .state(&state);
    let Some(mut lab) = start(settings.clone().launch()) else {
        return;
    };
    wait_blocked(&lab.server, "v1.invalid.");
    web.publish("/ads", hosts(&numbered("small.invalid", 5)));
    let before = web.hits("/ads").len();
    lab.restart(settings.launch());
    check_blocked(&lab.server, "v1.invalid.", A);
    eventually("fetched since the restart", || {
        let hits = web.hits("/ads").len() - before;
        // The third time it would be believed.
        (hits >= 2).then_some(()).ok_or(format!("{hits} fetches"))
    });
    check_blocked(&lab.server, "v1.invalid.", A);
    check_not_blocked(&lab.server, "small.invalid.");
}

/// Decision 23: no saved copy and no server. Names resolve, the log says so, and
/// blocking starts by itself once the list can be had.
#[test]
fn r11_no_copy_and_no_server() {
    let files = Files::new();
    let state = files.directory("state");
    let mut web = ListServer::with("/ads", hosts(&["v1.invalid", "www.plain.test"]));
    let settings = Settings::new()
        .list(&web.url("/ads"))
        .refresh(SECOND)
        .state(&state);
    web.stop();
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    check_resolves(&lab.server, "www.plain.test.", "192.0.2.6");
    eventually("a warning names the list", || {
        let log = lab.server.log();
        let loud = log.iter().any(|line| {
            (line.contains(" WARN ") || line.contains(" ERROR "))
                && line.contains(&web.label("/ads"))
        });
        loud.then_some(()).ok_or("no such line".to_owned())
    });
    web.resume();
    wait_blocked(&lab.server, "v1.invalid.");
    check_blocked(&lab.server, "www.plain.test.", A);
}

/// Neither the start nor any answer waits for a list server, and one bad list
/// does not hold up another.
#[test]
fn r12_a_slow_server_delays_nothing() {
    let web = ListServer::with("/good", hosts(&["v1.invalid"]));
    let late = hosts(&["late.invalid"]);
    web.publish("/late", Page::After(Duration::from_secs(5), Box::new(late)));
    let settings = Settings::new()
        .list(&web.url("/late"))
        .list(&web.url("/missing"))
        .list(&web.url("/good"));
    let begin = Instant::now();
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    check_resolves(&lab.server, "www.plain.test.", "192.0.2.6");
    wait_blocked(&lab.server, "v1.invalid.");
    // Before the late list, so nothing waited for it.
    let ready = begin.elapsed();
    assert!(ready < Duration::from_secs(5), "{ready:?}");
    check_not_blocked(&lab.server, "late.invalid.");
    while begin.elapsed() < Duration::from_secs(6) {
        ask_promptly(&lab.server, "www.plain.test.");
        sleep(Duration::from_millis(10));
    }
    wait_blocked(&lab.server, "late.invalid.");
}

/// The same for servers that accept a connection and never answer. There are
/// several, because one more or less may be what a limit on downloads allows.
#[test]
fn r12_silent_servers_do_not_hold_up_other_lists() {
    const SILENT: [&str; 4] = ["/s1", "/s2", "/s3", "/s4"];
    let web = ListServer::with("/good", hosts(&["v1.invalid"]));
    let mut settings = Settings::new().refresh(SECOND).list(&web.url("/good"));
    for path in SILENT {
        web.publish(path, hosts(&[&format!("{}.invalid", &path[1..])]));
        settings = settings.list(&web.url(path));
    }
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    // All work at first, so that the order in which they start does not matter.
    wait_blocked(&lab.server, "v1.invalid.");
    for path in SILENT {
        wait_blocked(&lab.server, &format!("{}.invalid.", &path[1..]));
        web.publish(path, Page::Silent);
    }
    sleep(SECOND * 3);
    web.publish("/good", hosts(&["v2.invalid"]));
    let begin = Instant::now();
    wait_blocked(&lab.server, "v2.invalid.");
    let ready = begin.elapsed();
    assert!(ready < SECOND * 5, "{ready:?}");
}

#[test]
fn r13_redirects_are_followed() {
    let web = ListServer::with("/ads", hosts(&["v1.invalid"]));
    web.publish("/old", Page::Redirect(web.url("/older")));
    // Relative, as many servers send them.
    web.publish("/older", Page::Redirect("/ads".to_owned()));
    let Some(lab) = start(Settings::new().list(&web.url("/old")).launch()) else {
        return;
    };
    wait_blocked(&lab.server, "v1.invalid.");
}

/// Ruling 7: lists work without a state directory, and the log says what is off.
#[test]
fn r14_without_a_state_directory() {
    let web = ListServer::with("/ads", hosts(&["v1.invalid"]));
    let Some(lab) = start(Settings::new().list(&web.url("/ads")).launch()) else {
        return;
    };
    wait_blocked(&lab.server, "v1.invalid.");
    let log = lab.server.log().join("\n");
    let warned = log
        .lines()
        .any(|line| line.contains(" WARN ") && line.contains("--state-dir"));
    assert!(warned, "nothing says that lists are not kept:\n{log}");
    assert_no_open_files(&lab.server);
}

fn assert_no_open_files(server: &Server) {
    let directory = format!("/proc/{}/fd", server.process_id());
    for entry in fs::read_dir(directory).unwrap().flatten() {
        if let Ok(target) = fs::read_link(entry.path()) {
            assert!(!target.is_file(), "{} is open", target.display());
        }
    }
}

/// Ruling 12. The host of the lists exists only in the fake world, and both of
/// its lists block it. Its address is forgotten after a second, so that every
/// refresh has to ask again.
#[test]
fn r15_a_list_cannot_block_its_own_source() {
    if common::not_for_unbound("it has no such feature") {
        return;
    }
    let directory = Files::new();
    let state = directory.directory("state");
    let own = |canary: &str| hosts(&[canary, "web.plain.test"]);
    let whole_zone = |canary: &str| domains(&[canary, "plain.test"]);
    let web = ListServer::with("/own", own("v1.invalid"));
    web.publish("/zone", whole_zone("z1.invalid"));
    let url = |path| format!("http://web.plain.test:{}{path}", web.address.port());
    let settings = Settings::new()
        .list(&url("/own"))
        .list(&url("/zone"))
        .refresh(SECOND)
        .state(&state);
    let Some(mut lab) = lab_with(settings.clone().launch(), |plan| {
        let zone = plan.records("plain.test.");
        zone.add("web 1 A 127.0.0.1\n");
    }) else {
        return;
    };
    wait_blocked(&lab.server, "v1.invalid.");
    wait_blocked(&lab.server, "z1.invalid.");
    // For clients it is a name like any other.
    check_blocked(&lab.server, "web.plain.test.", A);
    web.publish("/own", own("v2.invalid"));
    web.publish("/zone", whole_zone("z2.invalid"));
    wait_blocked(&lab.server, "v2.invalid.");
    wait_blocked(&lab.server, "z2.invalid.");
    // A refresh that had to look the host up again, while it was blocked.
    eventually("the list server is looked up again", || {
        let asked = lab.net.count("web.plain.test.", A);
        (asked > 1).then_some(()).ok_or(lab.net.log().to_string())
    });
    web.publish("/own", own("v2b.invalid"));
    wait_blocked(&lab.server, "v2b.invalid.");

    // From a saved copy the name is blocked before the first download.
    lab.restart(settings.launch());
    check_blocked(&lab.server, "web.plain.test.", A);
    web.publish("/own", own("v3.invalid"));
    wait_blocked(&lab.server, "v3.invalid.");
    check_blocked(&lab.server, "web.plain.test.", A);
}

/// The other side of using our own resolver: a forged address of a list's host is
/// refused like any other forged answer.
#[test]
fn r16_a_forged_address_of_a_list_server_is_not_used() {
    if common::not_for_unbound("it has no such feature") {
        return;
    }
    let web = ListServer::with("/ads", hosts(&["v1.invalid"]));
    let url = format!("http://web.nsec.test:{}/ads", web.address.port());
    let settings = Settings::new().list(&url).refresh(SECOND);
    let Some(mut lab) = lab_with(settings.clone().launch(), |plan| {
        plan.records("nsec.test.").add("web A 127.0.0.1\n");
    }) else {
        return;
    };
    // The control: with a good signature it works.
    wait_blocked(&lab.server, "v1.invalid.");
    lab.net.edit("nsec.test.", |zone, _| {
        zone.set("web.nsec.test.", A).sigs.clear();
    });
    let before = web.connections();
    // With a cold cache.
    lab.restart(settings.launch());
    sleep(Duration::from_secs(3));
    assert_eq!(web.connections(), before);
    check_not_blocked(&lab.server, "v1.invalid.");
}
