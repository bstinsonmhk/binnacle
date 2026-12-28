//! Lists that are wrong on purpose. Ruling 5: fetched content is hostile input.
//!
//! Every test also shows that names resolve meanwhile, and that the process
//! neither panicked nor grew without limit.

use std::{
    fmt::Write as _,
    thread::sleep,
    time::{Duration, Instant},
};

use hickory_proto::rr::RecordType;

use crate::{
    common::{Launch, announce},
    fake::{
        Files, Lab,
        lists::{Hit, ListServer, Page, domains, hosts},
    },
    filtering::{
        ask_promptly, check_blocked, check_not_blocked, check_resolves, is_blocked, start,
        wait_blocked, wait_blocked_for,
    },
    interface::{Settings, metric, read_metric},
};

const A: RecordType = RecordType::A;
const MIB: u64 = 1 << 20;
const SECOND: Duration = Duration::from_secs(1);

/// What the kernel may hold between the two ends of a connection.
const IN_FLIGHT: u64 = 16 * MIB;

/// Resolves names until the bad list has been fetched so many times, and checks
/// the memory all the time. Returns the first fetch.
#[track_caller]
fn watch(lab: &Lab, web: &ListServer, fetches: usize, memory: u64, limit: Duration) -> Hit {
    let start = Instant::now();
    loop {
        let reply = ask_promptly(&lab.server, "www.plain.test.");
        assert!(!is_blocked(&reply) && !reply.answers.is_empty(), "{reply}");
        let (now, _) = lab.server.memory();
        assert!(now < memory, "uses {} MiB", now / MIB);
        let hits = web.hits("/bad");
        if hits.iter().filter(|hit| hit.over()).count() >= fetches {
            assert_no_panic(lab);
            return hits[0].clone();
        }
        assert!(start.elapsed() < limit, "still going on after {limit:?}");
        sleep(Duration::from_millis(20));
    }
}

#[track_caller]
fn assert_no_panic(lab: &Lab) {
    let log = lab.server.log().join("\n");
    assert!(!log.contains("panicked"), "{log}");
}

/// A server with a bad list next to a good one, which must work regardless.
#[track_caller]
fn with_bad_list(page: Page, settings: Settings) -> Option<(Lab, ListServer)> {
    let web = ListServer::with("/bad", page);
    web.publish("/good", hosts(&["good.invalid"]));
    let settings = settings.list(&web.url("/bad")).list(&web.url("/good"));
    let lab = start(settings.launch())?;
    check_resolves(&lab.server, "www.plain.test.", "192.0.2.6");
    wait_blocked(&lab.server, "good.invalid.");
    Some((lab, web))
}

/// Over the cap, with its size announced, and a valid list from end to end.
#[test]
fn x01_a_file_over_the_cap_is_not_used() {
    let mut names = vec!["bad.invalid".to_owned()];
    names.extend((0..100_000).map(|n| format!("n{n}.lists.invalid")));
    let settings = Settings::new().max_bytes(MIB).refresh(SECOND);
    let Some((lab, web)) = with_bad_list(hosts(&names), settings) else {
        return;
    };
    watch(&lab, &web, 2, 300 * MIB, Duration::from_secs(20));
    check_not_blocked(&lab.server, "bad.invalid.");
    check_not_blocked(&lab.server, "n1.lists.invalid.");
}

/// Without a size and without an end, once with short lines and once as a single
/// line that never ends.
#[test]
fn x02_an_endless_stream_is_cut_off() {
    for bytes in [&b"0.0.0.0 bad.invalid\n"[..], b"a"] {
        let settings = Settings::new()
            .max_bytes(4 * MIB)
            .fetch_timeout(Duration::from_secs(60));
        let Some((lab, web)) = with_bad_list(Page::Endless(bytes.into()), settings) else {
            return;
        };
        let hit = watch(&lab, &web, 1, 300 * MIB, Duration::from_secs(30));
        assert!(hit.sent() > 4 * MIB, "gave up after {} bytes", hit.sent());
        let limit = 4 * MIB + IN_FLIGHT;
        assert!(hit.sent() < limit, "took {} MiB", hit.sent() / MIB);
        check_not_blocked(&lab.server, "bad.invalid.");
    }
}

/// The same with the default cap of 64 MiB.
#[test]
fn x02_the_default_cap_holds() {
    let page = Page::Endless(b"# nothing but a comment\n"[..].into());
    let Some((lab, web)) = with_bad_list(page, Settings::new()) else {
        return;
    };
    let hit = watch(&lab, &web, 1, 500 * MIB, Duration::from_secs(60));
    assert!(hit.sent() > 60 * MIB, "gave up after {} bytes", hit.sent());
    let limit = 64 * MIB + IN_FLIGHT;
    assert!(hit.sent() < limit, "took {} MiB", hit.sent() / MIB);
}

#[test]
fn x03_endless_headers_are_cut_off() {
    let settings = Settings::new().fetch_timeout(Duration::from_secs(10));
    let Some((lab, web)) = with_bad_list(Page::EndlessHeaders, settings) else {
        return;
    };
    let hit = watch(&lab, &web, 1, 300 * MIB, Duration::from_secs(20));
    assert!(hit.sent() < IN_FLIGHT, "took {} MiB", hit.sent() / MIB);
}

/// A server that keeps sending, but so little that it would take for ever. A
/// limit on silence alone does not catch it.
#[test]
fn x04_a_trickle_is_cut_off() {
    let line = b"0.0.0.0 bad.invalid\n"[..].into();
    let page = Page::Trickle(line, Duration::from_millis(50));
    let settings = Settings::new().fetch_timeout(Duration::from_secs(3));
    let Some((lab, web)) = with_bad_list(page, settings) else {
        return;
    };
    watch(&lab, &web, 1, 300 * MIB, Duration::from_secs(15));
    check_not_blocked(&lab.server, "bad.invalid.");
}

/// Lines that no list should have.
fn junk() -> Vec<Vec<u8>> {
    let label = |length| "l".repeat(length);
    let long_name = vec![label(60); 5].join(".");
    let mut junk: Vec<Vec<u8>> = vec![
        b"\0\0\0\0".to_vec(),
        (0..=255).collect(),
        b"0.0.0.0 \xff\xfe\xfd.plain.test".to_vec(),
        b"0.0.0.0 nul\0byte.plain.test".to_vec(),
        "0.0.0.0 b\u{fc}cher.plain.test".into(),
        "0.0.0.0 \u{202e}tset.nialp.www".into(),
        format!("0.0.0.0 {}.plain.test", label(64)).into(),
        format!("0.0.0.0 {long_name}").into(),
        b"0.0.0.0 ..".to_vec(),
        b"0.0.0.0 .".to_vec(),
        b"0.0.0.0 a..plain.test".to_vec(),
        b"0.0.0.0 .leading.plain.test".to_vec(),
        b"0.0.0.0".to_vec(),
        b"999.999.999.999 bad-address.plain.test".to_vec(),
        b"||adblock.plain.test^$third-party".to_vec(),
        b"@@||www.plain.test^".to_vec(),
        b"0.0.0.0 'secret-marker'; DROP TABLE queries".to_vec(),
        vec![b' '; 100_000],
        vec![b'x'; 1_000_000],
        vec![b'.'; 100_000],
    ];
    // Xorshift: the same bytes in every run.
    let mut state = 1_u32;
    let mut byte = || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state.to_le_bytes()[0]
    };
    junk.extend((0..500).map(|_| (0..200).map(|_| byte()).collect()));
    junk
}

/// Good lines between bad ones still count, nothing panics, and nothing of the
/// content is logged at the default level.
#[test]
fn x05_junk_between_good_lines() {
    let junk = junk();
    let mut body = Vec::new();
    for (n, line) in junk.iter().enumerate() {
        body.extend(line);
        body.extend(format!("\n0.0.0.0 good{n}.lists.invalid\n").as_bytes());
    }
    body.extend(b"0.0.0.0 last.invalid\n");
    let web = ListServer::with("/bad", Page::text(body));
    // What the default level says, as in production.
    let settings = Settings::new()
        .list(&web.url("/bad"))
        .env("RUST_LOG", "info");
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    wait_blocked(&lab.server, "last.invalid.");
    for n in 0..junk.len() {
        check_blocked(&lab.server, &format!("good{n}.lists.invalid."), A);
    }
    check_resolves(&lab.server, "www.plain.test.", "192.0.2.6");
    check_resolves(&lab.server, "www.nsec.test.", "192.0.2.1");
    assert_no_panic(&lab);
    let log = lab.server.log().join("\n");
    for private in ["secret-marker", "lists.invalid", "good1", "plain.test"] {
        assert!(!log.contains(private), "{private} is in the log:\n{log}");
    }
}

/// Whether a list over the entry cap is cut or refused is not agreed. Either way
/// no more than the cap is in memory.
#[test]
fn x06_the_entry_cap_holds() {
    let names: Vec<_> = (0..5_000).map(|n| format!("n{n}.lists.invalid")).collect();
    let settings = Settings::new().max_entries(1_000).refresh(SECOND);
    let Some((lab, web)) = with_bad_list(domains(&names), settings) else {
        return;
    };
    watch(&lab, &web, 2, 300 * MIB, Duration::from_secs(20));
    let entries = read_metric(&lab.server, metric::ENTRIES, "bad").unwrap_or(0.0);
    assert!(entries <= 1_000.0, "{entries} entries");
    check_not_blocked(&lab.server, "n4999.lists.invalid.");
}

/// The size that the brief names. The limits are loose, because this is a debug
/// build on a shared machine; the numbers are printed to be recorded.
#[test]
fn x07_a_million_entries() {
    const COUNT: usize = 1_000_000;
    let mut text = String::with_capacity(COUNT * 40);
    for n in 0..COUNT {
        // Spread over 5,000 parents, as in real lists.
        writeln!(text, "ad{n}.tracker{}.lists.invalid", n % 5_000).unwrap();
    }
    text.push_str("last.invalid\n");
    let files = Files::new();
    let state = files.directory("state");
    let mut web = ListServer::with("/million", Page::text(&text));
    let settings = Settings::new().list(&web.url("/million")).state(&state);
    let Some(mut lab) = start(Settings::new().launch()) else {
        return;
    };
    check_resolves(&lab.server, "www.plain.test.", "192.0.2.6");
    let (without, _) = lab.server.memory();
    let downloaded = measure(&mut lab, "downloaded", without, settings.clone().launch());
    // An answer waits for no download.
    assert!(downloaded < Duration::from_secs(3), "{downloaded:?}");
    web.stop();
    measure(&mut lab, "from the saved copy", without, settings.launch());

    for n in [0, 1, COUNT / 2, COUNT - 1] {
        let name = format!("ad{n}.tracker{}.lists.invalid.", n % 5_000);
        check_blocked(&lab.server, &name, A);
        check_blocked(&lab.server, &format!("www.{name}"), A);
    }
    check_not_blocked(&lab.server, "tracker1.lists.invalid.");
}

/// Restarts, prints what the list costs, and returns the time to the first
/// answer.
#[track_caller]
fn measure(lab: &mut Lab, what: &str, without: u64, launch: Launch) -> Duration {
    let begin = Instant::now();
    lab.restart(launch);
    check_resolves(&lab.server, "www.plain.test.", "192.0.2.6");
    let answers = begin.elapsed();
    wait_blocked_for(&lab.server, "last.invalid.", Duration::from_secs(120));
    let blocks = begin.elapsed();
    let (now, most) = lab.server.memory();
    let line = format!(
        "a million entries {what}: answers after {} ms, blocks after {} ms, {} MiB in use \
         ({} MiB without a list), {} MiB at most",
        answers.as_millis(),
        blocks.as_millis(),
        now / MIB,
        without / MIB,
        most / MIB
    );
    announce("RECORDED", &line);
    assert!(most < 1024 * MIB, "{} MiB at most", most / MIB);
    answers
}
