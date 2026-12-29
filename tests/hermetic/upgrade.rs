//! Two processes in one state directory. During an upgrade the new pod starts before
//! the old one stops, so for some seconds both save what they have.

use std::{
    fs,
    path::Path,
    process::Command,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    thread::{scope, sleep},
    time::{Duration, Instant},
};

use hickory_proto::rr::RecordType;
use ring::digest::{SHA256, digest};

use crate::{
    common::Server,
    fake::{
        Files,
        lists::{ListServer, Page},
    },
    filtering::{check_blocked, check_resolves, eventually, start, wait_blocked},
    interface::{Settings, files},
    query_log::{ReadOnly, without_privileges},
};

const A: RecordType = RecordType::A;
const SECOND: Duration = Duration::from_secs(1);
/// Several, because two saves of one list have to overlap for anything to go wrong.
const LISTS: [&str; 8] = ["/a", "/b", "/c", "/d", "/e", "/f", "/g", "/h"];

/// A list whose size is in comments, so that saving it takes long and reading it does
/// not. Every version blocks `steady.invalid.`.
fn list(version: usize) -> Page {
    let filler = format!("# version {version} {}\n", "x".repeat(80));
    let mut text = filler.repeat(5_000 + 2_000 * (version % 5));
    text.push_str("steady.invalid\n");
    Page::text(text)
}

/// A seed file of some size with one address, which is on the last line too.
fn seed(address: &str) -> String {
    let filler = format!("# {address} {}\n", "x".repeat(80)).repeat(5_000);
    format!(
        "version: 1\nzones:\n- name: home.arpa\n  records:\n  - {{name: nas.home.arpa, type: A, \
         value: {address}}}\n{filler}# end {address}\n"
    )
}

/// Whether a saved list is the one that its first line describes.
fn is_whole_list(content: &[u8]) -> bool {
    let end = content.iter().position(|byte| *byte == b'\n');
    let Some((header, body)) = end.map(|end| content.split_at(end)) else {
        return false;
    };
    let Ok(header) = serde_json::from_slice::<serde_json::Value>(header) else {
        return false;
    };
    let found: String = digest(&SHA256, &body[1..])
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    header["sha256"] == found.as_str()
}

fn complaints(server: &Server) -> Vec<String> {
    let wrong = |line: &String| line.contains("cannot save") || line.contains("cannot keep a copy");
    server.log().into_iter().filter(wrong).collect()
}

/// The real binary twice, which saves the same lists and the same seed file at about the
/// same time, again and again. Whoever looks finds whole files, no save fails, and after
/// both were killed in the middle of it a third one starts from what is there.
#[test]
fn two_processes_share_a_state_directory() {
    let directory = Files::new();
    let state = directory.directory("state");
    let addresses = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"];
    let path = directory.write("seed.yaml", &seed(addresses[0]));
    let mut web = ListServer::start();
    let publish = |web: &ListServer, version| {
        for path in LISTS {
            web.publish(path, list(version));
        }
    };
    publish(&web, 0);
    let settings = LISTS
        .iter()
        .fold(Settings::new(), |all, path| all.list(&web.url(path)))
        .refresh(SECOND)
        .state(&state)
        .arg(format!("--seed={path}"));
    let Some(mut lab) = start(settings.clone().launch()) else {
        return;
    };
    let other = lab
        .try_another(settings.clone().launch())
        .unwrap_or_else(|(status, log)| panic!("{status}: {}", log.join("\n")));
    wait_blocked(&lab.server, "steady.invalid.");
    wait_blocked(&other, "steady.invalid.");

    let copy = state.join("seed/last-good.yaml");
    let done = AtomicBool::new(false);
    let looks = AtomicUsize::new(0);
    scope(|scope| {
        scope.spawn(|| {
            while !done.load(Relaxed) {
                // Not the files that are being written. They have another ending.
                for file in files(&state.join("blocklists")) {
                    if file.extension().is_some_and(|it| it == "list") {
                        // Opened by its name, so it must always be there.
                        let content = fs::read(&file).unwrap();
                        assert!(is_whole_list(&content), "{} bytes", content.len());
                        looks.fetch_add(1, Relaxed);
                    }
                }
                if let Ok(content) = fs::read_to_string(&copy) {
                    let whole = addresses.iter().any(|it| content == seed(it));
                    assert!(whole, "{} bytes of a seed file", content.len());
                }
            }
        });
        let begin = Instant::now();
        let mut version = 0;
        // A new version for every download, and a new seed file every 5 seconds.
        while begin.elapsed() < SECOND * 20 {
            version += 1;
            publish(&web, version);
            let turn = usize::try_from(begin.elapsed().as_secs() / 5).unwrap();
            let text = seed(addresses[turn]);
            if fs::read_to_string(&path).unwrap() != text {
                directory.write("next.yaml", &text);
                fs::rename(Path::new(&path).with_file_name("next.yaml"), &path).unwrap();
            }
            sleep(Duration::from_millis(200));
        }
        done.store(true, Relaxed);
    });
    assert!(looks.load(Relaxed) > 20, "{looks:?} looks");
    for server in [&lab.server, &other] {
        assert_eq!(complaints(server), Vec::<String>::new());
    }
    eventually("both have saved the last seed file", || {
        let found = fs::read_to_string(&copy).unwrap();
        (found == seed(addresses[3]))
            .then_some(())
            .ok_or(format!("{:?}", found.lines().nth(5)))
    });

    // SIGKILL for both.
    web.stop();
    directory.write("seed.yaml", "version: 1\nzones: [");
    drop(other);
    let killed = Command::new("kill")
        .args(["-KILL", &lab.server.process_id().to_string()])
        .status();
    assert!(killed.unwrap().success());
    eventually("it is gone", || {
        (!lab.server.is_running())
            .then_some(())
            .ok_or("no".to_owned())
    });
    lab.server = lab
        .try_another(settings.launch())
        .unwrap_or_else(|(status, log)| panic!("{status}: {}", log.join("\n")));
    check_blocked(&lab.server, "steady.invalid.", A);
    let reply = lab.server.query("nas.home.arpa.", A);
    assert_eq!(reply.answers[0].data.to_string(), addresses[3], "{reply}");
}

/// What a copy that cannot be written does: nothing. The server uses the new file, the
/// old copy stays as it was, and no part of the new one takes space.
#[track_caller]
fn check_unwritable(
    obstacle: impl FnOnce(Settings) -> Settings,
    seal: impl FnOnce(&Path) -> Option<ReadOnly>,
) {
    let directory = Files::new();
    let state = directory.directory("state");
    let path = directory.write("seed.yaml", &seed("10.0.0.1"));
    let settings = Settings::new()
        .state_without_log(&state)
        .arg(format!("--seed={path}"));
    let Some(mut lab) = start(settings.clone().launch()) else {
        return;
    };
    let copy = state.join("seed/last-good.yaml");
    eventually("the first copy is there", || {
        let found = fs::read_to_string(&copy).map_err(|error| error.to_string())?;
        (found == seed("10.0.0.1"))
            .then_some(())
            .ok_or("another".to_owned())
    });
    assert!(lab.server.stop().success());

    directory.write("seed.yaml", &seed("10.0.0.2"));
    let _sealed = seal(&state);
    lab.server = lab
        .try_another(obstacle(settings).launch())
        .unwrap_or_else(|(status, log)| panic!("{status}: {}", log.join("\n")));
    eventually("it says that there is no copy", || {
        (complaints(&lab.server).len() == 1)
            .then_some(())
            .ok_or(lab.server.log().join("\n"))
    });
    let reply = lab.server.query("nas.home.arpa.", A);
    assert_eq!(reply.answers[0].data.to_string(), "10.0.0.2", "{reply}");
    check_resolves(&lab.server, "www.plain.test.", "192.0.2.6");
    assert_eq!(fs::read_to_string(&copy).unwrap(), seed("10.0.0.1"));
    assert_eq!(files(&state), [copy], "something is left behind");
}

/// A limit on the size of files stands in for a full disk, as in the tests of the query
/// log: the write fails halfway.
#[test]
fn a_full_disk_keeps_the_old_copy() {
    let limit = "trap '' XFSZ; ulimit -S -f 64; exec \"$@\"";
    check_unwritable(
        |settings| settings.through(&["sh", "-c", limit, "sh"]),
        |_| None,
    );
}

#[test]
fn a_read_only_directory_keeps_the_old_copy() {
    check_unwritable(
        |settings| settings.through(without_privileges()),
        |state| Some(ReadOnly::new(state)),
    );
}
