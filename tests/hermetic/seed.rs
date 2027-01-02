//! Local names, and the seed file that they come from.

use std::{
    fmt::Write as _,
    fs,
    os::unix::fs::symlink,
    path::Path,
    process::Command,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    time::Duration,
};

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::RecordType,
};

use crate::{
    common::{self, Server},
    fake::{Files, lists::ListServer, lists::domains},
    filtering::{check_blocked, check_resolves, eventually, is_blocked, start, wait_blocked},
    interface::{Settings, metric, read_metric},
};

const A: RecordType = RecordType::A;
const AAAA: RecordType = RecordType::AAAA;

/// `plain.lab.` and `remote.lab.` are public zones of the fake internet.
const SEED: &str = r#"
version: 1
zones:
  - name: home.arpa
    lockdown: true
    records:
      - {name: Nas.home.arpa, type: A, value: 192.168.1.10}
      - {name: away.home.arpa, type: CNAME, value: www.remote.lab}
      - {name: out.home.arpa, type: CNAME, value: www.plain.test}
  - name: plain.lab
    records:
      - {name: www.plain.lab, type: AAAA, value: "fd00::8"}
      - {name: only.plain.lab, type: A, value: 192.168.1.8}
  - name: remote.lab
    whole_names: true
    records:
      - {name: www.remote.lab, type: AAAA, value: "fd00::9"}
  - name: 1.168.192.in-addr.arpa
    records:
      - {name: 8.1.168.192.in-addr.arpa, type: PTR, value: by-hand.home.arpa}
"#;

/// Everything of an answer that a client can see, in one line.
fn summary(reply: &Message) -> String {
    let flags = [
        (reply.metadata.authoritative, " aa"),
        (reply.metadata.authentic_data, " ad"),
    ];
    let flags = flags.iter().filter(|(set, _)| *set).map(|(_, name)| *name);
    let data = reply
        .answers
        .iter()
        .filter(|it| it.record_type() != RecordType::RRSIG);
    let data = data.map(|it| format!(" {}", it.data));
    let soa = reply
        .authorities
        .iter()
        .filter(|it| it.record_type() == RecordType::SOA);
    let soa = soa.map(|it| format!(" soa={}", it.name));
    let code = format!("{:?}", reply.metadata.response_code);
    code + &flags.collect::<String>() + &data.chain(soa).collect::<String>()
}

#[track_caller]
fn check(server: &Server, name: &str, kind: RecordType, expected: &str) {
    let reply = server.send_udp(&common::dnssec_question(name, kind));
    assert_eq!(summary(&reply), expected, "{name} {kind}:\n{reply}");
}

/// Waits until this many contents of the file have been loaded or rejected. The
/// metric changes last, so everything else can be judged at once afterwards.
#[track_caller]
fn wait_for(server: &Server, result: &str, count: f64) {
    let label = format!(r#"result="{result}""#);
    eventually(&format!("{count} times {result}"), || {
        let found = read_metric(server, "binnacle_seed_loads_total", &label);
        if found == Some(count) {
            return Ok(());
        }
        Err(format!("{found:?}"))
    });
}

fn hash(server: &Server) -> Option<String> {
    let text = server.metrics();
    let line = text
        .lines()
        .find(|it| it.starts_with("binnacle_seed_info{"))?;
    let (_, rest) = line.split_once("hash=\"")?;
    Some(rest.split_once('"')?.0.to_owned())
}

fn logged(server: &Server, text: &str) -> usize {
    let log = server.log();
    log.iter().filter(|line| line.contains(text)).count()
}

/// One record in a zone in lockdown.
fn nas(address: &str) -> String {
    format!(
        "version: 1\nzones:\n- name: home.arpa\n  lockdown: true\n  records:\n  - \
         {{name: nas.home.arpa, type: A, value: {address}}}\n"
    )
}

#[test]
fn local_names_are_answered_and_others_are_looked_up() {
    let files = Files::new();
    let path = files.write("seed.yaml", SEED);
    let Some(lab) = start(Settings::new().env("BINNACLE_SEED", &path).launch()) else {
        return;
    };
    let server = &lab.server;
    check(server, "nas.HOME.arpa.", A, "NoError aa 192.168.1.10");
    check(server, "nas.home.arpa.", AAAA, "NoError aa soa=home.arpa.");
    check(server, "x.home.arpa.", A, "NXDomain aa soa=home.arpa.");
    // Only the type in the file is local.
    check(server, "www.plain.lab.", AAAA, "NoError aa fd00::8");
    check(server, "www.plain.lab.", A, "NoError 192.0.2.8");
    // Public DNS says that this name does not exist.
    check(server, "only.plain.lab.", A, "NoError aa 192.168.1.8");
    check(server, "only.plain.lab.", AAAA, "NoError aa soa=plain.lab.");
    // The whole name is local, although the public one is signed.
    check(server, "www.remote.lab.", AAAA, "NoError aa fd00::9");
    check(server, "www.remote.lab.", A, "NoError aa soa=remote.lab.");
    check_resolves(server, "www.plain.test.", "192.0.2.6");
    // The keys of the public zone, for clients that validate.
    let ds = server.send_udp(&common::dnssec_question("remote.lab.", RecordType::DS));
    assert!(!ds.answers.is_empty() && !ds.metadata.authoritative, "{ds}");
    let ds = server.send_udp(&common::dnssec_question("home.arpa.", RecordType::DS));
    assert!(!ds.metadata.authoritative, "{ds}");

    let reverse = "10.1.168.192.in-addr.arpa.";
    check(
        server,
        reverse,
        RecordType::PTR,
        "NoError aa Nas.home.arpa.",
    );
    // Not only.plain.lab, which has this address.
    let by_hand = "8.1.168.192.in-addr.arpa.";
    let expected = "NoError aa by-hand.home.arpa.";
    check(server, by_hand, RecordType::PTR, expected);
    let unknown = "9.9.9.10.in-addr.arpa.";
    let expected = "NXDomain aa soa=10.in-addr.arpa.";
    check(server, unknown, RecordType::PTR, expected);
    assert_eq!(lab.net.log().to_string().matches("in-addr").count(), 0);

    // The case of the file, whatever the client wrote.
    let reply = server.query("nAS.home.arpa.", A);
    assert_eq!(reply.answers[0].name.to_string(), "Nas.home.arpa.");
}

/// The rest of the answer is signed and valid, but the alias is not.
#[test]
fn an_alias_can_lead_to_a_public_name_but_is_never_validated() {
    let files = Files::new();
    let seed = SEED.replace("remote.lab\n    whole_names: true", "other.lab");
    let seed = seed.replace("{name: www.remote.lab,", "{name: www.other.lab,");
    let path = files.write("seed.yaml", &seed);
    let web = ListServer::with("/ads", domains(&["remote.lab", "canary.invalid"]));
    let settings = Settings::new()
        .arg(format!("--seed={path}"))
        .list(&web.url("/ads"));
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    let server = &lab.server;
    wait_blocked(server, "canary.invalid.");
    let expected = "NoError aa www.remote.lab. 192.0.2.9";
    // The second one is from the cache, which must not have kept the alias.
    for _ in 0..2 {
        check(server, "away.home.arpa.", A, expected);
    }
    // The target alone is blocked as always.
    check_blocked(server, "www.remote.lab.", A);
}

/// In `test`, which is the only such domain that can be looked up at all. Public name
/// servers are not told about names that are listed.
#[test]
fn names_that_exist_only_at_home_are_not_looked_up() {
    for (more, asked) in [("", false), ("whole_names: false, ", true)] {
        let files = Files::new();
        let record = "{name: nas.nowhere.test, type: A, value: 10.0.0.1}";
        let zone = format!("{{name: nowhere.test, {more}records: [{record}]}}");
        let path = files.write("seed.yaml", &format!("version: 1\nzones: [{zone}]\n"));
        let Some(lab) = start(Settings::new().arg(format!("--seed={path}")).launch()) else {
            return;
        };
        let server = &lab.server;
        check(server, "nas.nowhere.test.", A, "NoError aa 10.0.0.1");
        // The same for the client, but it depends on public DNS for it.
        check(
            server,
            "nas.nowhere.test.",
            AAAA,
            "NoError aa soa=nowhere.test.",
        );
        let seen = lab.net.log().to_string();
        assert_eq!(seen.contains("nowhere"), asked, "{more}:\n{seen}");
        let rule = if asked {
            "because of"
        } else {
            "the default for zones that exist only at home"
        };
        assert_eq!(logged(server, rule), 1);
        // Without lockdown, a name that is not listed is looked up all the same.
        check(server, "x.nowhere.test.", A, "NXDomain ad soa=test.");
        assert!(lab.net.log().to_string().contains("x.nowhere"));
    }
}

/// Without a seed file, and with one that has a zone in such a domain, whatever that
/// zone says about names that are not in it.
#[test]
fn reserved_names_never_leave_the_server() {
    let files = Files::new();
    let zone = "{name: home.arpa, lockdown: false, whole_names: false, records: [\
                {name: nas.home.arpa, type: A, value: 10.0.0.1}]}";
    let path = files.write("seed.yaml", &format!("version: 1\nzones: [{zone}]\n"));
    let seed = Settings::new().arg(format!("--seed={path}"));
    for (settings, nas, other) in [
        (
            Settings::new(),
            "NXDomain aa soa=home.arpa.",
            "NXDomain aa soa=home.arpa.",
        ),
        (seed, "NoError aa 10.0.0.1", "NoError aa soa=home.arpa."),
    ] {
        let Some(lab) = start(settings.launch()) else {
            return;
        };
        let server = &lab.server;
        // The server looks up the root when it starts.
        check(server, "www.plain.test.", A, "NoError 192.0.2.6");
        let before = lab.net.total();
        check(server, "nas.home.arpa.", A, nas);
        check(server, "nas.home.arpa.", AAAA, other);
        for (name, kind, expected) in [
            ("x.home.arpa.", A, "NXDomain aa soa=home.arpa."),
            ("localhost.", A, "NoError aa 127.0.0.1"),
            ("db.localhost.", AAAA, "NoError aa ::1"),
            ("printer.local.", A, "NXDomain aa soa=local."),
            ("abcdef.onion.", A, "NXDomain aa soa=onion."),
            ("printer.lan.", A, "NXDomain aa soa=lan."),
            ("nas.home.", A, "NXDomain aa soa=home."),
            ("wiki.corp.", A, "NXDomain aa soa=corp."),
            ("wiki.intranet.", A, "NXDomain aa soa=intranet."),
            ("db.private.", A, "NXDomain aa soa=private."),
            ("pc.localdomain.", AAAA, "NXDomain aa soa=localdomain."),
            (
                "nas.internal.",
                RecordType::HTTPS,
                "NXDomain aa soa=internal.",
            ),
            (
                "7.1.168.192.in-addr.arpa.",
                RecordType::PTR,
                "NXDomain aa soa=168.192.in-addr.arpa.",
            ),
            (
                "7.0.16.172.in-addr.arpa.",
                RecordType::PTR,
                "NXDomain aa soa=16.172.in-addr.arpa.",
            ),
            (
                "7.0.0.10.in-addr.arpa.",
                RecordType::PTR,
                "NXDomain aa soa=10.in-addr.arpa.",
            ),
            (
                "7.0.254.169.in-addr.arpa.",
                RecordType::PTR,
                "NXDomain aa soa=254.169.in-addr.arpa.",
            ),
            (
                "1.0.0.127.in-addr.arpa.",
                RecordType::PTR,
                "NoError aa localhost.",
            ),
            (
                "a.0.d.f.ip6.arpa.",
                RecordType::PTR,
                "NXDomain aa soa=d.f.ip6.arpa.",
            ),
        ] {
            check(server, name, kind, expected);
        }
        assert_eq!(lab.net.total(), before, "{}", lab.net.log());
        // The count would have noticed: this domain is not reserved.
        check(server, "nas.invalid.", A, "NXDomain ad soa=.");
        assert!(lab.net.total() > before);
    }
}

/// Otherwise anybody on the internet could aim a name at a device here.
#[test]
fn a_public_alias_to_a_local_name_gets_the_public_address() {
    let files = Files::new();
    let zone = "{name: plain.test, records: [{name: www.plain.test, type: A, value: 10.0.0.9}]}";
    let path = files.write("seed.yaml", &format!("version: 1\nzones: [{zone}]\n"));
    let Some(lab) = start(Settings::new().arg(format!("--seed={path}")).launch()) else {
        return;
    };
    check(&lab.server, "www.plain.test.", A, "NoError aa 10.0.0.9");
    let expected = "NoError www.plain.test. 192.0.2.6";
    check(&lab.server, "alias.plain.test.", A, expected);
}

#[test]
fn local_names_do_not_need_the_recursion_bit() {
    let files = Files::new();
    let path = files.write("seed.yaml", SEED);
    let Some(lab) = start(Settings::new().arg(format!("--seed={path}")).launch()) else {
        return;
    };
    let ask = |name: &str, kind| {
        let mut request = common::question(name, kind);
        request.metadata.recursion_desired = false;
        summary(&lab.server.send_udp(&request))
    };
    // In the cache, which is nobody's business.
    check(&lab.server, "www.plain.test.", A, "NoError 192.0.2.6");
    assert_eq!(ask("nas.home.arpa.", A), "NoError aa 192.168.1.10");
    assert_eq!(ask("x.home.arpa.", A), "NXDomain aa soa=home.arpa.");
    // The client has to look the target up itself.
    assert_eq!(ask("out.home.arpa.", A), "NoError aa www.plain.test.");
    assert_eq!(ask("www.plain.test.", A), "Refused");
    assert_eq!(ask("www.plain.lab.", A), "Refused");
    let refused = "binnacle_requests_rejected_total";
    let refused = read_metric(&lab.server, refused, "no_recursion");
    assert_eq!(refused, Some(2.0));
}

/// The way that Kubernetes updates a `ConfigMap`: the file is a link into a directory
/// that is itself reached through a link, and that link is replaced.
#[test]
fn a_config_map_is_reloaded_as_a_whole() {
    let files = Files::new();
    let mount = files.directory("mount");
    let publish = |version: &str, text: &str| {
        let data = mount.join(version);
        fs::create_dir(&data).unwrap();
        fs::write(data.join("seed.yaml"), text).unwrap();
        symlink(version, mount.join("..data_tmp")).unwrap();
        fs::rename(mount.join("..data_tmp"), mount.join("..data")).unwrap();
    };
    // Both addresses change together, so no answer may mix them.
    let version = |n: usize| {
        let both = format!("[10.0.{n}.1, 10.0.{n}.2]");
        nas(&both)
    };
    publish("..1", &version(1));
    symlink("..data/seed.yaml", mount.join("seed.yaml")).unwrap();
    let seed = mount.join("seed.yaml");
    let settings = Settings::new().arg(format!("--seed={}", seed.display()));
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    let server = &lab.server;
    check(server, "nas.home.arpa.", A, "NoError aa 10.0.1.1 10.0.1.2");
    let first = hash(server).unwrap();

    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let asking = scope.spawn(|| {
            let mut asked = 0;
            while !done.load(Relaxed) {
                let found = summary(&server.query("nas.home.arpa.", A));
                let good = [
                    "NoError aa 10.0.1.1 10.0.1.2",
                    "NoError aa 10.0.2.1 10.0.2.2",
                ];
                assert!(good.contains(&found.as_str()), "{found}");
                asked += 1;
            }
            asked
        });
        publish("..2", &version(2));
        wait_for(server, "loaded", 2.0);
        done.store(true, Relaxed);
        assert!(asking.join().unwrap() > 100);
    });
    check(server, "nas.home.arpa.", A, "NoError aa 10.0.2.1 10.0.2.2");
    assert_ne!(hash(server).unwrap(), first);
    // Only the hash in use is shown.
    assert_eq!(server.metrics().matches("binnacle_seed_info{").count(), 1);
}

/// Which version of the file an answer comes from. Each question is about one kind of
/// entry, so together they show whether the kinds change at the same time.
#[track_caller]
fn version_seen(server: &Server, kind: usize) -> usize {
    let name = ["nas.home.arpa.", "www.plain.test.", "listed.invalid."][kind];
    let found = summary(&server.query(name, A));
    let versions = [
        // The zone has another address.
        ["NoError aa 10.0.0.1", "NoError aa 10.0.0.2"],
        // The name is on the list, and allowed in the first version only.
        ["NoError 192.0.2.6", "NXDomain soa=www.plain.test."],
        // The answer for blocked names is another one.
        ["NoError 0.0.0.0", "NXDomain soa=listed.invalid."],
    ];
    let place = versions[kind].iter().position(|it| *it == found);
    place.unwrap_or_else(|| panic!("{name}: {found} is in neither version"))
}

/// Zones, allows and the answer for blocked names change in one step: whoever has seen
/// one kind from the new file never sees another from the old one.
#[test]
fn all_kinds_of_entries_change_together() {
    let files = Files::new();
    let web = ListServer::with("/ads", domains(&["plain.test", "listed.invalid"]));
    let version = |n: usize| {
        let policy = [
            "allow: [{name: www.plain.test}]\nblocking: {response: null-address}\n",
            "blocking: {response: nxdomain}\n",
        ];
        nas(&format!("10.0.0.{}", n + 1)) + policy[n]
    };
    let path = files.write("seed.yaml", &version(0));
    let settings = Settings::new()
        .arg(format!("--seed={path}"))
        .list(&web.url("/ads"));
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    let server = &lab.server;
    wait_blocked(server, "listed.invalid.");
    for kind in 0..3 {
        assert_eq!(version_seen(server, kind), 0);
    }

    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let ask = || {
            let mut seen = vec![0];
            let mut asked = 0;
            while !done.load(Relaxed) {
                let version = version_seen(server, asked % 3);
                if seen.last() != Some(&version) {
                    seen.push(version);
                }
                asked += 1;
            }
            (asked, seen)
        };
        let clients: Vec<_> = (0..4).map(|_| scope.spawn(ask)).collect();
        for (loaded, change) in [(2.0, 1), (3.0, 0), (4.0, 1), (5.0, 0)] {
            let new = files.write("new", &version(change));
            fs::rename(new, &path).unwrap();
            wait_for(server, "loaded", loaded);
        }
        done.store(true, Relaxed);
        for client in clients {
            let (asked, seen) = client.join().unwrap();
            assert!(asked > 1000, "{asked}");
            // A mixture would go back and forth.
            assert_eq!(seen, [0, 1, 0, 1, 0], "after {asked} questions");
        }
    });
}

#[test]
fn a_broken_file_changes_nothing_and_is_reported() {
    let files = Files::new();
    let path = files.write("seed.yaml", &nas("10.0.0.1"));
    let state = files.directory("state");
    let settings = Settings::new()
        .state_without_log(&state)
        .arg(format!("--seed={path}"));
    let Some(lab) = start(settings.clone().launch()) else {
        return;
    };
    let server = &lab.server;
    let good = hash(server);
    let success = |server: &Server| read_metric(server, "binnacle_seed_last_load_success", "");
    assert_eq!(success(server), Some(1.0));

    files.write("seed.yaml", &nas("10.0.0.999"));
    wait_for(server, "rejected", 1.0);
    check(server, "nas.home.arpa.", A, "NoError aa 10.0.0.1");
    assert_eq!((hash(server), success(server)), (good.clone(), Some(0.0)));
    assert!(server.http_get("/readyz").starts_with("HTTP/1.1 200"));
    let error = "seed.yaml:6: value: \"10.0.0.999\" is not an IPv4 address";
    assert_eq!(logged(server, error), 1);

    // As an editor does it: another file takes the place of the old one.
    let new = files.write("new", &nas("10.0.0.2"));
    fs::rename(new, &path).unwrap();
    wait_for(server, "loaded", 2.0);
    check(server, "nas.home.arpa.", A, "NoError aa 10.0.0.2");
    assert_eq!(success(server), Some(1.0));
    // The broken file was read several times and reported once.
    assert_eq!(logged(server, error), 1);

    // A restart with a broken file starts with the last good one.
    files.write("seed.yaml", "version: 1\nzone: []\n");
    let good = hash(server);
    drop(lab);
    let lab = start(settings.launch()).unwrap();
    let server = &lab.server;
    check(server, "nas.home.arpa.", A, "NoError aa 10.0.0.2");
    assert_eq!((hash(server), success(server)), (good, Some(0.0)));
    assert_eq!(logged(server, "the last good copy of it is"), 1);
}

/// As when somebody deletes the `ConfigMap`, or a mount goes away.
#[test]
fn a_file_that_is_gone_changes_nothing() {
    let files = Files::new();
    let path = files.write("seed.yaml", &nas("10.0.0.1"));
    let state = files.directory("state");
    let settings = Settings::new()
        .state_without_log(&state)
        .arg(format!("--seed={path}"));
    let Some(lab) = start(settings.clone().launch()) else {
        return;
    };
    let copy = state.join("seed/last-good.yaml");
    eventually("the copy is there", || {
        copy.exists().then_some(()).ok_or(String::new())
    });
    fs::remove_file(&path).unwrap();
    wait_for(&lab.server, "rejected", 1.0);
    check(&lab.server, "nas.home.arpa.", A, "NoError aa 10.0.0.1");
    drop(lab);

    // It is still gone at the next start.
    let lab = start(settings.launch()).unwrap();
    let server = &lab.server;
    check(server, "nas.home.arpa.", A, "NoError aa 10.0.0.1");
    assert_eq!(logged(server, "the last good copy of it is"), 1);
    files.write("seed.yaml", &nas("10.0.0.2"));
    wait_for(server, "loaded", 1.0);
    check(server, "nas.home.arpa.", A, "NoError aa 10.0.0.2");
}

/// Local names say what is in the home, so they are for the same clients as the rest.
#[test]
fn strangers_do_not_get_local_names() {
    let files = Files::new();
    let path = files.write("seed.yaml", SEED);
    let settings = Settings::new().arg(format!("--seed={path}"));
    // The question comes from 127.0.0.1.
    for (client, wanted) in [("127.0.0.1", "NoError aa"), ("127.0.0.3", "Refused")] {
        let settings = settings.clone().arg(format!("--allow-client={client}"));
        let Some(lab) = start(settings.launch()) else {
            return;
        };
        for (name, kind) in [
            ("nas.home.arpa.", A),
            ("10.1.168.192.in-addr.arpa.", RecordType::PTR),
        ] {
            for desired in [true, false] {
                let mut request = common::question(name, kind);
                request.metadata.recursion_desired = desired;
                let found = summary(&lab.server.send_udp(&request));
                assert!(found.starts_with(wanted), "{client} {name}: {found}");
                assert_eq!(found == wanted, wanted == "Refused", "{found}");
            }
        }
    }
}

/// Also if the file never changes while the server runs.
#[test]
fn a_good_file_is_kept_for_the_next_start() {
    let files = Files::new();
    let path = files.write("seed.yaml", &nas("10.0.0.1"));
    let state = files.directory("state");
    let settings = Settings::new()
        .state_without_log(&state)
        .arg(format!("--seed={path}"));
    let Some(lab) = start(settings.clone().launch()) else {
        return;
    };
    let copy = state.join("seed/last-good.yaml");
    eventually("the copy is there", || match fs::read_to_string(&copy) {
        Ok(text) if text == nas("10.0.0.1") => Ok(()),
        other => Err(format!("{other:?}")),
    });
    drop(lab);
    files.write("seed.yaml", "version: 1\nzones: [");
    let lab = start(settings.launch()).unwrap();
    check(&lab.server, "nas.home.arpa.", A, "NoError aa 10.0.0.1");
}

#[test]
fn without_a_good_copy_the_server_starts_with_its_flags() {
    let files = Files::new();
    let path = files.write("seed.yaml", "version: 1\nzones: [");
    let settings = Settings::new()
        .state_without_log(&files.directory("state"))
        .arg(format!("--seed={path}"));
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    let server = &lab.server;
    assert_eq!(logged(server, "STARTING WITHOUT A SEED FILE"), 1);
    assert_eq!(hash(server), None);
    check_resolves(server, "www.plain.test.", "192.0.2.6");
    files.write("seed.yaml", &nas("10.0.0.1"));
    wait_for(server, "loaded", 1.0);
    check(server, "nas.home.arpa.", A, "NoError aa 10.0.0.1");
}

#[test]
fn blocking_follows_the_file_and_never_stops_meanwhile() {
    let files = Files::new();
    let web = ListServer::with("/one", domains(&["one.invalid", "plain.test"]));
    let seed = |list: &str, more: &str| {
        let url = web.url(list);
        format!("version: 1\nblocklists: [{{url: \"{url}\"}}]\n{more}\n")
    };
    let path = files.write("seed.yaml", &seed("/one", ""));
    let settings = Settings::new().arg(format!("--seed={path}"));
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    let server = &lab.server;
    wait_blocked(server, "one.invalid.");
    check_blocked(server, "www.plain.test.", A);

    files.write(
        "seed.yaml",
        &seed("/one", "allow: [{name: www.plain.test}]"),
    );
    wait_for(server, "loaded", 2.0);
    check_resolves(server, "www.plain.test.", "192.0.2.6");
    // The list stayed, so nobody asked for it again.
    check_blocked(server, "one.invalid.", A);
    assert_eq!(web.hits("/one").len(), 1);

    // The new list cannot be downloaded, so the old one stays.
    files.write("seed.yaml", &seed("/two", ""));
    wait_for(server, "loaded", 3.0);
    check_blocked(server, "one.invalid.", A);
    let names = |path: &str| read_metric(server, metric::ENTRIES, &web.label(path));
    assert_eq!((names("/one"), names("/two")), (Some(2.0), Some(0.0)));
    let log = server.log();
    let kept = log.iter().filter(|it| it.contains("keeps blocking until"));
    let kept: Vec<_> = kept.collect();
    assert!(
        kept.len() == 1 && kept[0].contains(&web.label("/one")),
        "{kept:?}"
    );

    web.publish("/three", domains(&["three.invalid"]));
    files.write(
        "seed.yaml",
        &seed("/three", "blocking: {response: nxdomain}"),
    );
    wait_blocked(server, "three.invalid.");
    let reply = server.send_udp(&common::dnssec_question("three.invalid.", A));
    assert!(is_blocked(&reply));
    assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
    eventually("the old list is gone", || {
        let left = (names("/one"), names("/two"));
        (left == (None, None))
            .then_some(())
            .ok_or(format!("{left:?}"))
    });
    let reply = server.send_udp(&common::dnssec_question("one.invalid.", A));
    assert!(!is_blocked(&reply), "{reply}");
}

#[test]
fn a_setting_that_needs_a_restart_says_so() {
    let files = Files::new();
    let path = files.write("seed.yaml", "version: 1\nresolver: {prefetch: true}\n");
    let settings = Settings::new()
        .arg("--serve-stale=5")
        .arg(format!("--seed={path}"));
    let Some(lab) = start(settings.launch()) else {
        return;
    };
    let server = &lab.server;
    let needed = || read_metric(server, "binnacle_seed_restart_needed", "");
    assert_eq!(needed(), Some(0.0));
    let from = |setting: &str, from: &str| {
        let log = server.log();
        let mut lines = log.iter().rev();
        let line = lines.find(|it| it.contains("using a setting") && it.contains(setting));
        let line = line.unwrap();
        assert!(line.contains(&format!("from={from}")), "{line}");
    };
    from("resolver.prefetch", "seed");
    from("resolver.serve_stale", "flag");
    from("blocking.ttl", "default");

    // The flag wins, so this changes nothing.
    let more = "version: 1\nresolver: {prefetch: true, serve_stale: 9s}\n";
    files.write("seed.yaml", more);
    wait_for(server, "loaded", 2.0);
    assert_eq!(needed(), Some(0.0));
    files.write("seed.yaml", "version: 1\n");
    wait_for(server, "loaded", 3.0);
    assert_eq!(needed(), Some(1.0));
    assert_eq!(logged(server, "restart only"), 1);
    from("resolver.prefetch", "default");
}

#[test]
fn a_file_can_be_checked_without_a_server() {
    let files = Files::new();
    let check = |path: &Path| {
        let output = Command::new(env!("CARGO_BIN_EXE_binnacle-dns"))
            .arg("--check-seed")
            .arg(path)
            .output()
            .unwrap();
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
        (
            output.status.code(),
            text(&output.stdout),
            text(&output.stderr),
        )
    };
    let good = files.write("good.yaml", SEED);
    let (code, out, _) = check(Path::new(&good));
    assert_eq!(code, Some(0));
    assert!(
        out.contains("good, hash ") && out.contains("4 zones, 7 records"),
        "{out}"
    );
    let bad = files.write("bad.yaml", "version: 1\nzone: []\nallow: 5\n");
    let (code, out, errors) = check(Path::new(&bad));
    assert_eq!((code, out.as_str()), (Some(2), ""));
    assert!(
        errors.contains("bad.yaml:2: ") && errors.contains("bad.yaml:3: "),
        "{errors}"
    );
    assert_eq!(check(Path::new("/nowhere")).0, Some(2));
}

#[test]
fn a_large_file_does_not_hold_up_queries() {
    let files = Files::new();
    let path = files.write("seed.yaml", &nas("10.0.0.1"));
    let Some(lab) = start(Settings::new().arg(format!("--seed={path}")).launch()) else {
        return;
    };
    let server = &lab.server;
    let mut large = nas("10.0.0.2");
    for n in 0..14_000 {
        writeln!(
            large,
            "  - {{name: n{n}.home.arpa, type: A, value: 10.1.{}.{}}}",
            n / 256,
            n % 256
        )
        .unwrap();
    }
    files.write("seed.yaml", &large);
    let mut slowest = Duration::ZERO;
    eventually("the large file is in use", || {
        for _ in 0..20 {
            let start = std::time::Instant::now();
            let _ = server.query("nas.home.arpa.", A);
            slowest = slowest.max(start.elapsed());
        }
        let found = summary(&server.query("n13999.home.arpa.", A));
        (found == "NoError aa 10.1.54.175")
            .then_some(())
            .ok_or(found)
    });
    assert!(slowest < crate::filtering::PROMPT, "{slowest:?}");
}
