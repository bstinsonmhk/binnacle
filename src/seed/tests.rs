use std::{fmt::Write as _, path::Path};

use proptest::prelude::*;

use super::*;
use crate::{block::AllowRules, zone::Zones};

fn parse(text: &str) -> Result<Seed, String> {
    Seed::parse(text.as_bytes(), Path::new("seed.yaml")).map_err(|error| error.to_string())
}

fn seed(text: &str) -> Seed {
    parse(text).unwrap()
}

/// The records in a zone `home.arpa`, each written as a flow mapping.
fn records(records: &[&str]) -> Result<Seed, String> {
    let mut text = "version: 1\nzones:\n  - name: home.arpa\n    records:\n".to_owned();
    for record in records {
        text.extend(["      - {", record, "}\n"]);
    }
    parse(&text)
}

/// Everything that the format has.
const FULL: &str = r#"
version: 1
zones:
  - name: home.arpa
    whole_names: true
    ttl: 120
    note: Names inside the house
    records:
      - {name: NAS.home.arpa, type: A, value: 192.168.1.10, note: "Synology: \"big\""}
      - {name: nas.home.arpa, type: AAAA, value: ["fd00:1::11", "fd00:1::10"]}
      - {name: files.home.arpa., type: CNAME, value: nas.home.arpa}
      - {name: "*.apps.home.arpa", type: A, value: 192.168.1.20, ttl: 300}
      - {name: home.arpa, type: TXT, value: ["1.10", "no", "two\nlines", "é\u2028"]}
      - {name: media.home.arpa, type: A, value: 192.168.1.10, ptr: false}
      - name: _smb._tcp.home.arpa
        type: SRV
        value: {target: nas.home.arpa, port: 445, weight: 5}
  - name: 1.168.192.in-addr.arpa
    records:
      - {name: 1.1.168.192.in-addr.arpa, type: PTR, value: router.home.arpa}
  - name: example.com
    lockdown: true
reverse:
  - {network: "2001:db8:1::/48", note: Prefix from the provider}
allow:
  - {name: s.example.com, note: Needed by the TV app}
  - {name: "*.example.org"}
private_answers:
  - {name: "*.home.example.com", note: Traefik}
  - {name: zen.example.org}
blocklists:
  - {url: "https://lists.example/hosts?a=b", format: hosts, note: Ads}
  - url: https://lists.example/auto
blocking: {response: nxdomain, ttl: 60}
resolver: {mode: recursive, serve_stale: 90m, prefetch: true}
"#;

#[test]
fn everything_in_the_format_is_read() {
    let seed = seed(FULL);
    let names: Vec<_> = seed.zones().iter().map(|z| z.name.to_string()).collect();
    assert_eq!(
        names,
        ["home.arpa.", "1.168.192.in-addr.arpa.", "example.com."]
    );
    let [home, reverse, locked] = seed.zones() else {
        panic!("three zones")
    };
    assert!(reverse.lockdown && locked.lockdown && locked.whole_names);
    assert!(home.whole_names && !home.lockdown);
    assert_eq!((home.ttl, locked.ttl), (120, DEFAULT_TTL));
    let find = |name: &str, kind| {
        let mut entries = home.entries.iter();
        entries
            .find(|it| it.name == name.parse().unwrap() && it.data.record_type() == kind)
            .unwrap()
    };
    let nas = find("nas.home.arpa.", RecordType::A);
    assert_eq!(nas.name.to_string(), "NAS.home.arpa.");
    assert_eq!(nas.note.as_deref(), Some("Synology: \"big\""));
    assert!(nas.ptr && !find("media.home.arpa.", RecordType::A).ptr);
    assert_eq!(find("*.apps.home.arpa.", RecordType::A).ttl, Some(300));
    // Text stays what it is, whatever other programs would make of it.
    let Data::Txt(texts) = &find("home.arpa.", RecordType::TXT).data else {
        panic!("text")
    };
    assert_eq!(texts, &["1.10", "no", "two\nlines", "é\u{2028}"]);
    assert_eq!(
        find("_smb._tcp.home.arpa.", RecordType::SRV).data,
        Data::Srv(vec![Srv {
            priority: 0,
            weight: 5,
            port: 445,
            target: "nas.home.arpa.".parse().unwrap(),
        }])
    );
    assert_eq!(seed.records(), 8);
    assert_eq!(seed.allow().len(), 2);
    let exempt = seed.private_answers();
    assert_eq!(exempt.len(), 2);
    assert_eq!(exempt[0].note.as_deref(), Some("Traefik"));
    assert_eq!(seed.blocklists().len(), 2);
    assert_eq!(seed.resolver().serve_stale, Some(Duration::from_secs(5400)));
    assert_eq!(seed.blocking().response, Some(BlockedForm::NxDomain));
}

#[test]
fn the_example_in_the_documentation_is_good() {
    let text = include_str!("../../docs/seed.md");
    let (_, rest) = text.split_once("## Example\n\n```yaml\n").unwrap();
    let (example, _) = rest.split_once("```").unwrap();
    let seed = seed(example);
    assert_eq!((seed.records(), seed.warnings().len()), (7, 0));
}

/// The usual reason for an exception: a public wildcard for an ingress controller.
#[test]
fn the_exception_in_the_documentation_covers_what_it_says() {
    let text = include_str!("../../docs/seed.md");
    let (_, rest) = text
        .split_once("### Private addresses in public answers")
        .unwrap();
    let (_, rest) = rest.split_once("```yaml\n").unwrap();
    let (example, _) = rest.split_once("```").unwrap();
    let seed = seed(example);
    let rules: AllowRules = seed
        .private_answers()
        .iter()
        .map(|it| it.rule.clone())
        .collect();
    for (name, exempt) in [
        ("grafana.home.example.com.", true),
        ("a.b.home.example.com.", true),
        ("home.example.com.", true),
        ("example.com.", false),
    ] {
        assert_eq!(
            rules.find(&name.parse().unwrap()).is_some(),
            exempt,
            "{name}"
        );
    }
}

#[test]
fn the_canonical_form_says_the_same() {
    let seed = seed(FULL);
    let text = seed.to_yaml();
    let again = parse(&text).unwrap_or_else(|error| panic!("{error}\nin:\n{text}"));
    assert_eq!(again, seed);
    assert_eq!(again.to_yaml(), text);
}

/// Spelled out, because a change of this form changes the hash of every file.
#[test]
fn the_canonical_form_is_fixed() {
    let seed = seed(
        "
version: 1 # comment
blocking: {ttl: 2}
zones:
  - name: lan
    lockdown: true
    ttl: 60
    records:
      - {type: TXT, value: 'no', name: b.lan}
      - {name: a.lan, type: A, value: [10.0.0.2, 10.0.0.1], ttl: 60}
",
    );
    assert_eq!(
        seed.to_yaml(),
        "version: 1
zones:
  - name: lan
    lockdown: true
    records:
      - name: a.lan
        type: A
        value:
          - 10.0.0.1
          - 10.0.0.2
      - name: b.lan
        type: TXT
        value: \"no\"
"
    );
}

#[test]
fn the_hash_follows_the_content_and_not_the_layout() {
    let one = seed("version: 1\nallow: [{name: a.example}, {name: b.example, note: x}]\n");
    let same = seed(
        "# a comment\nallow:\n- note: \"x\"\n  name: b.example\n- name: a.example\nversion: '1'\n",
    );
    let other = seed("version: 1\nallow: [{name: a.example}, {name: b.example, note: y}]\n");
    assert_eq!(one.hash(), same.hash());
    assert_eq!(one.serial(), same.serial());
    assert_ne!(one.hash(), other.hash());
    assert_eq!(one.hash().len(), HASH_DIGITS);
}

/// Each line of a message says where the mistake is.
#[test]
#[allow(clippy::too_many_lines)] // A table.
fn mistakes_are_reported_with_their_line() {
    for (text, expected) in [
        ("", "seed.yaml:1: the file is empty"),
        ("# nothing\n", "is empty"),
        ("zones: []", "\"version: 1\" is missing"),
        (
            "version: 2\nzones: 5",
            "seed.yaml:1: this Binnacle reads version 1 only",
        ),
        ("version: 1.0", "only, not \"1.0\""),
        (
            "version: 1\nzone: []",
            "seed.yaml:2: the file has no key \"zone\"; there are: allow,",
        ),
        (
            "version: 1\nallow: []\nallow: []",
            "seed.yaml:3: \"allow\" is given twice",
        ),
        (
            "version: 1\nzones: lan",
            "seed.yaml:2: zones has to be a list",
        ),
        ("version: 1\nzones:", "zones has to be a list"),
        (
            "version: 1\nzones: [{name: lan, note: }]",
            "note: a value is missing",
        ),
        ("version: 1\nzones: [{name: ~}]", "name: a value is missing"),
        ("version: 1\nzones: [{ttl: 5}]", "a zone needs \"name\""),
        (
            "version: 1\nzones: [{name: lan, lockdown: yes}]",
            "\"yes\" has to be true or false",
        ),
        (
            "version: 1\nzones: [{name: lan, ttl: 86401}]",
            "from 0 to 86400",
        ),
        (
            "version: 1\nzones: [{name: lan, ttl: 010}]",
            "from 0 to 86400",
        ),
        (
            "version: 1\nzones:\n- name: lan\n- name: LAN.",
            "seed.yaml:4: the zone LAN is in line 3",
        ),
        ("version: 1\nforward: []", "reserved for forwarding"),
        (
            "version: 1\nprivate_answers: [{name: '*.com'}]",
            "at least two parts",
        ),
        (
            "version: 1\nprivate_answers: [{name: a.example}, {name: A.example}]",
            "a.example is in line 2 already",
        ),
        ("version: 1\nallow: [&a {name: a.example}]", "anchors"),
        (
            "version: 1\nallow: [{name: &a a.example, note: *a}]",
            "aliases",
        ),
        ("version: 1\nallow: !x []", "tags"),
        ("version: !!int 1", "tags"),
        ("version: 1\n---\nversion: 1", "second document"),
        ("version: 1\n...\nversion: 1", "seed.yaml:3:"),
        (
            "%YAML 1.2\n---\nversion: 1",
            "seed.yaml:1: this is not valid YAML: ",
        ),
        ("version: 1\n[a]: b", "a key has to be a single word"),
        ("version: 1\nallow: [", "this is not valid YAML: "),
        (
            "version: 1\nallow:\n\t- name: a.example",
            "this is not valid YAML: ",
        ),
        (
            "- version: 1",
            "the file has to be written as \"key: value\"",
        ),
        ("version: 1\nallow: [{name: 1.2.3.4}]", "domain name"),
        (
            "version: 1\nallow: [{name: a.example}, {name: A.example}]",
            "a.example is in line 2",
        ),
        (
            "version: 1\nreverse: [{network: 0.0.0.0/0}]",
            "it can be /8 at most",
        ),
        (
            "version: 1\nreverse: [{network: '2000::/3'}]",
            "it can be /32 at most",
        ),
        (
            "version: 1\nreverse: [{network: 203.0.113.1/24}]",
            "written 203.0.113.0/24",
        ),
        (
            "version: 1\nblocking: {response: null}",
            "a value is missing",
        ),
        (
            "version: 1\nblocking: {response: refused}",
            "null-address or nxdomain",
        ),
        (
            "version: 1\nresolver: {mode: forward}",
            "has to be recursive",
        ),
        ("version: 1\nresolver: {serve_stale: 5}", "such as 90s"),
        ("version: 1\nresolver: {serve_stale: 31d}", "at most 30d"),
    ] {
        let error = parse(text).expect_err(text);
        assert!(error.contains(expected), "{text:?} gives {error:?}");
    }
    let error = Seed::parse(b"version: 1\n\xff", Path::new("x")).unwrap_err();
    assert_eq!(error.to_string(), "x:2: this is not text in UTF-8");
}

#[test]
fn zones_that_belong_to_everybody_are_refused() {
    for name in [
        ".",
        "com",
        "arpa",
        "in-addr.arpa",
        "ip6.arpa",
        "0.2.ip6.arpa",
        "0.0.0.2.0.0.2.ip6.arpa",
    ] {
        let text = format!("version: 1\nzones: [{{name: {name}}}]");
        assert!(parse(&text).is_err(), "{name}");
    }
    for name in [
        "lan",
        "internal",
        "example.com",
        "home.arpa",
        "11.in-addr.arpa",
        "d.f.ip6.arpa",
        "8.b.d.0.1.0.0.2.ip6.arpa",
    ] {
        seed(&format!("version: 1\nzones: [{{name: {name}}}]"));
    }
    let open = "version: 1\nzones: [{name: 10.in-addr.arpa, lockdown: false}]";
    assert!(parse(open).unwrap_err().contains("always on"));
    let odd = "version: 1\nzones: [{name: lan, lockdown: true, whole_names: false}]";
    assert!(parse(odd).unwrap_err().contains("contradicts"));
}

#[test]
#[allow(clippy::too_many_lines)] // A table.
fn records_that_make_no_sense_are_refused() {
    let long = "x".repeat(MAX_BYTES / 8);
    for (lines, expected) in [
        (
            &["name: nas, type: A, value: 10.0.0.1"][..],
            "such as nas.home.arpa",
        ),
        (
            &["name: nas.example.com, type: A, value: 10.0.0.1"],
            "not in the zone home.arpa",
        ),
        (
            &["name: a.home.arpa, type: A, value: 10.0.0.256"],
            "not an IPv4 address",
        ),
        (
            &["name: a.home.arpa, type: AAAA, value: 10.0.0.1"],
            "not an IPv6 address",
        ),
        (&["name: a.home.arpa, type: A, value: []"], "from 1 to 100"),
        (
            &["name: a.home.arpa, type: A, value: [10.0.0.1, 10.0.0.1]"],
            "there twice",
        ),
        (&["name: a.home.arpa, type: A"], "needs \"value\""),
        (
            &["name: a.home.arpa, type: MX, value: x"],
            "has to be A, AAAA,",
        ),
        (
            &["name: a.home.arpa, type: a, value: 10.0.0.1"],
            "has to be A, AAAA,",
        ),
        (
            &["name: a..home.arpa, type: A, value: 10.0.0.1"],
            "a part is empty",
        ),
        (
            &["name: 'a b.home.arpa', type: A, value: 10.0.0.1"],
            "only letters",
        ),
        (
            &["name: a.*.home.arpa, type: A, value: 10.0.0.1"],
            "only letters",
        ),
        (
            &["name: a.home.arpa, type: CNAME, value: 10.0.0.1"],
            "looks like an address",
        ),
        (
            &["name: a.home.arpa, type: CNAME, value: [b.example, c.example]"],
            "only one target",
        ),
        (
            &["name: home.arpa, type: CNAME, value: b.example"],
            "zone itself cannot be",
        ),
        (&["name: a.home.arpa, type: TXT, value: ''"], "empty"),
        (
            &["name: a.home.arpa, type: TXT, value: \"\\0\""],
            "control character",
        ),
        (
            &["name: a.home.arpa, type: TXT, value: [[x]]"],
            "a single value",
        ),
        (
            &["name: a.home.arpa, type: CNAME, value: b.example, ptr: true"],
            "\"ptr\" is only",
        ),
        (
            &["name: '*.home.arpa', type: PTR, value: b.example"],
            "a wildcard cannot",
        ),
        (
            &["name: smb.home.arpa, type: SRV, value: {target: b.example, port: 1}"],
            "begins with",
        ),
        (
            &["name: _a._b.home.arpa, type: SRV, value: {target: b.example}"],
            "needs \"port\"",
        ),
        (
            &["name: _a._b.home.arpa, type: SRV, value: {target: b.example, port: 0}"],
            "from 1",
        ),
        (
            &[
                "name: a.home.arpa, type: A, value: 10.0.0.1",
                "name: A.home.arpa, type: A, value: 10.0.0.2",
            ],
            "seed.yaml:6: A.home.arpa has type A in line 5 already; one entry holds all values",
        ),
        (
            &[
                "name: a.home.arpa, type: A, value: 10.0.0.1",
                "name: a.home.arpa, type: CNAME, value: b.example",
            ],
            "the only record of its name",
        ),
        (
            &[
                "name: a.home.arpa, type: CNAME, value: b.home.arpa",
                "name: b.home.arpa, type: CNAME, value: a.home.arpa",
            ],
            "seed.yaml:5: the alias a.home.arpa leads in a circle",
        ),
        // Through a wildcard.
        (
            &["name: '*.x.home.arpa', type: CNAME, value: a.x.home.arpa"],
            "leads in a circle",
        ),
        (
            &[&format!("name: a.home.arpa, type: TXT, value: {long}")],
            "at most 4096 bytes",
        ),
    ] {
        let error = records(lines).expect_err(lines[0]);
        assert!(error.contains(expected), "{lines:?} gives {error:?}");
    }
    let deeper = "version: 1
zones:
  - {name: home.arpa, records: [{name: a.b.home.arpa, type: A, value: 10.0.0.1}]}
  - name: b.home.arpa";
    let error = parse(deeper).unwrap_err();
    assert!(
        error.contains(":3: a.b.home.arpa belongs to the zone b.home.arpa"),
        "{error}"
    );
}

#[test]
fn aliases_can_be_twelve_long_and_no_longer() {
    let chain = |length: usize| {
        let lines: Vec<_> = (0..length)
            .map(|i| {
                format!(
                    "name: a{i}.home.arpa, type: CNAME, value: a{}.home.arpa",
                    i + 1
                )
            })
            .collect();
        records(&lines.iter().map(String::as_str).collect::<Vec<_>>())
    };
    chain(12).unwrap();
    assert!(chain(13).is_err());
}

#[test]
fn all_mistakes_are_reported_but_not_without_end() {
    let error = parse("version: 1\nzones: [{ttl: x}]\nallow: 5\nfoo: 1").unwrap_err();
    assert_eq!(error.lines().count(), 4, "{error}");
    let many = format!("version: 1\nallow: [{}]", "{}, ".repeat(5000));
    let error = parse(&many).unwrap_err();
    assert_eq!(error.lines().count(), 101);
    assert!(error.ends_with("and 4900 more"));
}

/// Messages go to a log and a terminal.
#[test]
fn messages_hold_no_secrets_and_nothing_that_changes_the_display() {
    for text in [
        "blocklists: [{url: 'https://u:s3cret@a.example/'}]",
        "blocklists: [{url: 'ftp://a.example/s3cret'}]",
        "blocklists: [{url: 'https://a.example/s3cret'}, {url: 'https://a.example/s3cret'}]",
        "allow: [{name: 'https://a.example/s3cret'}]",
        "blocklists: [{url: 'https://b.example', format: 'https://a.example/s3cret'}]",
        "'https://a.example/s3cret': 1",
    ] {
        let error = parse(&format!("version: 1\n{text}")).unwrap_err();
        assert!(!error.contains("s3cret"), "{error}");
    }
    let error = parse("version: 1\n\"a\\e[31m\\u202e\\nb\": 1").unwrap_err();
    assert_eq!(error.lines().count(), 1);
    assert!(!error.contains(['\u{1b}', '\u{202e}']), "{error:?}");
    let error = parse(&format!("version: 1\n{}: 1", "k".repeat(1000))).unwrap_err();
    assert!(error.len() < 1000);
}

#[test]
fn hostile_files_are_refused_quickly() {
    let deep = |open: &str| format!("version: 1\nallow: {}", open.repeat(100_000));
    for text in [
        deep("["),
        deep("{a: "),
        deep("- "),
        "a:\n ".repeat(1000),
        "&a [".repeat(1000),
        "%TAG ! x\n".repeat(10_000),
        "x".repeat(MAX_BYTES + 1),
    ] {
        assert!(parse(&text).is_err());
    }
    // Each network would become 128 zones.
    let networks: Vec<_> = (0..101)
        .map(|n| format!("{{network: 9.0.{n}.0/25}}"))
        .collect();
    let text = |count| format!("version: 1\nreverse: [{}]", networks[..count].join(", "));
    assert!(
        parse(&text(101))
            .unwrap_err()
            .contains("100 entries at most")
    );
    Zones::new(&seed(&text(100)));
    // Decoding long international labels takes quadratic time.
    let slow = format!(
        "version: 1\nallow: [{{name: {}}}]",
        "ü".repeat(MAX_BYTES / 3)
    );
    assert!(parse(&slow).is_err());
}

#[test]
fn warnings_name_what_is_probably_not_wanted() {
    let warnings = |zone: &str| {
        let record = "{name: '*.@', type: A, value: 10.0.0.1}";
        let name = zone.split(',').next().unwrap();
        let record = record.replace('@', name);
        let text = format!("version: 1\nzones: [{{name: {zone}, records: [{record}]}}]");
        seed(&text).warnings().join("\n")
    };
    assert!(warnings("example.com").contains("for type A"));
    assert!(warnings("example.com, whole_names: true").contains("_acme-challenge"));
    assert_eq!(warnings("example.com, lockdown: true"), "");
    assert!(warnings("a.test, whole_names: false").contains("fails without the"));
    assert_eq!(warnings("a.test"), "");
    assert_eq!(warnings("a.localhost"), "");
    for name in ["lan", "home.arpa"] {
        assert_eq!(warnings(name), "");
        assert_eq!(warnings(&format!("{name}, lockdown: true")), "");
        let found = warnings(&format!("{name}, whole_names: false"));
        assert!(found.contains("has no effect in"), "{found}");
    }
}

#[test]
fn whole_names_are_the_default_only_where_nothing_is_public() {
    let zone = |zone: &str| {
        let seed = seed(&format!("version: 1\nzones: [{{name: {zone}}}]"));
        // Written out, the default is left out and anything else is not.
        assert_eq!(parse(&seed.to_yaml()).as_ref(), Ok(&seed));
        let written = seed.to_yaml().contains("whole_names");
        (
            seed.zones()[0].whole_names,
            written,
            seed.rules().join("\n"),
        )
    };
    let seed_name = |name: &str| Name::from_ascii(format!("{name}.")).unwrap();
    let documentation = include_str!("../../docs/seed.md");
    let (_, list) = documentation
        .split_once("### Zones that exist only at home")
        .unwrap();
    let (list, _) = list.split_once("\n### ").unwrap();
    let refused = parse("version: 1\nzones: [{name: com}]").unwrap_err();
    for name in HOME_ONLY {
        for name in [name.to_owned(), format!("A.b.{name}"), name.to_uppercase()] {
            let (whole, written, rule) = zone(&name);
            assert!(whole && !written, "{name}");
            // Then neither matters.
            let reserved = is_reserved(&seed_name(&name));
            assert_eq!(reserved, !name.to_lowercase().ends_with("test"), "{name}");
            let never = "nothing in this domain is ever looked up";
            let expected = "the default for zones that exist only at home";
            assert!(
                rule.contains(if reserved { never } else { expected }),
                "{rule}"
            );
            let (whole, written, rule) = zone(&format!("{name}, whole_names: false"));
            assert!(!whole && written, "{name}");
            let expected = "because of \"whole_names: false\"";
            assert!(
                rule.contains(if reserved { never } else { expected }),
                "{rule}"
            );
        }
        assert!(list.contains(&format!("| `{name}` |")), "{name}");
        assert!(name.contains('.') || refused.contains(name), "{name}");
    }
    for name in [
        "example.com",
        "mylan.example",
        "lan.example.com",
        "arpa.home.example",
    ] {
        let (whole, written, rule) = zone(name);
        assert!(!whole && !written, "{name}");
        assert!(
            rule.contains("the default for zones that can also exist publicly"),
            "{rule}"
        );
        let (whole, written, rule) = zone(&format!("{name}, whole_names: true"));
        assert!(whole && written, "{name}");
        assert!(rule.contains("because of \"whole_names: true\""), "{rule}");
    }
    assert!(
        zone("lan, lockdown: true")
            .2
            .starts_with("lan: in lockdown")
    );

    // One line, however many zones there are.
    let many: String = (0..12).map(|n| format!("{{name: z{n}.lan}},")).collect();
    let rules = seed(&format!("version: 1\nzones: [{many}]")).rules();
    assert!(
        rules.len() == 1 && rules[0].contains(", and 2 more: "),
        "{rules:?}"
    );
}

#[test]
fn an_address_has_at_most_a_hundred_names() {
    let file = |count: usize, more: &str| {
        let mut text = "version: 1\nzones:\n- name: lan\n  records:\n".to_owned();
        for n in 0..count {
            writeln!(text, "  - {{name: n{n}.lan, type: A, value: {more}}}").unwrap();
        }
        text
    };
    let busy = "[10.0.0.1, 198.51.100.1]";
    seed(&file(100, busy));
    let error = parse(&file(102, busy)).unwrap_err();
    // The public address has no generated names, so it does not count.
    assert_eq!(error.lines().count(), 1, "{error}");
    assert!(
        error.starts_with("seed.yaml:105: 10.0.0.1 has 102 names"),
        "{error}"
    );
    assert!(error.contains("\"ptr: false\""), "{error}");
    seed(&file(300, "10.0.0.1, ptr: false"));
    // Listed under "reverse", it counts.
    let reverse = "reverse: [{network: 198.51.100.0/24}]\n";
    let error = parse(&(file(101, "198.51.100.1") + reverse)).unwrap_err();
    assert!(error.contains("198.51.100.1 has 101 names"), "{error}");
    // A handwritten record replaces the generated ones, however many there are.
    let by_hand = "- name: 10.in-addr.arpa\n  records:\n  - {name: 1.0.0.10.in-addr.arpa, \
                   type: PTR, value: n1.lan}\n";
    seed(&(file(300, "10.0.0.1") + by_hand));
}

/// Text for notes and TXT records, with what YAML gives a meaning to.
fn text() -> impl Strategy<Value = String> {
    prop_oneof![
        "[ -~\\n\\t]{1,40}",
        "\\PC{1,20}",
        Just("null".to_owned()),
        Just("- a: b #c".to_owned()),
        Just("\u{feff}\u{2028}\u{fffe}'\"\\".to_owned()),
    ]
}

fn label() -> impl Strategy<Value = String> {
    "[a-cA-C_][a-c0-9-]{0,3}"
}

/// Random zones. Some conflict with each other, and those are left out.
fn random_seed() -> impl Strategy<Value = Option<Seed>> {
    let data = prop_oneof![
        prop::collection::btree_set(any::<Ipv4Addr>(), 1..4)
            .prop_map(|all| Data::A(all.into_iter().collect())),
        prop::collection::btree_set(any::<Ipv6Addr>(), 1..4)
            .prop_map(|all| Data::Aaaa(all.into_iter().collect())),
        prop::collection::btree_set(text(), 1..4)
            .prop_map(|all| Data::Txt(all.into_iter().collect())),
        label().prop_map(|name| Data::Cname(format!("{name}.example.").parse().unwrap())),
    ];
    let entry = (
        prop::collection::vec(label(), 1..3),
        prop::option::of(0..86_401_u32),
        data,
        prop::option::of(text()),
    );
    let zones = prop::collection::vec((label(), any::<[bool; 3]>(), 0..500_u32), 1..3);
    let entries = prop::collection::vec(entry, 0..8);
    (zones, entries, prop::option::of(text())).prop_map(|(zones, entries, note)| {
        let zones = zones
            .into_iter()
            .map(|(name, [lockdown, whole, home], ttl)| {
                let parent = if home { "lan" } else { "example" };
                let zone: Name = format!("{name}.{parent}.").parse().unwrap();
                let entries = entries.iter().map(|(labels, ttl, data, note)| Entry {
                    name: format!("{}.{zone}", labels.join(".")).parse().unwrap(),
                    ttl: *ttl,
                    data: data.clone(),
                    ptr: true,
                    note: note.clone(),
                });
                Zone {
                    entries: entries.collect(),
                    name: zone,
                    lockdown,
                    whole_names: lockdown || whole,
                    ttl,
                    note: note.clone(),
                }
            });
        let parts = Parts {
            zones: zones.collect(),
            ..Parts::default()
        };
        parse(&Seed::from_parts(parts).unwrap().to_yaml()).ok()
    })
}

proptest! {
    /// No file makes the program panic, and one that is accepted means the same after
    /// it was written out.
    #[test]
    fn any_bytes_are_accepted_or_refused(bytes in prop::collection::vec(any::<u8>(), 0..300)) {
        let _ = Seed::parse(&bytes, Path::new("x"));
    }

    /// Closer to the format than random bytes: the full example with a part replaced.
    #[test]
    fn a_damaged_file_is_accepted_or_refused(
        start in 0..FULL.len(),
        length in 0..60_usize,
        with in prop_oneof![
            Just(String::new()),
            "[-:{}\\[\\],\"'#&*!|>%@`~ \\n a-c0-9]{0,8}",
        ],
    ) {
        let mut bytes = FULL.as_bytes().to_vec();
        let end = (start + length).min(bytes.len());
        bytes.splice(start..end, with.into_bytes());
        if let Ok(seed) = Seed::parse(&bytes, Path::new("x")) {
            let again = parse(&seed.to_yaml());
            prop_assert_eq!(again, Ok(seed));
        }
    }

    #[test]
    fn a_seed_survives_being_written_and_read(seed in random_seed()) {
        if let Some(seed) = seed {
            prop_assert_eq!(parse(&seed.to_yaml()).unwrap(), seed);
        }
    }
}
