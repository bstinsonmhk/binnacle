//! How the process behaves when it cannot, or should not, start.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use std::{
    ffi::OsString,
    net::UdpSocket,
    os::unix::ffi::OsStringExt,
    process::{Command, Output},
};

fn run(args: &[&str], env: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_binnacle-dns"))
        .args(args)
        .env("BINNACLE_DNS_LISTEN", "127.0.0.1:0")
        .env("BINNACLE_HTTP_LISTEN", "127.0.0.1:0")
        .envs(env.iter().copied())
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn help_and_version_go_to_stdout_and_succeed() {
    for flag in ["--help", "-h"] {
        let output = run(&[flag], &[]);
        assert!(output.status.success());
        assert!(text(&output.stdout).contains("BINNACLE_DNS_LISTEN"));
    }
    for flag in ["--version", "-V"] {
        let output = run(&[flag], &[]);
        assert!(output.status.success());
        assert!(text(&output.stdout).contains(env!("CARGO_PKG_VERSION")));
    }
}

#[test]
fn a_bad_configuration_is_exit_code_2_and_says_what_is_wrong() {
    for (args, env, culprit) in [
        (&["--nonsense"][..], &[][..], "--help"),
        (
            &[],
            &[("BINNACLE_DNS_LISTEN", "eth0")],
            "BINNACLE_DNS_LISTEN: cannot use \"eth0\": it has to be ip:port",
        ),
        (&[], &[("RUST_LOG", "=x=")], "RUST_LOG"),
    ] {
        let output = run(args, env);
        assert_eq!(output.status.code(), Some(2), "{culprit}");
        assert!(text(&output.stderr).contains(culprit));
    }
}

#[test]
fn a_taken_port_is_exit_code_1_and_names_the_address() {
    let taken = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap().to_string();
    let output = run(&[], &[("BINNACLE_DNS_LISTEN", &address)]);
    assert_eq!(output.status.code(), Some(1));
    let log = text(&output.stderr);
    assert!(log.contains(&address), "{log}");
    assert!(log.contains("another program has this port"), "{log}");
}

/// Taking such a value for a missing one would listen on every address.
#[test]
fn text_that_is_not_unicode_is_a_bad_configuration() {
    let broken = || OsString::from_vec(b"127.0.0.1:0\xff".to_vec());
    let binary = || Command::new(env!("CARGO_BIN_EXE_binnacle-dns"));
    for output in [
        binary().env("BINNACLE_DNS_LISTEN", broken()).output(),
        binary().env("BINNACLE_HTTP_LISTEN", broken()).output(),
        binary().env("RUST_LOG", broken()).output(),
        binary().arg(broken()).output(),
    ] {
        let output = output.unwrap();
        let log = text(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{log}");
        assert!(log.to_lowercase().contains("unicode"), "{log}");
    }
}

#[test]
fn a_taken_http_port_is_explained_too() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap().to_string();
    let output = run(&[], &[("BINNACLE_HTTP_LISTEN", &address)]);
    let log = text(&output.stderr);
    assert!(log.contains("another program has this port"), "{log}");
}
