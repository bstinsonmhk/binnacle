use std::iter;

use super::{super::testing::*, *};

fn policy() -> FetchPolicy {
    FetchPolicy {
        max_bytes: 1000,
        timeout: Duration::from_secs(10),
        allow_http: true,
        allow_nets: vec!["127.0.0.0/8".parse().unwrap()],
    }
}

fn fetcher(policy: FetchPolicy, names: Names) -> Fetcher {
    Fetcher::new(policy, names.resolver()).unwrap()
}

async fn fetch(policy: FetchPolicy, url: &str) -> Result<Fetched, FetchError> {
    fetcher(policy, Names::default())
        .fetch(&url.parse().unwrap(), None)
        .await
}

fn body(fetched: Result<Fetched, FetchError>) -> Vec<u8> {
    match fetched.unwrap() {
        Fetched::Body { bytes, .. } => bytes,
        Fetched::NotModified => panic!("not modified"),
    }
}

#[tokio::test]
async fn a_list_is_downloaded_and_then_only_if_it_changed() {
    let server = ListServer::http(|head| {
        if head.contains("if-none-match: \"v1\"") {
            // As in RFC 9110: no body, whatever the length says.
            return Scripted {
                bytes: b"HTTP/1.1 304 Not Modified\r\n\r\n".to_vec(),
                hang: false,
            };
        }
        let headers = [
            "ETag: \"V1\"",
            "Last-Modified: Mon, 28 Dec 2026 00:00:00 GMT",
        ];
        Scripted::new("200 OK", &headers, b"ads.example\n")
    })
    .await;
    let url: Url = server.url("/list?a=b").parse().unwrap();
    let fetcher = fetcher(policy(), Names::default());
    let Fetched::Body { bytes, validators } = fetcher.fetch(&url, None).await.unwrap() else {
        panic!("not modified")
    };
    assert_eq!(bytes, b"ads.example\n");
    assert_eq!(validators.url, url.as_str());
    assert_eq!(validators.etag.as_deref(), Some("\"V1\""));

    let again = fetcher.fetch(&url, Some(&validators)).await.unwrap();
    assert!(matches!(again, Fetched::NotModified));

    // Validators of another server are not sent.
    let elsewhere = Validators {
        url: "https://other.example/".to_owned(),
        ..validators
    };
    let again = fetcher.fetch(&url, Some(&elsewhere)).await;
    assert_eq!(body(again), b"ads.example\n");

    let requests = server.requests.lock().unwrap();
    assert!(requests[0].starts_with("get /list?a=b http/1.1\r\n"));
    assert!(requests[0].contains("accept-encoding: identity"));
    assert!(requests[1].contains("if-modified-since: mon, 28 dec 2026"));
    assert!(!requests[2].contains("if-"));
}

#[tokio::test]
async fn a_304_that_nobody_asked_for_is_an_error() {
    let server = ListServer::http(|_| Scripted::new("304 Not Modified", &[], b"")).await;
    let error = fetch(policy(), &server.url("/")).await.unwrap_err();
    assert!(matches!(error, FetchError::Status { status: 304, .. }));
}

#[tokio::test]
async fn size_is_limited_whether_or_not_it_is_announced() {
    for size in [1000, 1001] {
        let content = vec![b'a'; size];
        let announced = Scripted::new("200 OK", &[], &content);
        let mut chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for part in content.chunks(100) {
            chunked.extend(format!("{:x}\r\n", part.len()).bytes());
            chunked.extend(part);
            chunked.extend(b"\r\n");
        }
        chunked.extend(b"0\r\n\r\n");
        let to_the_end = [&b"HTTP/1.1 200 OK\r\n\r\n"[..], &content].concat();
        let responses = [announced.bytes, chunked, to_the_end];
        for bytes in responses {
            let server = ListServer::http(move |_| Scripted {
                bytes: bytes.clone(),
                hang: false,
            })
            .await;
            let result = fetch(policy(), &server.url("/")).await;
            if size == 1000 {
                assert_eq!(body(result).len(), size);
            } else {
                assert!(matches!(result, Err(FetchError::TooLarge(1000))));
            }
        }
    }
}

/// Refused before a byte of it arrives.
#[tokio::test]
async fn an_announced_size_is_believed_at_once() {
    let server = ListServer::http(|_| Scripted {
        bytes: b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n".to_vec(),
        hang: true,
    })
    .await;
    let error = fetch(policy(), &server.url("/")).await.unwrap_err();
    assert!(matches!(error, FetchError::TooLarge(_)));
}

#[tokio::test]
async fn a_slow_server_is_given_up() {
    for bytes in [
        &b""[..],
        b"HTTP/1.1 200 OK\r\nContent-Le",
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nads",
    ] {
        let bytes = bytes.to_vec();
        let server = ListServer::http(move |_| Scripted {
            bytes: bytes.clone(),
            hang: true,
        })
        .await;
        let policy = FetchPolicy {
            timeout: Duration::from_millis(300),
            ..policy()
        };
        let error = fetch(policy, &server.url("/")).await.unwrap_err();
        assert!(matches!(error, FetchError::Deadline(_)), "{error}");
    }
}

#[tokio::test]
async fn half_a_list_is_an_error() {
    let server = ListServer::http(|_| Scripted {
        bytes: b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nads.example\n".to_vec(),
        hang: false,
    })
    .await;
    let error = fetch(policy(), &server.url("/")).await.unwrap_err();
    assert!(matches!(error, FetchError::Protocol { .. }), "{error}");
}

#[tokio::test]
async fn nonsense_and_error_pages_are_errors() {
    for bytes in [
        &b"\xff\xfe\0nonsense\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 11\r\n\r\nads.example",
        b"HTTP/1.1 204 No Content\r\n\r\n",
        b"HTTP/1.1 206 Partial Content\r\nContent-Length: 11\r\n\r\nads.example",
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 1\r\n\r\nx",
        b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n",
        b"",
    ] {
        let bytes = bytes.to_vec();
        let server = ListServer::http(move |_| Scripted {
            bytes: bytes.clone(),
            hang: false,
        })
        .await;
        assert!(fetch(policy(), &server.url("/")).await.is_err());
    }
}

#[tokio::test]
async fn redirects_are_followed_a_few_times() {
    let server = ListServer::http(|head| {
        let hops: usize = head
            .trim_start_matches("get /")
            .split(' ')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        match hops {
            0 => Scripted::list("ads.example\n"),
            // Relative, as servers may do.
            hops => Scripted::redirect(&format!("/{}", hops - 1)),
        }
    })
    .await;
    let result = fetch(policy(), &server.url("/5")).await;
    assert_eq!(body(result), b"ads.example\n");
    let error = fetch(policy(), &server.url("/6")).await.unwrap_err();
    assert!(matches!(error, FetchError::TooManyRedirects));
}

#[tokio::test]
async fn a_redirect_cannot_leave_the_web_or_carry_a_password() {
    for target in [
        "file:///etc/passwd",
        "ftp://127.0.0.1/",
        "http://user:secret@127.0.0.1/",
        "http://",
        "data:text/plain,ads.example",
    ] {
        let server = ListServer::http(move |_| Scripted::redirect(target)).await;
        let error = fetch(policy(), &server.url("/")).await.unwrap_err();
        assert!(
            matches!(error, FetchError::BadRedirect),
            "{target}: {error}"
        );
    }
}

#[tokio::test]
async fn private_addresses_need_permission() {
    let server = ListServer::http(|_| Scripted::list("ads.example\n")).await;
    let closed = || FetchPolicy {
        allow_nets: Vec::new(),
        ..policy()
    };
    let port = server.address.port();
    // Other ways to write 127.0.0.1 are no way around it.
    for host in [
        "127.0.0.1",
        "127.1",
        "0x7f000001",
        "2130706433",
        "[::ffff:127.0.0.1]",
    ] {
        let url = format!("http://{host}:{port}/");
        let error = fetch(closed(), &url).await.unwrap_err();
        assert!(
            matches!(error, FetchError::NotPublic { .. }),
            "{host}: {error}"
        );
    }
    let names = || {
        Names::default().with(
            "lists.example",
            DnssecStatus::Insecure,
            &["10.0.0.1", "127.0.0.1", "::1"],
        )
    };
    let url = format!("http://lists.example:{port}/").parse().unwrap();
    let error = fetcher(closed(), names()).fetch(&url, None).await;
    assert!(matches!(error, Err(FetchError::NotPublic { .. })));
    assert!(server.requests.lock().unwrap().is_empty());

    // With permission, only the permitted one of its addresses is used.
    let result = fetcher(policy(), names()).fetch(&url, None).await;
    assert_eq!(body(result), b"ads.example\n");
    let requests = server.requests.lock().unwrap();
    assert!(requests[0].contains(&format!("host: lists.example:{port}")));
}

/// Even one that the operator opened for lists of their own.
#[tokio::test]
async fn a_public_server_cannot_send_us_to_a_private_one() {
    let server = ListServer::http(|_| Scripted::list("ads.example\n")).await;
    let names = Names::default().with("lan.example", DnssecStatus::Insecure, &["127.0.0.1"]);
    let fetcher = fetcher(policy(), names);
    for host in ["127.0.0.1", "lan.example"] {
        let url = format!("http://{host}:{}/", server.address.port());
        let url: Url = url.parse().unwrap();
        // As if the server that redirected here had been public.
        let mut trail = Trail {
            encrypted: false,
            public: true,
        };
        let error = fetcher.ask(&url, None, &mut trail).await.err().unwrap();
        assert!(matches!(error, FetchError::RedirectToPrivate { .. }));
    }
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn names_that_cannot_be_trusted_or_found_are_errors() {
    let names = Names::default()
        .with("bogus.example", DnssecStatus::Bogus, &["127.0.0.1"])
        .with("empty.example", DnssecStatus::Insecure, &[]);
    let fetcher = fetcher(policy(), names);
    for host in [
        "bogus.example",
        "empty.example",
        "missing.example",
        "localhost",
    ] {
        let url = format!("http://{host}/").parse().unwrap();
        let error = fetcher.fetch(&url, None).await.unwrap_err();
        assert!(
            matches!(error, FetchError::Lookup { .. }),
            "{host}: {error}"
        );
    }
}

#[tokio::test]
async fn unencrypted_http_needs_permission() {
    let server = ListServer::http(|_| Scripted::list("ads.example\n")).await;
    let policy = FetchPolicy {
        allow_http: false,
        ..policy()
    };
    let error = fetch(policy, &server.url("/")).await.unwrap_err();
    assert!(matches!(error, FetchError::NotEncrypted(_)));
    assert!(server.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn https_checks_who_it_talks_to_and_never_falls_back() {
    let plain = ListServer::http(|_| Scripted::list("evil.example\n")).await;
    let downgrade = plain.url("/");
    let (server, roots) = ListServer::https("lists.example", move |head| {
        if head.starts_with("get /away") {
            Scripted::redirect(&downgrade)
        } else {
            Scripted::list("ads.example\n")
        }
    })
    .await;
    let names = || {
        iter::once("lists.example")
            .chain(["other.example"])
            .fold(Names::default(), |names, name| {
                names.with(name, DnssecStatus::Insecure, &["127.0.0.1"])
            })
            .resolver()
    };
    let url = |host: &str, path: &str| -> Url {
        let port = server.address.port();
        format!("https://{host}:{port}{path}").parse().unwrap()
    };
    let trusting = Fetcher::with_roots(policy(), names(), roots).unwrap();
    let result = trusting.fetch(&url("lists.example", "/"), None).await;
    assert_eq!(body(result), b"ads.example\n");

    let wrong_name = trusting.fetch(&url("other.example", "/"), None).await;
    let error = wrong_name.unwrap_err();
    assert!(matches!(error, FetchError::Protocol { .. }));
    assert!(error.to_string().contains("certificate"), "{error}");

    let result = trusting.fetch(&url("lists.example", "/away"), None).await;
    assert!(matches!(result, Err(FetchError::Downgrade(_))));
    assert!(plain.requests.lock().unwrap().is_empty());

    let unknown_issuer = Fetcher::new(policy(), names()).unwrap();
    let result = unknown_issuer.fetch(&url("lists.example", "/"), None).await;
    assert!(matches!(result, Err(FetchError::Protocol { .. })));
}
