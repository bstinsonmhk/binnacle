//! Concurrency tests for the caching resolver.
//!
//! `fixed::*` guard against problems it once had, `holds::*` what it always did.

use std::{
    collections::HashMap as Map,
    future::Future,
    pin::pin,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    task::{Context, Poll, Waker},
};

use async_trait::async_trait;

use super::*;
use crate::cache::testing::{ME, bogus, client, positive, question};

const S: Duration = Duration::from_secs(1);
const MS: Duration = Duration::from_millis(1);

fn now() -> std::time::Instant {
    std::time::Instant::now()
}

/// What the fake does for a question, chosen by its name and the call number.
enum Act {
    Give(Duration, Result<Reply, ResolveError>),
    Panic(Duration),
    /// Occupies the thread, as a long validation does.
    Compute(Duration),
    /// Several waits in a row, as in a real resolution.
    Hops(u32, Duration),
}

#[derive(Default)]
struct Seen {
    running: AtomicUsize,
    most: AtomicUsize,
    calls: AtomicUsize,
    /// By name: running now, started ever.
    names: Mutex<Map<String, (usize, usize)>>,
    /// Two resolutions of one question ran at the same time.
    doubled: AtomicBool,
}

impl Seen {
    fn calls(&self, name: &str) -> usize {
        self.names.lock().unwrap().get(name).map_or(0, |n| n.1)
    }
}

struct Fake<F> {
    seen: Arc<Seen>,
    f: F,
}

/// Counts a resolution as running until its future is really gone.
struct Running(Arc<Seen>, String);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.running.fetch_sub(1, SeqCst);
        self.0.names.lock().unwrap().get_mut(&self.1).unwrap().0 -= 1;
    }
}

#[async_trait]
impl<F: Fn(&str, usize) -> Act + Send + Sync + 'static> Resolver for Fake<F> {
    async fn resolve(
        &self,
        question: &Question,
        _: &Arc<ResolveStats>,
    ) -> Result<Reply, ResolveError> {
        let name = question.name.to_string();
        let call = {
            let mut names = self.seen.names.lock().unwrap();
            let entry = names.entry(name.clone()).or_default();
            entry.0 += 1;
            entry.1 += 1;
            if entry.0 > 1 {
                self.seen.doubled.store(true, SeqCst);
            }
            entry.1 - 1
        };
        self.seen.calls.fetch_add(1, SeqCst);
        let running = self.seen.running.fetch_add(1, SeqCst) + 1;
        self.seen.most.fetch_max(running, SeqCst);
        let _running = Running(self.seen.clone(), name.clone());
        match (self.f)(&name, call) {
            Act::Give(delay, result) => {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                result
            }
            Act::Panic(delay) => {
                tokio::time::sleep(delay).await;
                panic!("deliberate")
            }
            Act::Compute(time) => {
                std::thread::sleep(time);
                Ok(positive(300))
            }
            Act::Hops(count, delay) => {
                for _ in 0..count {
                    tokio::time::sleep(delay).await;
                }
                Ok(positive(300))
            }
        }
    }
}

fn rig<F>(policy: CachePolicy, f: F) -> (CachingResolver, Arc<Seen>)
where
    F: Fn(&str, usize) -> Act + Send + Sync + 'static,
{
    let seen = Arc::new(Seen::default());
    let fake = Arc::new(Fake {
        seen: seen.clone(),
        f,
    });
    (CachingResolver::with_policy(fake, policy), seen)
}

/// Waits for something that other threads do. A fixed sleep would be too short
/// on a busy machine.
async fn until(what: &str, happened: impl Fn() -> bool) {
    let begin = Instant::now();
    while !happened() {
        assert!(begin.elapsed() < 20 * S, "still waiting until {what}");
        tokio::time::sleep(MS).await;
    }
}

/// Waits for resolutions that no client waits for. Each is registered before the
/// client that started it gets an answer, and removed when all is counted.
async fn settled(resolver: &CachingResolver) {
    until("nothing is in flight", || resolver.stats().in_flight == 0).await;
}

fn prefetching() -> CachePolicy {
    CachePolicy {
        prefetch: true,
        ..CachePolicy::default()
    }
}

mod fixed {
    use super::*;

    /// A refresh that yields bogus data is dropped to keep the valid answer, but
    /// it is remembered. Otherwise every later hit would start another one: for a
    /// TTL of a day, over 2.4 hours.
    #[tokio::test(start_paused = true)]
    async fn a_bogus_refresh_is_not_repeated_on_every_hit() {
        let (resolver, seen) = rig(prefetching(), |_, call| {
            Act::Give(
                Duration::ZERO,
                Ok(if call == 0 { positive(300) } else { bogus(300) }),
            )
        });
        let t = now();
        for hit in 0..100 {
            let at = if hit == 0 {
                t
            } else {
                t + 270 * S + hit * 10 * MS
            };
            let answer = resolver.answer(&question("a.test."), ME, at).await;
            assert_eq!(answer.reply.unwrap().dnssec, DnssecStatus::Secure);
            tokio::time::sleep(MS).await;
        }
        // One second of hits. A failure would be retried after 5 s at the soonest.
        assert_eq!(seen.calls.load(SeqCst), 2);
    }

    /// The refresh starts just before expiry and its bogus verdict arrives just
    /// after. It counts from when it arrived, so the expired answer is gone and
    /// cannot be served as stale.
    #[tokio::test(start_paused = true)]
    async fn a_bogus_refresh_that_lands_after_expiry_removes_the_old_answer() {
        let policy = CachePolicy {
            serve_stale_for: 86_400 * S,
            ..prefetching()
        };
        let (resolver, _) = rig(policy, |_, call| match call {
            0 => Act::Give(Duration::ZERO, Ok(positive(300))),
            1 => Act::Give(3 * S, Ok(bogus(300))),
            _ => Act::Give(Duration::ZERO, Err(ResolveError::Timeout)),
        });
        let (t, question) = (now(), question("a.test."));
        resolver.answer(&question, ME, t).await.reply.unwrap();
        resolver
            .answer(&question, ME, t + 299 * S)
            .await
            .reply
            .unwrap(); // starts it
        tokio::time::sleep(4 * S).await; // it lands at 302
        let later = resolver.answer(&question, ME, t + 303 * S).await;
        assert!(
            later.cache != CacheLookup::Stale,
            "validation failed at 302 s, yet the old data came back: {later:?}"
        );
    }

    /// Whatever makes the resolver panic cannot be repeated at full speed.
    #[tokio::test(start_paused = true)]
    async fn a_panicking_resolution_is_remembered_like_any_failure() {
        let (resolver, seen) = rig(CachePolicy::default(), |_, _| Act::Panic(Duration::ZERO));
        let t = now();
        for _ in 0..20 {
            let _ = resolver.answer(&question("a.test."), ME, t).await;
        }
        assert_eq!(seen.calls.load(SeqCst), 1);
    }

    /// Hits that race start one refresh, and count one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_prefetch_counter_counts_refreshes() {
        for _ in 0..200 {
            let (resolver, seen) = rig(prefetching(), |_, _| {
                Act::Give(Duration::ZERO, Ok(positive(300)))
            });
            let t = now();
            resolver
                .answer(&question("a.test."), ME, t)
                .await
                .reply
                .unwrap();
            let clients: Vec<_> = (0..16)
                .map(|_| {
                    let resolver = resolver.clone();
                    tokio::spawn(async move {
                        resolver.answer(&question("a.test."), ME, t + 280 * S).await
                    })
                })
                .collect();
            for client in clients {
                client.await.unwrap().reply.unwrap();
            }
            settled(&resolver).await;
            let calls = seen.calls.load(SeqCst);
            assert_eq!((calls, resolver.stats().prefetches), (2, 1));
        }
    }

    /// Validation can compute for a long time. Even when it occupies every thread
    /// that resolves, cached answers come at once, clients that wait are let go in
    /// time, and other questions are late but not lost.
    #[test]
    fn a_long_computation_holds_up_neither_the_server_nor_its_clients() {
        let build = |workers| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(workers)
                .enable_all()
                .build()
                .unwrap()
        };
        let (main, resolutions) = (build(4), build(2));
        let seen = Arc::new(Seen::default());
        let fake = Arc::new(Fake {
            seen: seen.clone(),
            f: |name: &str, _| match name {
                "cpu1.test." | "cpu2.test." => Act::Compute(2 * S),
                "slow.test." => Act::Hops(3, 20 * MS),
                _ => Act::Give(Duration::ZERO, Ok(positive(300))),
            },
        });
        let resolver = CachingResolver::with_runtime(fake, resolutions.handle().clone());
        main.block_on(main_test(resolver, seen));
        resolutions.shutdown_background();

        async fn main_test(resolver: CachingResolver, seen: Arc<Seen>) {
            let hot = question("hot.test.");
            assert!(resolver.answer(&hot, ME, now()).await.reply.is_ok());
            let begin = Instant::now();
            let computing = ["cpu1.test.", "cpu2.test."].map(|name| {
                let resolver = resolver.clone();
                tokio::spawn(async move {
                    let question = question(name);
                    let answer = resolver.resolve(&question, ME, now(), S / 5).await;
                    (answer.reply.unwrap_err(), begin.elapsed())
                })
            });
            until("both threads compute", || seen.running.load(SeqCst) == 2).await;
            let other = {
                let resolver = resolver.clone();
                tokio::spawn(async move {
                    let question = question("slow.test.");
                    resolver.answer(&question, ME, now()).await
                })
            };
            let mut worst = Duration::ZERO;
            while begin.elapsed() < S {
                let asked = Instant::now();
                tokio::time::sleep(5 * MS).await;
                let answer = resolver.answer(&hot, ME, now()).await;
                assert_eq!(answer.cache, CacheLookup::Hit);
                worst = worst.max(asked.elapsed());
            }
            assert!(worst < S / 2, "a cached answer took {worst:?}");
            for client in computing {
                let (error, waited) = client.await.unwrap();
                assert_eq!(error, AnswerError::Deadline);
                assert!(waited < S, "let go only after {waited:?}");
            }
            assert!(other.await.unwrap().reply.is_ok());
            assert!(begin.elapsed() >= 1900 * MS, "nothing was held up");
        }
    }

    /// The limit on resolutions does not limit who waits for one.
    #[tokio::test(start_paused = true)]
    async fn clients_waiting_for_one_resolution_are_bounded() {
        let (resolver, _) = rig(CachePolicy::default(), |_, _| {
            Act::Give(4 * S, Ok(positive(300)))
        });
        let (t, waiting) = (now(), Arc::new(AtomicUsize::new(0)));
        for _ in 0..100_000 {
            let (resolver, waiting) = (resolver.clone(), waiting.clone());
            tokio::spawn(async move {
                waiting.fetch_add(1, SeqCst);
                let _ = resolver.answer(&question("a.test."), ME, t).await;
                waiting.fetch_sub(1, SeqCst);
            });
        }
        tokio::time::sleep(S).await;
        assert!(
            waiting.load(SeqCst) <= MAX_WAITING,
            "{waiting:?} clients wait"
        );
    }

    /// Without a share per client, 52 slow questions a second would be enough to
    /// hold all 256 slots for their 5 s.
    #[tokio::test(start_paused = true)]
    async fn one_slow_client_does_not_shut_out_the_others() {
        let (resolver, _) = rig(CachePolicy::default(), |name, _| {
            let delay = if name.starts_with('x') { 1000 * S } else { MS };
            Act::Give(delay, Ok(positive(300)))
        });
        let (t, begin) = (now(), Instant::now());
        let (mut asked, mut failed) = (0, 0);
        let pause = 10;
        for i in 0..(20_000 / pause) {
            let attacker = resolver.clone();
            let at = t + begin.elapsed();
            tokio::spawn(async move {
                let _ = attacker
                    .answer(&question(&format!("x{i}.test.")), client(1), at)
                    .await;
            });
            tokio::time::sleep(MS * pause).await; // 100 a second
            if i * pause > 6_000 && i % 13 == 0 {
                let question = question(&format!("good{i}.test."));
                asked += 1;
                failed += usize::from(
                    resolver
                        .answer(&question, ME, t + begin.elapsed())
                        .await
                        .reply
                        .is_err(),
                );
            }
        }
        assert_eq!(failed, 0, "of {asked} healthy questions from someone else");
    }
}

mod holds {
    use super::*;

    /// Cheap variety without a crate.
    fn mix(seed: usize) -> usize {
        let x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        (x ^ (x >> 29)).wrapping_mul(0xbf58_476d_1ce4_e5b9) >> 32
    }

    /// Success, failure, panic and clients that leave, over few names and many
    /// threads: nobody hangs, no question is resolved twice at once, the cap is
    /// never passed by work that is really running, and every slot comes back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn a_storm_leaves_nothing_behind() {
        let names = 600;
        let (resolver, seen) = rig(CachePolicy::default(), |name, call| {
            let dice = mix(name.len() * 31 + call * 7 + usize::from(name.as_bytes()[1]));
            let delay = MS * u32::try_from(dice % 4).unwrap();
            match dice % 5 {
                0 => Act::Panic(delay),
                1 => Act::Give(delay, Err(ResolveError::Timeout)),
                2 => Act::Give(delay, Ok(positive(0))),
                _ => Act::Give(delay, Ok(positive(1))),
            }
        });
        let t = now();
        let clients: Vec<_> = (0..64)
            .map(|number| {
                let resolver = resolver.clone();
                tokio::spawn(async move {
                    for i in 0..2_000 {
                        let dice = mix(number * 100_003 + i);
                        let question = question(&format!("n{}.test.", dice % names));
                        // Time moves on, so that entries and failures expire.
                        let at = t + MS * u32::try_from(i * 10).unwrap();
                        let ask = resolver.answer(&question, client(number / 4), at);
                        if dice.is_multiple_of(7) {
                            let _ = timeout(Duration::from_micros(300), ask).await;
                        } else {
                            let _ = timeout(10 * S, ask).await.expect("hung");
                        }
                    }
                })
            })
            .collect();
        for client in clients {
            client.await.unwrap();
        }
        settled(&resolver).await;
        assert!(!seen.doubled.load(SeqCst));
        assert!(seen.most.load(SeqCst) <= MAX_RESOLUTIONS);
        assert_eq!(seen.running.load(SeqCst), 0);
        assert_eq!(resolver.stats().in_flight, 0);
    }

    /// 2,000 names at once against 256 slots, from 8 threads.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn the_cap_is_exact_under_contention() {
        for _ in 0..20 {
            let (resolver, seen) = rig(CachePolicy::default(), |_, _| {
                Act::Give(100 * MS, Ok(positive(300)))
            });
            let clients: Vec<_> = (0..2_000)
                .map(|i| {
                    let resolver = resolver.clone();
                    tokio::spawn(async move {
                        let question = question(&format!("n{i}.test."));
                        resolver
                            .answer(&question, client(i / 8), now())
                            .await
                            .reply
                            .is_ok()
                    })
                })
                .collect();
            let mut answered = 0;
            for client in clients {
                answered += usize::from(client.await.unwrap());
            }
            let stats = resolver.stats();
            assert!(seen.most.load(SeqCst) <= MAX_RESOLUTIONS);
            assert_eq!(answered, seen.calls.load(SeqCst));
            assert_eq!(stats.shed, 2_000 - answered as u64);
            assert_eq!(stats.in_flight, 0);
        }
    }

    /// Clients keep arriving while the flight takes off, lands and is removed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_steady_stream_of_clients_causes_one_resolution() {
        for outcome in [Ok(positive(300)), Err(ResolveError::Timeout)] {
            for round in 0..1_000 {
                let given = outcome.clone();
                let (resolver, seen) = rig(CachePolicy::default(), move |_, _| {
                    Act::Give(Duration::ZERO, given.clone())
                });
                let t = now();
                let clients: Vec<_> = (0..4)
                    .map(|client| {
                        let resolver = resolver.clone();
                        tokio::spawn(async move {
                            for _ in 0..mix(round * 8 + client) % 400 {
                                std::hint::spin_loop();
                            }
                            for _ in 0..12 {
                                let _ = resolver.answer(&question("a.test."), ME, t).await;
                            }
                        })
                    })
                    .collect();
                for client in clients {
                    client.await.unwrap();
                }
                assert_eq!(seen.calls.load(SeqCst), 1, "round {round}");
            }
        }
    }

    /// The runtime that runs the resolution goes away; a client on another one
    /// is told at once instead of waiting for the deadline.
    #[test]
    fn waiters_hear_about_a_runtime_that_shuts_down() {
        let build = || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap()
        };
        let (first, second) = (build(), build());
        let (resolver, seen) = rig(CachePolicy::default(), |_, _| {
            Act::Give(1000 * S, Ok(positive(300)))
        });
        let ask = |resolver: CachingResolver| async move {
            let begin = Instant::now();
            let result = resolver.answer(&question("a.test."), ME, now()).await;
            (result, begin.elapsed())
        };
        first.spawn(ask(resolver.clone()));
        second.block_on(until("it runs", || seen.running.load(SeqCst) == 1));
        let waiter = second.spawn(ask(resolver.clone()));
        second.block_on(until("a client joined", || resolver.stats().coalesced == 1));
        let handle = first.handle().clone();
        drop(first);
        let (result, took) = second.block_on(waiter).unwrap();
        assert!(matches!(
            result.reply,
            Err(AnswerError::Resolve(ResolveError::Internal(_)))
        ));
        assert!(took < 2 * S);
        assert_eq!(seen.running.load(SeqCst), 0);

        // A task spawned on a stopped runtime is dropped inside `spawn`, which
        // runs the drop guard there. It must not meet its own lock.
        let guard = handle.enter();
        assert!(resolver.join(&question("b.test."), ME, now(), 256).is_ok());
        drop(guard);
        assert_eq!(resolver.stats().in_flight, 0);
    }

    /// `tokio::spawn` panics without a runtime. The slot must come back.
    #[test]
    fn a_failed_spawn_frees_its_slot() {
        let (resolver, _) = rig(CachePolicy::default(), |_, _| {
            Act::Give(Duration::ZERO, Ok(positive(300)))
        });
        let question = question("a.test.");
        let attempt = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let mut answer = pin!(resolver.answer(&question, ME, now()));
            let poll = answer
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            assert!(matches!(poll, Poll::Ready(_)));
        }));
        assert!(attempt.is_err());
        assert_eq!(resolver.stats().in_flight, 0);
    }

    /// At the deadline the resolver's future is dropped before its slot is
    /// given to someone else.
    #[tokio::test(start_paused = true)]
    async fn nothing_runs_on_after_the_deadline() {
        let (resolver, seen) = rig(CachePolicy::default(), |_, _| {
            Act::Give(1000 * S, Ok(positive(300)))
        });
        for wave in 0..3 {
            for i in 0..300 {
                let resolver = resolver.clone();
                tokio::spawn(async move {
                    let question = question(&format!("w{wave}-{i}.test."));
                    let _ = resolver.answer(&question, client(i / 60), now()).await;
                });
            }
            tokio::time::sleep(S).await;
            assert_eq!(seen.running.load(SeqCst), 256);
            tokio::time::sleep(5 * S).await;
            assert_eq!(seen.running.load(SeqCst), 0);
        }
        assert_eq!(seen.most.load(SeqCst), 256);
    }

    /// Failures of made-up names fill the failure memory, but moka still lets
    /// newcomers in once they are asked for again.
    #[tokio::test(start_paused = true)]
    async fn a_flood_of_failing_names_does_not_switch_off_failure_memory() {
        let (resolver, seen) = rig(CachePolicy::default(), |_, _| {
            Act::Give(Duration::ZERO, Err(ResolveError::Timeout))
        });
        let t = now();
        for i in 0..24_000 {
            let question = question(&format!("x{}.test.", i / 4));
            let _ = resolver.answer(&question, ME, t).await;
        }
        // The memory favours names it saw often, and guesses how often from a
        // sketch with random collisions. So it may take a few failures until a new
        // name displaces an old one, but then the name stays.
        for _ in 0..20 {
            for i in 0..100 {
                let question = question(&format!("victim{i}.test."));
                let _ = resolver.answer(&question, ME, t).await;
            }
        }
        for i in 0..100 {
            let calls = seen.calls(&format!("victim{i}.test."));
            assert!(calls <= 5, "victim{i} was resolved {calls} times in 20");
        }
    }
}
