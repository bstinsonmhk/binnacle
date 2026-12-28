//! A bounded queue with a thread at the other end.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
        mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};

use prometheus_client::metrics::counter::Counter;
use tokio::sync::oneshot;

use super::Event;

/// How many queries may wait for a thread. At 100 queries per second, far more
/// than a home asks, this rides out a disk that does not respond for over a
/// minute. Full, it holds about 4 MB.
pub const QUEUE_CAPACITY: usize = 8192;

/// How long a thread sleeps between looks at the queue while it collects a batch.
/// If it blocked on the queue instead, every query would pay for waking it.
const NAP: Duration = Duration::from_millis(50);

enum Message {
    Query(Arc<Event>),
    /// Look at the stop flag.
    Wake,
}

/// The sending end.
pub struct Queue {
    sender: SyncSender<Message>,
    dropped: Counter,
}

impl Queue {
    /// Adds a query, or drops and counts it if there is no room. Never waits.
    pub fn push(&self, event: Arc<Event>) {
        // Fails if the queue is full, or if the thread is gone.
        if self.sender.try_send(Message::Query(event)).is_err() {
            self.dropped.inc();
        }
    }
}

/// The thread, seen from outside.
pub struct Worker {
    name: &'static str,
    sender: SyncSender<Message>,
    stopping: Arc<AtomicBool>,
    done: oneshot::Receiver<()>,
}

impl Worker {
    /// Asks the thread to finish. The receiver resolves when it has, with an error
    /// because nothing is ever sent.
    pub fn stop(self) -> (&'static str, oneshot::Receiver<()>) {
        self.stopping.store(true, Relaxed);
        // If the queue is full, the thread is not asleep and will see the flag.
        let _ = self.sender.try_send(Message::Wake);
        (self.name, self.done)
    }
}

/// Starts a thread that runs `work` on what arrives in the queue. Queries still
/// queued when it returns count as dropped.
pub fn spawn(
    name: &'static str,
    capacity: usize,
    dropped: Counter,
    work: impl FnOnce(&Intake) + Send + 'static,
) -> io::Result<(Queue, Worker)> {
    let (sender, receiver) = sync_channel(capacity);
    let stopping = Arc::new(AtomicBool::new(false));
    let (finished, done) = oneshot::channel::<()>();
    let intake = Intake {
        receiver,
        stopping: Arc::clone(&stopping),
    };
    let lost = dropped.clone();
    thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            // Dropped last, also if `work` panics.
            let _finished = finished;
            work(&intake);
            let mut left = Vec::new();
            intake.take(&mut left, usize::MAX);
            lost.inc_by(left.len() as u64);
        })?;
    let queue = Queue {
        sender: sender.clone(),
        dropped,
    };
    let worker = Worker {
        name,
        sender,
        stopping,
        done,
    };
    Ok((queue, worker))
}

/// The receiving end.
pub struct Intake {
    receiver: Receiver<Message>,
    stopping: Arc<AtomicBool>,
}

impl Intake {
    /// Whether the thread should finish. What is in the queue by then is still to
    /// be handled.
    pub fn stopping(&self) -> bool {
        self.stopping.load(Relaxed)
    }

    /// Moves what is queued into `batch` until that has `max` queries. Does not
    /// wait.
    pub fn take(&self, batch: &mut Vec<Arc<Event>>, max: usize) {
        while batch.len() < max {
            match self.receiver.try_recv() {
                Ok(Message::Query(event)) => batch.push(event),
                Ok(Message::Wake) => {}
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
    }

    /// Adds to `batch` until it has `max` queries, `until` has come, or the thread
    /// should stop. If it is empty, waits for the first query only, because the
    /// caller may want to choose a new `until` then.
    pub fn collect(&self, batch: &mut Vec<Arc<Event>>, max: usize, until: Instant) {
        let was_empty = batch.is_empty();
        self.take(batch, max);
        if was_empty {
            if batch.is_empty() && !self.stopping() {
                let left = until.saturating_duration_since(Instant::now());
                match self.receiver.recv_timeout(left) {
                    Ok(Message::Query(event)) => batch.push(event),
                    Ok(Message::Wake) | Err(RecvTimeoutError::Timeout) => {}
                    // Only if everybody who could stop us is gone.
                    Err(RecvTimeoutError::Disconnected) => self.stopping.store(true, Relaxed),
                }
            }
            return;
        }
        while batch.len() < max && !self.stopping() && Instant::now() < until {
            nap(until);
            self.take(batch, max);
        }
    }

    /// Sleeps until then, or until the thread should stop.
    pub fn sleep(&self, until: Instant) {
        while !self.stopping() && Instant::now() < until {
            nap(until);
        }
    }
}

/// Sleeps for a moment, but not past `until`.
fn nap(until: Instant) {
    thread::sleep(NAP.min(until.saturating_duration_since(Instant::now())));
}
