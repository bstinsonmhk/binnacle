//! How much work clients can make the listeners do at once.
//!
//! These are the listeners' limits. The number of resolutions in flight is
//! limited separately, after the cache, so that cached answers never wait for it.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::client::ClientGroup;

/// UDP queries being answered at once. Beyond this, packets are dropped: an
/// overloaded server should not spend time saying so, and clients retry.
///
/// Queries waiting for an upstream answer count, which is why this is far above
/// the limit on resolutions: identical questions share one resolution but each
/// holds a place here.
pub const UDP_QUERIES: usize = 4096;

/// UDP queries being answered at once for one client, so that a single device
/// cannot use up [`UDP_QUERIES`]. Twice the limit on resolutions in flight (256),
/// because one "client" can be a forwarder such as CoreDNS or a router that
/// speaks for everybody.
pub const UDP_QUERIES_PER_CLIENT: usize = 512;

/// Open DNS connections over TCP.
pub const TCP_CONNECTIONS: usize = 128;

/// Open DNS connections over TCP from one client.
pub const TCP_CONNECTIONS_PER_CLIENT: usize = 16;

/// How long a client may take to send its next query completely, and to take
/// delivery of a response, over TCP with or without TLS.
pub const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Open connections for DNS over TLS. They are counted apart from
/// [`TCP_CONNECTIONS`], so that a flood of one kind leaves the other alone.
pub const TLS_CONNECTIONS: usize = 128;

/// Open connections for DNS over TLS from one client. Fewer than over plain TCP,
/// because each costs a handshake, and clients keep and share them.
pub const TLS_CONNECTIONS_PER_CLIENT: usize = 8;

/// How long a TLS handshake may take, from the moment the connection is accepted.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long to try to tell a TLS client that the connection ends. It only is a
/// courtesy, and the server may be waiting for it in order to stop.
pub const TLS_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// Open connections from proxies for DNS over HTTPS. There is no limit for each
/// proxy, because one usually speaks for everybody. In HTTP/1.1, each carries one query
/// at a time.
pub const DOH_CONNECTIONS: usize = 256;

/// Queries at once on one connection in HTTP/2. The least that RFC 9113 section 6.5.2
/// recommends. A proxy that needs more opens another connection.
pub const DOH_STREAMS: u32 = 100;

/// How much of a body may be on its way before we have read it: a DNS message.
pub const DOH_STREAM_WINDOW: u32 = 64 * 1024;

/// The same for all queries on a connection together. Most are far below 1 KB.
pub const DOH_CONNECTION_WINDOW: u32 = 256 * 1024;

/// Queries over HTTPS being answered at once. More than connections, because of
/// HTTP/2, and fewer than over UDP, because each can be 64 KB long.
pub const DOH_QUERIES: usize = 1024;

/// Queries over HTTPS being answered at once for one client, so that a single device
/// cannot use up the other limits. As many as it may have lookups in progress.
pub const DOH_QUERIES_PER_CLIENT: usize = 64;

/// How long a connection from a proxy may go without moving a byte. Longer than the
/// 90 seconds for which Traefik keeps one by default: if we were first, it could send
/// a query just as we close.
pub const DOH_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// How long connections from proxies may take to end once all queries are answered.
pub const DOH_CLOSE_TIMEOUT: Duration = Duration::from_millis(500);

/// Open connections to the HTTP listener.
pub const HTTP_CONNECTIONS: usize = 64;

/// Open connections to the HTTP listener from one client.
pub const HTTP_CONNECTIONS_PER_CLIENT: usize = 16;

/// How long an HTTP connection may go without moving a byte. Longer than usual
/// scrape intervals, so that Prometheus can reuse its connection.
pub const HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(75);

/// A number of places, of which each client can hold only some.
///
/// The map is behind a mutex that every UDP query takes twice, for as long as it
/// takes to count to one. That costs tens of nanoseconds of the 15 µs that a
/// query takes, and buys exact counts.
#[derive(Debug)]
pub struct ClientSlots {
    places: Arc<Semaphore>,
    total: u32,
    per_client: usize,
    held: Mutex<HashMap<ClientGroup, usize>>,
}

/// Why there was no place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Full {
    /// All places are taken.
    Total,
    /// This client holds its share.
    Client,
}

/// One place. Given back when dropped.
#[derive(Debug)]
pub struct Slot {
    slots: Arc<ClientSlots>,
    holder: ClientGroup,
    _place: OwnedSemaphorePermit,
}

impl ClientSlots {
    /// Creates `total` places, of which one client can hold `per_client`.
    pub fn new(total: usize, per_client: usize) -> Arc<Self> {
        let total = u32::try_from(total).unwrap_or(u32::MAX);
        Arc::new(Self {
            places: Arc::new(Semaphore::new(total as usize)),
            total,
            per_client,
            held: Mutex::default(),
        })
    }

    /// Takes a place if there is one. Never waits.
    pub fn try_acquire(self: &Arc<Self>, client: IpAddr) -> Result<Slot, Full> {
        let holder = ClientGroup::from(client);
        let mut held = self.held();
        let count = held.get(&holder).copied().unwrap_or_default();
        if count >= self.per_client {
            return Err(Full::Client);
        }
        let place = Arc::clone(&self.places)
            .try_acquire_owned()
            .map_err(|_| Full::Total)?;
        held.insert(holder, count + 1);
        drop(held);
        Ok(Slot {
            slots: Arc::clone(self),
            holder,
            _place: place,
        })
    }

    /// Waits until nobody holds a place.
    pub async fn all_free(&self) {
        // The semaphore is never closed, so this cannot fail.
        let _ = self.places.acquire_many(self.total).await;
    }

    fn held(&self) -> MutexGuard<'_, HashMap<ClientGroup, usize>> {
        // Nothing below can panic while holding the lock, and if it did, a count
        // that is off by one is better than a server that stops.
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut held = self.slots.held();
        if let Some(count) = held.get_mut(&self.holder) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.remove(&self.holder);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn one_client_cannot_take_every_place() {
        let slots = ClientSlots::new(3, 2);
        let first = slots.try_acquire(ip("10.0.0.1")).unwrap();
        let _second = slots.try_acquire(ip("::ffff:10.0.0.1")).unwrap();
        assert_eq!(slots.try_acquire(ip("10.0.0.1")).unwrap_err(), Full::Client);
        let _other = slots.try_acquire(ip("10.0.0.2")).unwrap();
        assert_eq!(slots.try_acquire(ip("10.0.0.3")).unwrap_err(), Full::Total);

        drop(first);
        assert!(slots.try_acquire(ip("10.0.0.1")).is_ok());
    }

    #[test]
    fn an_ipv6_network_counts_as_one_client() {
        let slots = ClientSlots::new(10, 1);
        let _held = slots.try_acquire(ip("fd00:0:0:1::1")).unwrap();
        assert_eq!(
            slots.try_acquire(ip("fd00:0:0:1:ffff::9")).unwrap_err(),
            Full::Client
        );
        assert!(slots.try_acquire(ip("fd00:0:0:2::1")).is_ok());
    }

    #[test]
    fn clients_are_forgotten_when_they_hold_nothing() {
        let slots = ClientSlots::new(10, 1);
        for last in 0..100 {
            drop(slots.try_acquire(IpAddr::from([10, 0, 0, last])).unwrap());
        }
        assert!(slots.held().is_empty());
    }

    #[tokio::test]
    async fn waiting_for_all_places_ends_when_the_last_is_free() {
        let slots = ClientSlots::new(2, 2);
        let slot = slots.try_acquire(ip("10.0.0.1")).unwrap();
        let mut waiting = Box::pin(slots.all_free());
        let early = tokio::time::timeout(Duration::from_millis(20), &mut waiting).await;
        assert!(early.is_err());
        drop(slot);
        waiting.await;
    }
}
