//! What a listener does when the operating system reports an error.

use std::{io, time::Duration};

use tokio::time::sleep;

/// The pause after an error. Without one, a process that has run out of file
/// descriptors would spin.
const PAUSE: Duration = Duration::from_millis(50);

/// How many errors in a row mean that the listener is lost: 30 seconds' worth.
/// Running out of file descriptors usually passes. If it does not, a restart is
/// the best that can happen.
const GIVE_UP_AFTER: u32 = 600;

/// Counts consecutive errors.
#[derive(Debug, Default)]
pub struct Retry {
    failures: u32,
}

impl Retry {
    /// Pauses before the next attempt, or returns the error if there have been
    /// too many.
    pub async fn after(&mut self, error: io::Error) -> io::Result<()> {
        // These concern one client, not the listener.
        if matches!(
            error.kind(),
            io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::Interrupted
        ) {
            return Ok(());
        }
        self.failures += 1;
        if self.failures >= GIVE_UP_AFTER {
            return Err(error);
        }
        if self.failures == 1 {
            tracing::warn!(%error, "a listener reported an error; retrying");
        }
        sleep(PAUSE).await;
        Ok(())
    }

    /// Notes that the listener works.
    pub fn succeeded(&mut self) {
        self.failures = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out_of_descriptors() -> io::Error {
        io::Error::from_raw_os_error(24)
    }

    #[tokio::test(start_paused = true)]
    async fn gives_up_after_a_run_of_errors_only() {
        let mut retry = Retry::default();
        for _ in 1..GIVE_UP_AFTER {
            retry.after(out_of_descriptors()).await.unwrap();
        }
        retry.succeeded();
        for _ in 1..GIVE_UP_AFTER {
            retry.after(out_of_descriptors()).await.unwrap();
        }
        assert!(retry.after(out_of_descriptors()).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn errors_do_not_make_a_listener_spin() {
        let started = tokio::time::Instant::now();
        let mut retry = Retry::default();
        for _ in 0..20 {
            retry.after(out_of_descriptors()).await.unwrap();
        }
        assert!(started.elapsed() >= Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn one_clients_error_is_not_the_listeners() {
        let mut retry = Retry::default();
        for _ in 0..2 * GIVE_UP_AFTER {
            let error = io::ErrorKind::ConnectionAborted.into();
            retry.after(error).await.unwrap();
        }
    }
}
