//! Whether the clock can be trusted enough to delete queries because of their age.
//!
//! Many small machines have no battery for their clock. One that starts far in the
//! future makes every stored query look too old, and deleting them cannot be undone
//! once the time is corrected. One that starts in the past makes them look as if they
//! came from the future, and those are deleted too. So after a leap either way nothing
//! is deleted for its age until the new time has lasted for a while. The size limit
//! always applies.

use std::{
    fs,
    path::Path,
    time::{Duration, Instant, SystemTime},
};

use super::schema::beside;

/// The leap that raises doubt, and how long the new time has to last. A leap is
/// usually just a server that was off for days; deleting a day late does no harm.
const DOUBT: Duration = Duration::from_secs(24 * 60 * 60);

/// Follows the system's clock and notices when it leaps.
pub struct Clock {
    /// The last time seen, at first from the files. `None` if there is no log yet.
    last: Option<SystemTime>,
    /// The time before the leap, and when we noticed it.
    leap: Option<(SystemTime, Instant)>,
}

impl Clock {
    /// Starts from when the log was last written to. Call before opening it.
    pub fn new(log: &Path) -> Self {
        let modified = |path: &Path| fs::metadata(path).and_then(|file| file.modified()).ok();
        Self {
            last: modified(log).max(modified(&beside(log, "-wal"))),
            leap: None,
        }
    }

    /// Whether to believe that it is `now`. `uptime` comes from a clock that never
    /// leaps.
    pub fn trusts(&mut self, now: SystemTime, uptime: Instant) -> bool {
        let last = self.last.replace(now).unwrap_or(now);
        if let Some((before, noticed)) = self.leap {
            let waited = uptime.saturating_duration_since(noticed);
            let corrected = !leapt(before + waited, now);
            if corrected || waited >= DOUBT {
                self.leap = None;
            }
        } else if leapt(last, now) {
            tracing::info!(
                "the clock is more than a day away from the last use of the query log; for one \
                 day, no queries are deleted for their age, in case the clock is wrong"
            );
            self.leap = Some((last, uptime));
        }
        self.leap.is_none()
    }
}

fn leapt(from: SystemTime, to: SystemTime) -> bool {
    let distance = match to.duration_since(from) {
        Ok(ahead) => ahead,
        Err(behind) => behind.duration(),
    };
    distance > DOUBT
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::querylog::testing::{Directory, at};

    const HOUR: u64 = 3600;
    const DAY: u64 = 24 * HOUR;

    /// A clock that last showed the start of the year.
    fn clock() -> Clock {
        Clock {
            last: Some(at(0)),
            leap: None,
        }
    }

    #[test]
    fn a_leap_is_believed_after_a_day() {
        let start = Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);
        let mut clock = clock();
        assert!(clock.trusts(at(DAY), start), "a day is no leap");
        assert!(!clock.trusts(at(90 * DAY), after(10)));
        assert!(!clock.trusts(at(91 * DAY - 60), after(DAY - 50)));
        assert!(clock.trusts(at(91 * DAY), after(DAY + 10)));
        assert!(clock.trusts(at(91 * DAY + 10), after(DAY + 20)));
    }

    #[test]
    fn a_corrected_clock_is_believed_at_once() {
        let start = Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);
        let mut clock = clock();
        assert!(!clock.trusts(at(900 * DAY), start));
        assert!(!clock.trusts(at(900 * DAY + HOUR), after(HOUR)));
        assert!(clock.trusts(at(2 * HOUR), after(2 * HOUR)));

        // The same the other way: a start in the past, until the time is known.
        let mut clock = Clock {
            last: Some(at(900 * DAY)),
            leap: None,
        };
        assert!(!clock.trusts(at(0), start));
        assert!(!clock.trusts(at(60), after(60)));
        assert!(clock.trusts(at(900 * DAY + 90), after(90)));
    }

    #[test]
    fn the_first_time_comes_from_the_files() {
        let directory = Directory::new();
        let log = directory.log();
        assert!(Clock::new(&log).trusts(at(0), Instant::now()), "no log");
        for (file, day) in [(log.clone(), 1), (beside(&log, "-wal"), 5)] {
            let file = fs::File::create(file).unwrap();
            file.set_modified(at(day * DAY)).unwrap();
        }
        assert!(Clock::new(&log).trusts(at(6 * DAY), Instant::now()));
        assert!(!Clock::new(&log).trusts(at(6 * DAY + 1), Instant::now()));
    }
}
