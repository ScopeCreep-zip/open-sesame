//! Regulation of failed unlock attempts.
//!
//! A factor whose key does not open its vault is a failed attempt by the
//! requester that submitted it against the profile it named. A requester
//! that fails [`MAX_FAILURES`] times against one profile within
//! [`FIND_TIME`] is refused further attempts on that profile until
//! [`BAN_TIME`] after the last failure; a success clears its count. Each
//! verification opens the vault database on the blocking pool, so the
//! bound is also a bound on the native work a requester can cause.
//!
//! The key is the requester and the profile together: one requester's
//! failures refuse no other requester, so a daemon that fails cannot keep
//! the user from unlocking. An entry exists only for a profile whose
//! enrollment was read and whose factor is enrolled, so the table is
//! bounded by the vaults on disk times the principals the hub admits.
//!
//! The table is kept in a file beside the record of transitions and read
//! at start, so a daemon that is restarted counts on from where it was.
//! Times are wall-clock milliseconds since the Unix epoch, which a
//! restart keeps; a time later than the present (the clock was set back)
//! is forgotten, so a moved clock refuses no one for longer than
//! [`BAN_TIME`].

use crate::v1::persistence::Beside;
use anyhow::Context;
use serde::{Deserialize, Serialize};
use sesame_layout::v1::Layout;
use sesame_types::v1::TrustProfileName;
use std::collections::BTreeMap;
use std::time::Duration;

/// Failed attempts, within [`FIND_TIME`], that refuse the next.
pub(crate) const MAX_FAILURES: usize = 5;

/// The window failures are counted in.
pub(crate) const FIND_TIME: Duration = Duration::from_mins(2);

/// How long after its last failure a regulated requester is refused.
pub(crate) const BAN_TIME: Duration = Duration::from_mins(5);

/// The table's file in the operations directory.
const FILE: &str = "unlock-regulation.json";

/// The largest table read: far above what the vaults on a host and the
/// hub's principals come to.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Milliseconds since the Unix epoch.
pub(crate) type Moment = u64;

/// The present.
///
/// # Errors
///
/// A system clock before the Unix epoch: attempts are not regulated by a
/// time that cannot be stated, so the factor is not taken.
pub(crate) fn now() -> anyhow::Result<Moment> {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("the system clock is before the Unix epoch")?;
    u64::try_from(elapsed.as_millis()).context("the system clock is beyond the representable time")
}

/// `duration` in milliseconds.
fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    /// Failures within [`FIND_TIME`], oldest first.
    failures: Vec<Moment>,
    /// Refused until this moment.
    refused_until: Option<Moment>,
}

impl Record {
    /// Whether the record still counts a failure or refuses at `now`.
    fn stands(&self, now: Moment) -> bool {
        self.refused_until.is_some_and(|until| now < until)
            || self
                .failures
                .last()
                .is_some_and(|last| now.saturating_sub(*last) <= millis(FIND_TIME))
    }
}

/// Each requester's records, by profile.
type Records = BTreeMap<String, BTreeMap<TrustProfileName, Record>>;

/// The failed unlock attempts of each requester against each profile.
pub(crate) struct Regulator {
    records: Records,
    /// Where the table is kept; `None` keeps it in memory alone (tests).
    file: Option<Beside>,
}

impl Regulator {
    /// The table kept under `layout`, as it stands at `now`: what the
    /// file holds, less what no longer counts and what is dated after
    /// `now`.
    ///
    /// # Errors
    ///
    /// The file's refusal by custody, a failed read, and a file that is
    /// not a table: the daemon does not start counting from nothing
    /// without being told to (the error names the file to remove).
    pub(crate) fn open(layout: &Layout, now: Moment) -> anyhow::Result<Self> {
        let file = Beside::at(layout, FILE)?;
        let mut records: Records = match file.read(MAX_FILE_BYTES)? {
            None => Records::new(),
            Some(bytes) => serde_json::from_slice(&bytes).with_context(|| {
                format!(
                    "{FILE} in the operations directory is not a table of unlock attempts; \
                     remove it to count from nothing"
                )
            })?,
        };
        for profiles in records.values_mut() {
            for record in profiles.values_mut() {
                record.failures.retain(|failure| *failure <= now);
                if record
                    .refused_until
                    .is_some_and(|until| until > now.saturating_add(millis(BAN_TIME)))
                {
                    record.refused_until = None;
                }
            }
        }
        let mut regulator = Self {
            records,
            file: Some(file),
        };
        regulator.sweep(now);
        Ok(regulator)
    }

    /// A table kept in memory alone.
    #[cfg(test)]
    pub(crate) fn in_memory() -> Self {
        Self {
            records: Records::new(),
            file: None,
        }
    }

    /// Write the table to its file. A table that is not written still
    /// regulates this process; the failure is logged, since the next
    /// process then counts from an older table.
    fn keep(&self) {
        let Some(file) = &self.file else { return };
        let written = serde_json::to_vec(&self.records)
            .context("the table does not encode")
            .and_then(|bytes| file.replace(&bytes));
        if let Err(error) = written {
            tracing::error!(
                audit = "unlock-regulated",
                error = format!("{error:#}"),
                "the table of unlock attempts is not written: a restarted daemon counts from an older one"
            );
        }
    }

    /// The moment until which `requester` is refused attempts on
    /// `profile`, when it is refused at `now`.
    pub(crate) fn refused_until(
        &self,
        requester: &str,
        profile: &TrustProfileName,
        now: Moment,
    ) -> Option<Moment> {
        self.records
            .get(requester)
            .and_then(|profiles| profiles.get(profile))
            .and_then(|record| record.refused_until)
            .filter(|until| now < *until)
    }

    /// Record that `requester`'s attempt on `profile` failed at `now`.
    /// Returns the moment it is refused until, when this failure is the
    /// one that refuses it.
    pub(crate) fn failed(
        &mut self,
        requester: &str,
        profile: &TrustProfileName,
        now: Moment,
    ) -> Option<Moment> {
        let record = self
            .records
            .entry(requester.to_owned())
            .or_default()
            .entry(profile.clone())
            .or_default();
        record
            .failures
            .retain(|failure| *failure <= now && now - *failure <= millis(FIND_TIME));
        record.failures.push(now);
        let refused = (record.failures.len() >= MAX_FAILURES).then(|| {
            record.failures.clear();
            let until = now.saturating_add(millis(BAN_TIME));
            record.refused_until = Some(until);
            until
        });
        self.keep();
        refused
    }

    /// Record that `requester`'s attempt on `profile` succeeded: its
    /// failures are forgotten.
    pub(crate) fn succeeded(&mut self, requester: &str, profile: &TrustProfileName) {
        let forgotten = self
            .records
            .get_mut(requester)
            .is_some_and(|profiles| profiles.remove(profile).is_some());
        if forgotten {
            self.records.retain(|_, profiles| !profiles.is_empty());
            self.keep();
        }
    }

    /// Forget every record that neither counts a failure within
    /// [`FIND_TIME`] of `now` nor refuses at `now`.
    pub(crate) fn sweep(&mut self, now: Moment) {
        let before = self.len();
        for profiles in self.records.values_mut() {
            profiles.retain(|_, record| record.stands(now));
        }
        self.records.retain(|_, profiles| !profiles.is_empty());
        if self.len() != before {
            self.keep();
        }
    }

    /// How many records the table holds.
    fn len(&self) -> usize {
        self.records.values().map(BTreeMap::len).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::test_support::profile;

    const START: Moment = 1_800_000_000_000;

    #[test]
    fn the_failure_that_reaches_the_bound_refuses_until_the_ban_time_after_it() {
        let mut regulator = Regulator::in_memory();
        let work = profile("work");
        for attempt in 1..MAX_FAILURES {
            assert_eq!(
                regulator.failed("user", &work, START),
                None,
                "failure {attempt}"
            );
            assert_eq!(regulator.refused_until("user", &work, START), None);
        }
        let until = regulator.failed("user", &work, START).unwrap();
        assert_eq!(until, START + millis(BAN_TIME));
        assert_eq!(regulator.refused_until("user", &work, START), Some(until));
        assert_eq!(
            regulator.refused_until("user", &work, until - 1),
            Some(until)
        );
        assert_eq!(regulator.refused_until("user", &work, until), None);
    }

    #[test]
    fn failures_outside_the_window_are_not_counted() {
        let mut regulator = Regulator::in_memory();
        let work = profile("work");
        for _ in 1..MAX_FAILURES {
            regulator.failed("user", &work, START);
        }
        let later = START + millis(FIND_TIME) + 1;
        assert_eq!(regulator.failed("user", &work, later), None);
        assert_eq!(regulator.refused_until("user", &work, later), None);
    }

    #[test]
    fn a_success_forgets_the_failures_before_it() {
        let mut regulator = Regulator::in_memory();
        let work = profile("work");
        for _ in 1..MAX_FAILURES {
            regulator.failed("user", &work, START);
        }
        regulator.succeeded("user", &work);
        assert_eq!(regulator.len(), 0);
        assert_eq!(regulator.failed("user", &work, START), None);
    }

    #[test]
    fn one_requesters_failures_refuse_no_other_requester_and_no_other_profile() {
        let mut regulator = Regulator::in_memory();
        let (work, home) = (profile("work"), profile("home"));
        for _ in 0..MAX_FAILURES {
            regulator.failed("sesame-daemon-launcher", &work, START);
        }
        assert!(
            regulator
                .refused_until("sesame-daemon-launcher", &work, START)
                .is_some()
        );
        assert_eq!(regulator.refused_until("user", &work, START), None);
        assert_eq!(
            regulator.refused_until("sesame-daemon-launcher", &home, START),
            None
        );
    }

    #[test]
    fn a_sweep_keeps_what_still_counts_or_refuses_and_forgets_the_rest() {
        let mut regulator = Regulator::in_memory();
        let (work, home) = (profile("work"), profile("home"));
        regulator.failed("user", &home, START);
        for _ in 0..MAX_FAILURES {
            regulator.failed("user", &work, START);
        }
        let later = START + millis(FIND_TIME) + 1;
        regulator.sweep(later);
        assert_eq!(regulator.len(), 1);
        assert!(regulator.refused_until("user", &work, later).is_some());
        regulator.sweep(START + millis(BAN_TIME));
        assert_eq!(regulator.len(), 0);
    }

    /// The operations directory of a layout under a new root.
    fn kept() -> (sesame_platform_unix::v1::test_seams::CustodyRoot, Layout) {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let layout = Layout::under(root.path());
        sesame_layout::v1::file::create_private_dir(&layout.operations_dir().unwrap()).unwrap();
        (root, layout)
    }

    #[test]
    fn a_daemon_that_starts_again_counts_on_from_the_table_it_kept() {
        let (_root, layout) = kept();
        let work = profile("work");
        let mut first = Regulator::open(&layout, START).unwrap();
        for _ in 1..MAX_FAILURES {
            first.failed("user", &work, START);
        }
        drop(first);
        let mut second = Regulator::open(&layout, START + 1).unwrap();
        let until = second.failed("user", &work, START + 1).unwrap();
        drop(second);
        let third = Regulator::open(&layout, START + 2).unwrap();
        assert_eq!(third.refused_until("user", &work, START + 2), Some(until));
        // And is not refused for good.
        let later = Regulator::open(&layout, until).unwrap();
        assert_eq!(later.len(), 0);
    }

    #[test]
    fn a_table_dated_after_the_present_refuses_no_one() {
        let (_root, layout) = kept();
        let work = profile("work");
        let ahead = START + 10 * millis(BAN_TIME);
        let mut first = Regulator::open(&layout, ahead).unwrap();
        for _ in 0..MAX_FAILURES {
            first.failed("user", &work, ahead);
        }
        first.failed("user", &profile("home"), ahead);
        drop(first);
        // The clock is set back.
        let second = Regulator::open(&layout, START).unwrap();
        assert_eq!(second.refused_until("user", &work, START), None);
        assert_eq!(second.len(), 0);
    }

    #[test]
    fn a_file_that_is_not_a_table_is_an_error_that_names_it() {
        let (_root, layout) = kept();
        Beside::at(&layout, FILE)
            .unwrap()
            .replace(b"not a table")
            .unwrap();
        let error = Regulator::open(&layout, START).err().unwrap();
        assert!(format!("{error:#}").contains(FILE), "{error:#}");
    }
}
