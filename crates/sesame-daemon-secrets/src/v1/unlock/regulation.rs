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

use crate::v1::persistence::RegulationFile;
use anyhow::Context;
use dcbor::bounded::decode::construction::in_place::CanonicalMap;
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, TryClone};
use sesame_types::v1::exact::driver::{Contract, Governance};
use sesame_types::v1::exact::identifier::Text;
use sesame_types::v1::exact::{self, DecodeError};
use sesame_types::v1::{PrivateCause, TrustProfileName, own_text};
use std::collections::TryReserveError;
use std::sync::Arc;
use std::time::Duration;

/// Failed attempts, within [`FIND_TIME`], that refuse the next.
pub(crate) const MAX_FAILURES: usize = 5;

/// The window failures are counted in.
pub(crate) const FIND_TIME: Duration = Duration::from_mins(2);

/// How long after its last failure a regulated requester is refused.
pub(crate) const BAN_TIME: Duration = Duration::from_mins(5);

/// Inclusive limit for both publication and restart.
impl Contract for Records {
    const BYTES: usize = 1024 * 1024;
}

/// Milliseconds since the Unix epoch.
pub(crate) type Moment = u64;

/// A failed sample permits neither a sweep nor an unlock attempt.
pub(crate) fn sample(clock: fn() -> anyhow::Result<Moment>) -> Option<Moment> {
    match clock() {
        Ok(moment) => Some(moment),
        Err(error) => {
            tracing::error!(
                class = "regulation-clock",
                errno = PrivateCause::errno(error.as_ref()),
                "unlock regulation clock unavailable"
            );
            None
        }
    }
}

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

/// The failures a record holds at most: the one that reaches the bound
/// starts a ban and is never kept beside them.
const SAMPLES: usize = MAX_FAILURES - 1;

/// One requester's failures against one profile. A live record's are in
/// order, at most [`SAMPLES`] of them, in storage reserved for all of them
/// ([`Record::reserved`]), so counting one more acquires nothing.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
struct Record {
    #[cbor(n = 0)]
    failures: Vec<Moment>,
    #[cbor(n = 1)]
    refused_until: Option<Moment>,
}

/// Why a table is not kept from a record that lends it.
#[derive(Debug)]
enum Unretained {
    /// Its samples are more than a record holds, or out of order.
    Invalid,
    Storage(TryReserveError),
}

impl From<TryReserveError> for Unretained {
    fn from(error: TryReserveError) -> Self {
        Self::Storage(error)
    }
}

impl Record {
    /// A live record of what this lent one holds, once its samples are what
    /// a record's are, with storage for every failure it can still count.
    fn admitted(&self) -> Result<Self, Unretained> {
        if self.failures.len() > SAMPLES || !self.failures.is_sorted() {
            return Err(Unretained::Invalid);
        }
        let mut record = Self::reserved()?;
        record.failures.extend_from_slice(&self.failures);
        record.refused_until = self.refused_until;
        Ok(record)
    }

    /// No failure yet, with storage for every one it can hold.
    fn reserved() -> Result<Self, TryReserveError> {
        let mut failures = Vec::new();
        failures.try_reserve_exact(SAMPLES)?;
        Ok(Self {
            failures,
            refused_until: None,
        })
    }

    /// Count a failure at `now`: until when it is refused, and whether it
    /// counted. A failure while refused does not.
    fn fail(&mut self, now: Moment) -> (Option<Moment>, bool) {
        if let Some(until) = self.refusal(now) {
            return (Some(until), false);
        }
        self.prune(now);
        if self.failures.len() < SAMPLES {
            self.failures.push(now);
        } else {
            self.failures.clear();
            self.refused_until = Some(now.saturating_add(millis(BAN_TIME)));
        }
        (self.refused_until, true)
    }

    fn refusal(&self, now: Moment) -> Option<Moment> {
        self.refused_until.filter(|until| {
            until
                .checked_sub(now)
                .is_some_and(|left| (1..=millis(BAN_TIME)).contains(&left))
        })
    }

    fn prune(&mut self, now: Moment) -> bool {
        let before = (self.failures.len(), self.refused_until);
        let counted = now.saturating_sub(millis(FIND_TIME))..=now;
        self.failures.retain(|time| counted.contains(time));
        self.refused_until = self.refusal(now);
        before != (self.failures.len(), self.refused_until)
    }
}

type Profiles = CanonicalMap<TrustProfileName, Record>;

/// The table, as it is kept and as its file holds it: by requester, in its
/// exact spelling, then by profile. The file is the table's one encoding,
/// so a repeated or misplaced key, another field, or anything after it is
/// no table.
#[derive(Default, CBORBoundedEncodable, CBORBoundedDecodable)]
struct Records(CanonicalMap<Text, Profiles>);

impl Records {
    /// A live table of what this lent one holds, every name and record in
    /// its own storage.
    fn admitted(&self) -> Result<Self, Unretained> {
        let mut records = Self::default();
        records.0.try_reserve(self.0.len())?;
        for (requester, stored) in self.0.iter() {
            let mut profiles = Profiles::default();
            profiles.try_reserve(stored.len())?;
            for (name, record) in stored.iter() {
                profiles.insert(name.try_clone()?, record.admitted()?)?;
            }
            records.0.insert(requester.try_clone()?, profiles)?;
        }
        Ok(records)
    }

    fn get(&self, requester: &str, profile: &TrustProfileName) -> Option<&Record> {
        self.0.get(requester)?.get(profile)
    }

    fn get_mut(&mut self, requester: &str, profile: &TrustProfileName) -> Option<&mut Record> {
        self.0.get_mut(requester)?.get_mut(profile)
    }

    async fn publication(&self, owner: &Governance) -> anyhow::Result<Vec<u8>> {
        let deadline = tokio::time::sleep(sesame_types::v1::FACTOR_REPLY_TIMEOUT);
        self.encoded(owner, deadline).await
    }

    async fn encoded(
        &self,
        owner: &Governance,
        deadline: impl Future<Output = ()>,
    ) -> anyhow::Result<Vec<u8>> {
        Ok(exact::encode_bounded_async(&owner.scope::<Self>(), self, deadline).await??)
    }
}

/// No table changes until the enrollment is confirmed under its lock.
/// Exclusive borrowing prevents another attempt from overtaking the snapshot.
pub(super) struct Clearance<'a> {
    regulator: &'a mut Regulator,
    replacement: Option<(Records, Vec<u8>)>,
}

impl<'a> Clearance<'a> {
    pub(super) fn publish(self) -> Result<(), &'a anyhow::Error> {
        if let Some((records, bytes)) = self.replacement {
            self.regulator.publish(Ok(bytes));
            if let Some(error) = &self.regulator.failure {
                return Err(error);
            }
            self.regulator.records = records;
        }
        Ok(())
    }
}

/// A failed check can publish its sample without allocating another key or slot.
/// A successful or cancelled check discards the reservation without adding a row.
pub(super) struct Attempt<'a> {
    regulator: &'a mut Regulator,
    requester: Text,
    profile: TrustProfileName,
    fresh: Profiles,
    record: Record,
    now: Moment,
}

impl exact::Payload for Records {
    type Storage = Vec<u8>;
}

/// The live table already contains the rejected attempt. Losing the encoder
/// before it returns leaves the writer unable to attest to the file's state.
struct Pending<'a> {
    failure: Option<&'a mut Option<anyhow::Error>>,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.failure.take() {
            *slot = Some(anyhow::anyhow!("unlock regulation publication interrupted"));
        }
    }
}

impl Pending<'_> {
    async fn encode(
        failure: &mut Option<anyhow::Error>,
        encoding: impl Future<Output = anyhow::Result<Vec<u8>>>,
    ) -> anyhow::Result<Vec<u8>> {
        let mut pending = Pending {
            failure: Some(failure),
        };
        let result = encoding.await;
        pending.failure = None;
        result
    }
}

/// The failed unlock attempts of each requester against each profile.
pub(crate) struct Regulator {
    owner: Arc<Governance>,
    records: Records,
    /// Where the table is kept; `None` keeps it in memory alone (tests).
    file: Option<RegulationFile>,
    // A failed replacement may have reached disk. Only reopen can decide.
    failure: Option<anyhow::Error>,
}

impl Regulator {
    /// The table kept under the writer lock, as it stands at `now`: what the
    /// file holds, less what no longer counts and what is dated after
    /// `now`.
    ///
    /// # Errors
    ///
    /// The file's refusal by custody, a failed read, and a file that is
    /// not a table: the daemon does not start counting from nothing
    /// without being told to (the error names the file to remove).
    pub(crate) fn open(
        owner: Arc<Governance>,
        file: RegulationFile,
        now: Moment,
    ) -> anyhow::Result<Self> {
        let scope = owner.scope::<Records>();
        let records = match file.read(scope.file_bytes())? {
            None => Records::default(),
            // The stored table is lent; what is kept is a copy of it, made
            // once every record in it holds what a record can.
            Some(bytes) => match scope.decode(&bytes, Records::admitted) {
                Ok(Ok(records)) => records,
                Ok(Err(Unretained::Storage(error))) => {
                    return Err(anyhow::Error::new(PrivateCause::from(error))
                        .context("unlock regulation storage unavailable"));
                }
                Ok(Err(Unretained::Invalid)) => return Err(not_a_table(DecodeError::Malformed)),
                Err(class) => return Err(not_a_table(class)),
            },
        };
        let mut regulator = Self {
            owner,
            records,
            file: Some(file),
            failure: None,
        };
        // Startup precedes the runtime and bus admission.
        if regulator.prune(now) {
            let bytes =
                exact::encode_bounded(&regulator.owner.scope::<Records>(), &regulator.records);
            regulator.publish(bytes.map_err(anyhow::Error::new));
        }
        if let Some(error) = regulator.failure.take() {
            return Err(error);
        }
        Ok(regulator)
    }

    /// Fill the empty table to exactly its bound with one failure at `now`
    /// by a requester whose name takes what the rest of the table leaves.
    #[cfg(test)]
    pub(crate) async fn fill_to_limit(&mut self, now: Moment) -> String {
        // Every name from 64 KiB on has a head of one length, so what the
        // table takes beside this one it takes beside the name sought.
        let work = crate::v1::test_support::profile("work");
        let measured = "a".repeat(1 << 16);
        let mut probe = Self::in_memory();
        probe.failed(&measured, &work, now).await.unwrap();
        let table = exact::encode_bounded(&probe.owner.scope::<Records>(), &probe.records).unwrap();
        let name = "a".repeat(Records::BYTES - (table.len() - measured.len()));
        self.failed(&name, &work, now).await.unwrap();
        name
    }

    #[cfg(test)]
    pub(crate) fn reopen(self, now: Moment) -> anyhow::Result<Self> {
        Self::open(
            self.owner,
            self.file.context("in-memory table cannot reopen")?,
            now,
        )
    }

    /// A table kept in memory alone.
    #[cfg(test)]
    pub(crate) fn in_memory() -> Self {
        Self {
            owner: Arc::new(Governance::start()),
            records: Records::default(),
            file: None,
            failure: None,
        }
    }

    pub(super) fn check_health(&self) -> Result<(), &anyhow::Error> {
        self.failure.as_ref().map_or(Ok(()), Err)
    }

    async fn keep(
        &mut self,
        encode: impl AsyncFnOnce(&Records, &Governance) -> anyhow::Result<Vec<u8>>,
    ) {
        if self.file.is_none() || self.failure.is_some() {
            return;
        }
        let bytes = Pending::encode(&mut self.failure, encode(&self.records, &self.owner)).await;
        self.publish(bytes);
    }

    fn publish(&mut self, bytes: anyhow::Result<Vec<u8>>) {
        if self.failure.is_some() {
            return;
        }
        let written = bytes.and_then(|bytes| match &self.file {
            Some(file) => file.replace(&bytes),
            None => Ok(()),
        });
        if let Err(error) = written {
            tracing::error!(
                audit = "unlock-regulated",
                class = "regulation-publication",
                errno = PrivateCause::errno(error.as_ref()),
                "unlock regulation publication failed; factors refused until reopen"
            );
            self.failure = Some(error);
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
            .get(requester, profile)
            .and_then(|record| record.refusal(now))
    }

    pub(super) fn prepare(
        &mut self,
        requester: &str,
        profile: &TrustProfileName,
        now: Moment,
    ) -> Result<Attempt<'_>, TryReserveError> {
        self.reserve(requester, profile, now, || 1)
    }

    fn reserve(
        &mut self,
        requester: &str,
        profile: &TrustProfileName,
        now: Moment,
        mut slots: impl FnMut() -> usize,
    ) -> Result<Attempt<'_>, TryReserveError> {
        // The live table grows only after every detached allocation succeeds.
        let owned_requester = Text::from(own_text(requester)?);
        let owned_profile = profile.try_clone()?;
        let record = Record::reserved()?;
        let mut fresh = Profiles::default();
        if let Some(profiles) = self.records.0.get_mut(requester) {
            if profiles.get(profile).is_none() {
                profiles.try_reserve(slots())?;
            }
        } else {
            fresh.try_reserve(slots())?;
            self.records.0.try_reserve(slots())?;
        }
        Ok(Attempt {
            regulator: self,
            requester: owned_requester,
            profile: owned_profile,
            fresh,
            record,
            now,
        })
    }

    #[cfg(test)]
    async fn failed(
        &mut self,
        requester: &str,
        profile: &TrustProfileName,
        now: Moment,
    ) -> Result<Option<Moment>, &anyhow::Error> {
        self.prepare(requester, profile, now)
            .unwrap()
            .rejected()
            .await
    }
}

impl<'a> Attempt<'a> {
    /// Only a rejected key consumes the reserved attempt.
    pub(super) async fn rejected(self) -> Result<Option<Moment>, &'a anyhow::Error> {
        self.reject_with(Records::publication).await
    }

    async fn reject_with(
        self,
        encode: impl AsyncFnOnce(&Records, &Governance) -> anyhow::Result<Vec<u8>>,
    ) -> Result<Option<Moment>, &'a anyhow::Error> {
        let Self {
            regulator,
            requester,
            profile,
            mut fresh,
            mut record,
            now,
        } = self;
        if regulator.failure.is_some() {
            return regulator.check_health().map(|()| None);
        }
        let counted = regulator
            .records
            .get_mut(requester.as_str(), &profile)
            .map(|kept| kept.fail(now));
        let (refused, changed) = if let Some(counted) = counted {
            counted
        } else {
            let counted = record.fail(now);
            // Each slot was reserved before the key was verified.
            let kept = if let Some(profiles) = regulator.records.0.get_mut(requester.as_str()) {
                profiles.insert(profile, record).map(drop)
            } else {
                fresh
                    .insert(profile, record)
                    .and_then(|_| regulator.records.0.insert(requester, fresh))
                    .map(drop)
            };
            if let Err(error) = kept {
                regulator.failure = Some(error.into());
                return regulator.check_health().map(|()| None);
            }
            counted
        };
        if !changed {
            return Ok(refused);
        }
        regulator.keep(encode).await;
        regulator.check_health().map(|()| refused)
    }
}

impl Regulator {
    /// Prepare a replacement that forgets only this requester's failures
    /// for this profile. Dropping it leaves the live table untouched.
    pub(super) async fn clearance(
        &mut self,
        requester: &str,
        profile: &TrustProfileName,
        deadline: impl Future<Output = ()>,
    ) -> anyhow::Result<Clearance<'_>> {
        self.check_health()
            .map_err(|_| anyhow::anyhow!("unlock regulation unavailable"))?;
        let replacement = if self.records.get(requester, profile).is_some() {
            let mut records = self.records.admitted().map_err(|refused| match refused {
                Unretained::Storage(error) => anyhow::Error::new(error),
                Unretained::Invalid => anyhow::anyhow!("live regulation record is invalid"),
            })?;
            let profiles = records
                .0
                .get_mut(requester)
                .context("missing regulation requester")?;
            profiles
                .remove(profile)
                .context("missing regulation profile")?;
            if profiles.is_empty() {
                records.0.remove(requester);
            }
            let bytes = records.encoded(&self.owner, deadline).await?;
            Some((records, bytes))
        } else {
            None
        };
        Ok(Clearance {
            regulator: self,
            replacement,
        })
    }

    /// Forget every record that neither counts a failure within
    /// [`FIND_TIME`] of `now` nor refuses at `now`.
    pub(crate) async fn sweep(&mut self, now: Moment) {
        if self.failure.is_none() && self.prune(now) {
            self.keep(Records::publication).await;
        }
    }

    fn prune(&mut self, now: Moment) -> bool {
        let mut changed = false;
        self.records.0.retain(|_, profiles| {
            profiles.retain(|_, record| {
                changed |= record.prune(now);
                let live = record.refused_until.is_some() || !record.failures.is_empty();
                changed |= !live;
                live
            });
            changed |= profiles.is_empty();
            !profiles.is_empty()
        });
        changed
    }

    /// How many records the table holds.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.records
            .0
            .iter()
            .map(|(_, profiles)| profiles.len())
            .sum()
    }
}

/// The refusal of a file that is no table, logged once with its class: all
/// that is said of its contents.
fn not_a_table(class: DecodeError) -> anyhow::Error {
    tracing::error!(?class, "unlock regulation decoding failed");
    let cause = anyhow::Error::new(PrivateCause::new(class));
    if class == DecodeError::LocalResource {
        return cause.context("unlock regulation storage unavailable");
    }
    cause.context(format!(
        "{} in the operations directory is not a table of unlock attempts; remove it to count \
         from nothing",
        RegulationFile::NAME
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::test_support::profile;

    const START: Moment = 1_800_000_000_000;

    fn encoded(regulator: &Regulator) -> Vec<u8> {
        exact::encode_bounded(&regulator.owner.scope::<Records>(), &regulator.records).unwrap()
    }

    /// `{h'user': {"work": record}}`.
    fn user_at_work(record: &[u8]) -> Vec<u8> {
        [&b"\xa1\x44user\xa1\x64work"[..], record].concat()
    }

    #[test]
    fn repeated_milliseconds_count_separately_and_the_threshold_is_never_a_sample() {
        let owner = Governance::start();
        let scope = owner.scope::<Records>();
        // `{0: [1, 1, 2, 2]}`: no refusal is stated by its absence.
        let stored = user_at_work(b"\xa1\x00\x84\x01\x01\x02\x02");
        let records = scope.decode(&stored, Records::admitted).unwrap().unwrap();
        assert_eq!(exact::encode_bounded(&scope, &records).unwrap(), stored);
        // Five samples, and four out of order: a table no regulator keeps.
        for invalid in [
            &b"\xa1\x00\x85\x01\x01\x02\x02\x02"[..],
            b"\xa1\x00\x84\x01\x01\x02\x01",
        ] {
            assert!(matches!(
                scope.decode(&user_at_work(invalid), Records::admitted),
                Ok(Err(Unretained::Invalid))
            ));
        }
        // A time before the epoch, and a refusal that is stated as nothing.
        for invalid in [&b"\xa1\x00\x81\x20"[..], b"\xa2\x00\x80\x01\xf6"] {
            assert!(matches!(
                scope.decode(&user_at_work(invalid), |_: &Records| ()),
                Err(DecodeError::Malformed)
            ));
        }
    }

    #[test]
    fn restart_retains_independent_keys_and_only_complete_tables() {
        // `{h'a': {"home": {0: [], 1: 9}}, h'z': {"work": {0: [1, 2]}}}`.
        let stored = b"\xa2\x41a\xa1\x64home\xa2\x00\x80\x01\x09\
                       \x41z\xa1\x64work\xa1\x00\x82\x01\x02";
        let owner = Governance::start();
        let scope = owner.scope::<Records>();
        let records = scope
            .decode(stored, |table: &Records| {
                let records = table.admitted().unwrap();
                for ((name, profiles), (other, kept)) in table.0.iter().zip(records.0.iter()) {
                    assert_eq!(name, other);
                    assert_ne!(name.as_str().as_ptr(), other.as_str().as_ptr());
                    let (before, _) = profiles.iter().next().unwrap();
                    let (after, record) = kept.iter().next().unwrap();
                    assert_ne!(before.as_ptr(), after.as_ptr());
                    // Room for every failure it can count.
                    assert!(record.failures.capacity() >= SAMPLES);
                }
                records
            })
            .unwrap();
        assert_eq!(exact::encode_bounded(&scope, &records).unwrap(), stored);
    }

    #[tokio::test]
    async fn reservation_failure_and_cancellation_leave_no_attempt() {
        let mut regulator = Regulator::in_memory();
        let work = profile("work");
        for stop in 1..=2 {
            let mut calls = 0;
            let result = regulator.reserve("user", &work, START, || {
                calls += 1;
                if calls == stop { usize::MAX } else { 1 }
            });
            assert!(result.is_err());
            assert_eq!(regulator.records.0.capacity(), 0);
        }
        regulator.failed("user", &work, START).await.unwrap();
        let before = encoded(&regulator);
        for (name, slots) in [("other", 2), ("user", 1)] {
            let home = profile("home");
            for stop in 1..=slots {
                let mut calls = 0;
                let result = regulator.reserve(name, &home, START, || {
                    calls += 1;
                    if calls == stop { usize::MAX } else { 1 }
                });
                assert!(result.is_err());
                assert_eq!(calls, stop);
            }
            drop(regulator.prepare(name, &home, START).unwrap());
            assert_eq!(encoded(&regulator), before);
        }
        regulator
            .failed("user", &profile("home"), START)
            .await
            .unwrap();
        assert_eq!(regulator.len(), 2);
    }

    #[tokio::test]
    async fn the_failure_that_reaches_the_bound_refuses_until_the_ban_time_after_it() {
        let mut regulator = Regulator::in_memory();
        let work = profile("work");
        for attempt in 1..MAX_FAILURES {
            assert_eq!(
                regulator.failed("user", &work, START).await.unwrap(),
                None,
                "failure {attempt}"
            );
            assert_eq!(regulator.refused_until("user", &work, START), None);
        }
        let until = regulator
            .failed("user", &work, START)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(until, START + millis(BAN_TIME));
        assert_eq!(regulator.refused_until("user", &work, START), Some(until));
        assert_eq!(
            regulator.refused_until("user", &work, until - 1),
            Some(until)
        );
        assert_eq!(regulator.refused_until("user", &work, until), None);
    }

    #[tokio::test]
    async fn failures_outside_the_window_are_not_counted() {
        let mut regulator = Regulator::in_memory();
        let work = profile("work");
        for _ in 1..MAX_FAILURES {
            regulator.failed("user", &work, START).await.unwrap();
        }
        let later = START + millis(FIND_TIME) + 1;
        assert_eq!(regulator.failed("user", &work, later).await.unwrap(), None);
        assert_eq!(regulator.refused_until("user", &work, later), None);
    }

    #[tokio::test]
    async fn a_success_forgets_the_failures_before_it() {
        let mut regulator = Regulator::in_memory();
        let work = profile("work");
        for _ in 1..MAX_FAILURES {
            regulator.failed("user", &work, START).await.unwrap();
        }
        regulator
            .clearance("user", &work, std::future::pending())
            .await
            .unwrap()
            .publish()
            .unwrap();
        assert_eq!(regulator.len(), 0);
        assert_eq!(regulator.failed("user", &work, START).await.unwrap(), None);
    }

    #[tokio::test]
    async fn one_requesters_failures_refuse_no_other_requester_and_no_other_profile() {
        let mut regulator = Regulator::in_memory();
        let (work, home) = (profile("work"), profile("home"));
        for _ in 0..MAX_FAILURES {
            regulator
                .failed("sesame-daemon-launcher", &work, START)
                .await
                .unwrap();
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

    #[tokio::test]
    async fn a_sweep_keeps_what_still_counts_or_refuses_and_forgets_the_rest() {
        let mut regulator = Regulator::in_memory();
        let (work, home) = (profile("work"), profile("home"));
        regulator.failed("user", &home, START).await.unwrap();
        for _ in 0..MAX_FAILURES {
            regulator.failed("user", &work, START).await.unwrap();
        }
        let later = START + millis(FIND_TIME) + 1;
        regulator.sweep(later).await;
        assert_eq!(regulator.len(), 1);
        assert!(regulator.refused_until("user", &work, later).is_some());
        regulator.sweep(START + millis(BAN_TIME)).await;
        assert_eq!(regulator.len(), 0);
    }

    /// The operations directory of a layout under a new root.
    fn kept() -> (
        sesame_platform_unix::v1::test_seams::CustodyRoot,
        RegulationFile,
    ) {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let layout = sesame_layout::v1::Layout::under(root.path());
        layout.bootstrap().unwrap();
        let (_, file) =
            crate::v1::persistence::open(&Arc::new(Governance::start()), &layout).unwrap();
        (root, file)
    }

    #[tokio::test]
    async fn cancellation_while_encoding_closes_admission_until_reopen() {
        use std::task::{Context, Waker};

        let (_root, file) = kept();
        let mut regulator = Regulator::open(Arc::new(Governance::start()), file, START).unwrap();
        let work = profile("work");
        regulator.failed("user", &work, START).await.unwrap();
        {
            let mut interrupted = std::pin::pin!(
                regulator
                    .prepare("user", &work, START + 1)
                    .unwrap()
                    .reject_with(async |_, _| std::future::pending().await)
            );
            let mut context = Context::from_waker(Waker::noop());
            assert!(interrupted.as_mut().poll(&mut context).is_pending());
        }
        assert!(regulator.check_health().is_err());
        assert_eq!(
            regulator.records.get("user", &work).unwrap().failures,
            [START, START + 1]
        );
        regulator.publish(Ok(vec![0xa0]));
        assert!(regulator.check_health().is_err());
        assert!(regulator.failed("user", &work, START).await.is_err());
        regulator.sweep(START + millis(FIND_TIME) + 1).await;
        let reopened = regulator.reopen(START).unwrap();
        assert!(reopened.check_health().is_ok());
        assert_eq!(
            reopened.records.get("user", &work).unwrap().failures,
            [START]
        );
    }

    #[tokio::test]
    async fn abandoned_or_expired_clearance_keeps_the_attempt_on_disk_and_in_memory() {
        let (_root, file) = kept();
        let owner = Arc::new(Governance::start());
        let mut regulator = Regulator::open(Arc::clone(&owner), file, START).unwrap();
        let work = profile("work");
        regulator.failed("user", &work, START).await.unwrap();
        let before = stored_table(&regulator);
        {
            let _unused = regulator
                .clearance("user", &work, std::future::pending())
                .await
                .unwrap();
        }
        assert_eq!(regulator.len(), 1);
        assert_eq!(stored_table(&regulator), before);
        assert!(
            regulator
                .clearance("user", &work, std::future::ready(()))
                .await
                .is_err()
        );
        assert_eq!(regulator.len(), 1);
        assert_eq!(stored_table(&regulator), before);
        assert_eq!(owner.active(), 0);
        let mut reopened = regulator.reopen(START).unwrap();
        reopened
            .clearance("user", &work, std::future::pending())
            .await
            .unwrap()
            .publish()
            .unwrap();
        assert_eq!(stored_table(&reopened), [0xa0]);
        assert_eq!(reopened.reopen(START).unwrap().len(), 0);
    }

    #[tokio::test]
    async fn a_daemon_that_starts_again_counts_on_from_the_table_it_kept() {
        let (_root, file) = kept();
        let work = profile("work");
        let mut first = Regulator::open(Arc::new(Governance::start()), file, START).unwrap();
        for _ in 1..MAX_FAILURES {
            first.failed("user", &work, START).await.unwrap();
        }
        let mut second = first.reopen(START + 1).unwrap();
        let until = second
            .failed("user", &work, START + 1)
            .await
            .unwrap()
            .unwrap();
        let third = second.reopen(START + 2).unwrap();
        assert_eq!(third.refused_until("user", &work, START + 2), Some(until));
        // And is not refused for good.
        let later = third.reopen(until).unwrap();
        assert_eq!(later.len(), 0);
    }

    #[tokio::test]
    async fn a_table_dated_after_the_present_refuses_no_one() {
        let (_root, file) = kept();
        let work = profile("work");
        let ahead = START + 10 * millis(BAN_TIME);
        let mut first = Regulator::open(Arc::new(Governance::start()), file, ahead).unwrap();
        for _ in 0..MAX_FAILURES {
            first.failed("user", &work, ahead).await.unwrap();
        }
        first.failed("user", &profile("home"), ahead).await.unwrap();
        // The clock is set back.
        let second = first.reopen(START).unwrap();
        assert_eq!(second.refused_until("user", &work, START), None);
        assert_eq!(second.len(), 0);
    }

    #[test]
    fn ambiguous_or_invalid_records_never_reset_regulation() {
        for input in [
            // A requester, a profile and a field stated twice.
            &b"\xa2\x44user\xa1\x64work\xa1\x00\x81\x01\x44user\xa0"[..],
            b"\xa1\x44user\xa2\x64work\xa1\x00\x81\x01\x64work\xa1\x00\x81\x02",
            b"\xa1\x44user\xa1\x64work\xa2\x00\x80\x00\x81\x01",
            // Requesters out of the table's order.
            b"\xa2\x42zz\xa0\x41a\xa0",
            // Samples out of order, and one more than a record holds.
            b"\xa1\x44user\xa1\x64work\xa1\x00\x82\x02\x01",
            b"\xa1\x44user\xa1\x64work\xa1\x00\x85\x01\x02\x03\x04\x05",
            // Another field, and a profile that is no name.
            b"\xa1\x44user\xa1\x64work\xa2\x00\x81\x01\x02\x6eprivate_marker",
            b"\xa1\x44user\xa1\x6f-private_marker\xa1\x00\x81\x01",
            // Two tables, a table cut short, and the earlier text form.
            b"\xa0\xa0",
            b"\xa1\x44user",
            br#"{"user":{"work":{"failures":[1]}}}"#,
        ] {
            let (root, file) = kept();
            let path = sesame_layout::v1::Layout::under(root.path())
                .operations_dir()
                .unwrap()
                .join(RegulationFile::NAME);
            file.replace(input).unwrap();
            let (result, log) = sesame_logging::v1::capture_log(tracing::Level::ERROR, || {
                Regulator::open(Arc::new(Governance::start()), file, START)
            });
            let error = result.err().unwrap();
            assert_eq!(log.matches("unlock regulation decoding failed").count(), 1);
            assert!(log.contains("class="), "{log}");
            assert!(!log.contains("private_marker"));
            assert!(PrivateCause::decode_class(error.as_ref()).is_some());
            assert!(!format!("{error:#} {error:?}").contains("private_marker"));
            assert_eq!(std::fs::read(path).unwrap(), input);
        }
    }

    fn stored_table(table: &Regulator) -> Vec<u8> {
        table
            .file
            .as_ref()
            .unwrap()
            .read(table.owner.scope::<Records>().file_bytes())
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn the_write_limit_includes_the_complete_table() {
        let (_root, file) = kept();
        let mut regulator = Regulator::open(Arc::new(Governance::start()), file, START).unwrap();
        let work = profile("work");
        let name = regulator.fill_to_limit(1).await;
        let stored = stored_table(&regulator);
        assert_eq!(stored.len(), Records::BYTES);
        let failure = regulator.failed(&name, &work, 2).await.unwrap_err();
        assert!(matches!(
            failure.downcast_ref::<exact::EncodeError>(),
            Some(exact::EncodeError::TooLarge)
        ));
        assert!(regulator.check_health().is_err());
        assert!(regulator.failed("user", &work, 3).await.is_err());
        assert!(
            regulator
                .clearance(&name, &work, std::future::pending())
                .await
                .is_err()
        );
        regulator.sweep(START).await;
        regulator.publish(Ok(vec![0xa0]));
        assert!(matches!(
            regulator
                .check_health()
                .unwrap_err()
                .downcast_ref::<exact::EncodeError>(),
            Some(exact::EncodeError::TooLarge)
        ));
        assert_eq!(stored_table(&regulator), stored);
        let reopened = regulator.reopen(2).unwrap();
        assert_eq!(reopened.records.get(&name, &work).unwrap().failures, [1]);
    }

    #[tokio::test]
    async fn a_clock_correction_prunes_individual_failures_durably() {
        let (_root, file) = kept();
        let work = profile("work");
        let mut regulator = Regulator::open(Arc::new(Governance::start()), file, START).unwrap();
        for moment in [START, START + 1, START + 2] {
            regulator.failed("user", &work, moment).await.unwrap();
        }
        let corrected = regulator.reopen(START + 1).unwrap();
        let mut reopened = corrected.reopen(START + 2).unwrap();
        assert_eq!(
            reopened.records.get("user", &work).unwrap().failures,
            [START, START + 1]
        );
        reopened.sweep(START + millis(FIND_TIME) + 1).await;
        assert_eq!(
            reopened.records.get("user", &work).unwrap().failures,
            [START + 1]
        );
    }

    #[test]
    fn a_file_that_is_not_a_table_is_an_error_that_names_it() {
        let (_root, file) = kept();
        file.replace(b"not a table").unwrap();
        let error = Regulator::open(Arc::new(Governance::start()), file, START)
            .err()
            .unwrap();
        assert!(
            format!("{error:#}").contains(RegulationFile::NAME),
            "{error:#}"
        );
    }
}
