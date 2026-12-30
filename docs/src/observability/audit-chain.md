# Audit Chain

Open Sesame keeps a signed, hash-linked audit log. Each record names the history before it, each
committed record has a signed checkpoint, and a custodian that is not the log's writer retains the
latest checkpoint. A history that was changed, shortened or replaced does not reach the checkpoint
its custodian retains.

The log is `sesame_profile::v1::audit`. The profile daemon is its one writer; `sesame audit` reads
and verifies it.

## Records

`~/.config/pds/audit.log` is binary: one record after another, nothing between them. A record is

1. eight bytes, one little-endian word: the low 56 bits are the payload's length, never zero, and
   the top byte is the count of zero bytes after the payload;
2. the payload, at most 64 KiB;
3. zero bytes to the next multiple of eight.

A record whose header states more than the file holds is an incomplete record; any other departure
is an invalid one. `sesame audit tail` prints records as JSON; the file is not text.

The payload is one deterministic CBOR map with integer keys, closed: an unknown key is refused.

| Key | Field | Type | Description |
| --- | -------------- | ------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| 0 | `sequence` | unsigned integer | Position in the history, from 1. |
| 1 | `timestamp_ms` | unsigned integer | Wall clock, milliseconds since the Unix epoch. |
| 2 | `action` | `AuditAction` | What happened (below): `[number, {fields}]`. |
| 3 | `prev_hash` | 32-byte byte string | Digest of the history before this record: the origin's digest for the first record, the previous record's link digest after it. |
| 4 | `agent_id` | 16-byte byte string | The agent that caused it; the key is absent when there is none. |
| 5 | schema | unsigned integer | 3. A record that states another schema, or none, is refused. |

A record's link digest covers the domain string `sesame.audit.entry.v2`, the origin's digest, the
previous digest, the sequence, the payload's length and the exact stored payload
(`log_frame::Link::AuditV2`). The header and the padding are not covered. A second encoding of the
same values is a different payload and does not reach the checkpoint signed over the first. The
digest is under the history's algorithm, `[crypto] audit_hash`: BLAKE3 by default, or SHA-256. A
history is verified only under the algorithm its origin states.

## Origin, Checkpoints, Custody

| Record | Signed by | States |
| ------------------------------ | ------------- | -------------------------------------------------------------------------------- |
| Genesis (`audit.genesis`) | The writer | The schema, the hash algorithm, the log's id, the installation's id, the writer's public key, and the digest of an earlier history's checkpoint journal where there is one ([below](#an-earlier-history)) |
| Checkpoint | The writer | The origin's digest, a sequence, the history's digest at that sequence |
| Acknowledgement | The custodian | That it durably retains exactly that checkpoint |

The writer's key and the custodian's key are different keys; a custodian under the writer's own key
is refused.

A record is committed in this order (`AuthenticatedAuditWriter::append`):

1. The whole record is written and synchronized to disk.
2. The custodian is asked to commit the record's checkpoint over the one it retains. It commits only
   an exact successor.
3. The custodian's acknowledgement is verified against its key.
4. The writer's head advances.

A failure after step 1 stops the writer: it accepts no further record until the log is recovered.
The profile daemon ends when a record is not committed.

## Who Holds the Checkpoints

`sesame init` records the custodian in `audit.installation`, and that custodian is the one the
log is opened with from then on. A recorded custodian that is not reached is an error; no other is
used in its place.

| Holder | Where the checkpoints are | Chosen when |
| --------- | ---------------------------------------------------------------------------------------- | ------------------------------- |
| `helper` | The storage helper's state, root's, under a key the account never holds | The storage helper is installed |
| `account` | `audit.checkpoints` and `audit.custody.seed` in `~/.config/pds`, the account's own | No storage helper is installed |

The helper keeps each history under the uid its connection is admitted as,
`<state>/audit/<uid>/<installation>`. A request reaches only the histories of its own uid: another
account that names the same installation is answered that none is enrolled. One account holds at
most 256 histories; a further installation is refused and nothing is written for it. The helper asks
the platform's authority for the audit enrollment right on every enrollment. On Linux the package
ships that polkit action granted, and a host's own rule restricts it
([Nix packaging](../packaging/nix.md)).

On a host whose system journal keeps persistent storage (`/var/log/journal`), every acknowledged
checkpoint is also sent to journald as an entry (`MESSAGE_ID=6f1c2c0a8d7e4b5fa3b1e9d2c4a6f8b0`,
`SYSLOG_IDENTIFIER=sesame-audit`, fields `SESAME_AUDIT_LOG`, `SESAME_AUDIT_INSTALLATION`,
`SESAME_AUDIT_SEQUENCE`, `SESAME_AUDIT_CHECKPOINT`). `SESAME_AUDIT_CHECKPOINT` is the signed
checkpoint's bytes in lowercase hexadecimal, because journald exports a field that is not printable
text as an array of numbers. This is the witness:

- journald stamps `_UID` from the sender's kernel credentials and refuses a sender's own
  underscore-prefixed fields, so an entry read back under `_UID=<uid>` was sent by a process of that
  user.
- journald writes the entry to a journal file that root owns. The user reads it and cannot write it.
- journald does not answer the sender and drops entries past its rate limit. A commit never waits on
  the witness, and the witness can trail the log.

What each combination leaves undetected:

| Holder | Witness | Not detected |
| --------- | ------- | -------------------------------------------------------------------------------------------- |
| `helper` | either | Nothing by whoever can write the account's files: the retained checkpoint is root's |
| `account` | journal | A rewrite of records the journal has not witnessed, by whoever can write the account's files |
| `account` | none | A rewrite of the history by whoever can write the account's files |

Any change to a record changes every later digest, so a rewrite anywhere before a witnessed
checkpoint is detected while that checkpoint is still in the journal. The journal's own retention
bounds how far back the witness reaches.

### The Floor

`[global.audit] custody` states what is accepted:

| Value | Accepts |
| ------------------ | ------------------------------------------------------------------------------- |
| `prefer` (default) | Any holder. An account that keeps its own checkpoints is reported as a warning. |
| `witnessed` | The helper, or the account with a journal witness. |
| `require` | The helper only. |

The configuration holds the strictest value any layer sets. Below the floor, `sesame init` refuses
at its audit step, before it makes a key or a genesis, and the profile daemon does not open the log;
both name the file that set the floor and what meets it. `sesame status --doctor audit` reports the
holder, the witness and the floor:

```text
AUDIT
  ⚠ audit.custody                    holder=account witness=journal floor=prefer
```

`sesame audit adopt-helper` hands an account's checkpoints to the storage helper once it is
installed: the helper enrolls the history under the audit enrollment right, every checkpoint the
account holds is committed to it in order, the trust is recorded as the helper's, and the account's
custody files are removed. The profile daemon is stopped first.

## Verification: sesame audit verify

```text
$ sesame audit verify
OK: 1247 entries verified against the retained checkpoint. The account holds the audit checkpoints. The system journal witnesses each.
OK: the system journal witnessed 1248 checkpoints up to sequence 1247; 0 later records are not witnessed.
WARN: A process of the account rewrites the audit records the system journal has not yet witnessed, undetected.
```

It holds the log to four things:

1. The recorded trust and the genesis it names.
2. The checkpoint the recorded custodian retains: the log is replayed from the origin and must reach
   exactly that sequence and digest. A record that breaks the history is reported with its position
   and what differs (the sequence it states, or the predecessor it names beside the history's).
3. The journal's witness, where the host has one: the entries are read back with `journalctl`. A
   checkpoint witnessed past the retained one means the history was rolled back. A witnessed
   checkpoint that differs from the one the history holds at that sequence means it was rewritten.
   Either is an error. Entries under the witness's identifier that are not this writer's checkpoints
   of this log are counted and set aside.
4. The [earlier history](#an-earlier-history) the genesis names, where it names one.

The account's checkpoint journal is read without its custodian's lock, so verification runs while
the profile daemon does. The journal's witness is read first and the custody after it: the writer
commits a checkpoint to custody before it sends it to the journal, so custody read second holds
every checkpoint the journal showed, and a record committed during the verification is not read as a
rollback.

## Startup and Recovery

The profile daemon opens the log once `installation.toml` exists:

1. The trust and the signing seed are read, never made. A missing one is an error naming
   `sesame init`.
2. The recorded custodian is opened and held to the trust's key, then to the floor.
3. The log is replayed against the retained checkpoint. Committed history that is missing,
   incomplete or does not link is an error, and the log is left as it is.
4. Bytes past the retained checkpoint are a record whose commit did not finish, by the checkpoint's
   word:
   - Under the helper, whose checkpoint is held apart from the log, the whole log is first copied to
     a recovery archive beside it and the bytes are then removed.
   - Under the account's own custody the daemon removes nothing and does not start: a checkpoint
     journal moved back would make committed records read as such a tail. `sesame audit recover`,
     with the daemon stopped, holds the history to the journal's witness and then recovers the log
     the same way. It refuses a history the witness contradicts.

## AuditAction Variants

`AuditAction` (`sesame_profile::v1`), a closed set numbered 0 to 25 in the order below. On the wire
a variant is its number and a map of its fields by their own numbers, in the order listed.

| Variant | Fields | Description |
| ------------------------------ | -------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `ProfileTransitionExecuted` | `execution` | A profile transition was executed; the record a receipt is recovered from. |
| `ProfileTransition` | `record` | A profile transition's record (`TransitionRecord`). |
| `ProfileActivated` | `target`, `duration_ms` | A trust profile was activated. |
| `ProfileDeactivated` | `target`, `duration_ms` | A trust profile was deactivated. |
| `ProfileActivationFailed` | `target`, `reason` | An activation failed. |
| `ProfileDeactivationFailed` | `target`, `reason` | A deactivation failed or was not confirmed. |
| `DefaultProfileChanged` | `previous`, `current` | The default profile for new launches changed. |
| `IsolationViolationAttempt` | `from_profile`, `resource` | A cross-profile resource access was blocked. |
| `SecretAccessed` | `profile_id`, `secret_ref` | A secret was read from a vault. |
| `KeyRotationStarted` | `principal`, `generation` | IPC key rotation began. |
| `KeyRotationCompleted` | `principal`, `generation` | Key rotation completed. |
| `KeyRevoked` | `daemon`, `reason`, `generation` | A daemon's key was revoked. |
| `SecretOperationAudited` | `action`, `profile`, `key`, `requester`, `requester_principal`, `outcome` | A secret operation was performed or denied. |
| `BusSendRefused` | `sender`, `sender_principal`, `refused`, `asked_of` | The bus refused what an end sent because that end may not send it. |
| `AgentConnected` | `agent_id`, `agent_type` | An agent connected. |
| `AgentDisconnected` | `agent_id`, `reason` | An agent disconnected. |
| `InstallationCreated` | `id`, `org`, `machine_binding_present` | An installation was created. |
| `AuthorizationRequired` | `request_id`, `operation` | An operation requires authorization. |
| `AuthorizationGranted` | `request_id`, `delegator`, `scope` | Authorization was granted. |
| `AuthorizationDenied` | `request_id`, `reason` | Authorization was denied. |
| `AuthorizationTimeout` | `request_id` | An authorization request timed out. |
| `DelegationRevoked` | `delegation_id`, `revoker`, `reason` | A delegation was revoked. |
| `HeartbeatRenewed` | `delegation_id`, `renewal_source` | A delegation heartbeat was renewed. |
| `FederationSessionEstablished` | `session_id`, `remote_installation` | A federation session was established. |
| `FederationSessionTerminated` | `session_id`, `reason` | A federation session ended. |
| `PostureEvaluated` | `composite` | A device posture evaluation produced a score, in thousandths. |

## sesame audit tail

```bash
sesame audit tail -n 10
sesame audit tail --follow
```

Without `--follow`, the last N records are pretty-printed. With `--follow`, new records are printed
as the file grows, until `Ctrl-C`. The command keeps the checked file open and resumes after the
last complete record. It stops on replacement, truncation past that position, invalid framing or an
invalid complete entry. Display does not establish commitment. Use `sesame audit verify` to check
the committed prefix against custody.

## Files

All in `~/.config/pds`, the user's alone (`0700` directory, `0600` files), read and written through
custody:

| File | Content |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `audit.log` | The records, framed as above. |
| `audit.installation` | The trust, one CBOR record: the log's id, the installation's id, the custodian (`helper` or `account`) and its public key. |
| `audit.genesis` | The signed origin, one CBOR record. |
| `audit.seed` | The writer's signing seed, 32 bytes. |
| `audit.checkpoints` | The checkpoint journal of a custody the account keeps, framed as the records are. Absent under the helper. |
| `audit.custody.seed` | The signing seed of a custody the account keeps, 32 bytes. Absent under the helper. |

None of these is text.

### An Earlier History

Files named `audit.jsonl`, `audit.installation.json`, `audit.genesis.json` or
`audit.checkpoints.jsonl`, and the storage helper's `checkpoints.jsonl`, are a history in schema 2.
This release does not decode, change or remove them. `sesame init` begins a new history that names
the earlier one: its signed genesis holds the digest of the exact bytes of the earlier checkpoint
journal, whose last checkpoint commits to every record of that history.

The journal is digested where it is kept:

- **By the account**, `audit.checkpoints.jsonl` in the directory above.
- **By the storage helper**, in its own state. The helper gives `sesame init` the digest, and refuses
  to enroll a genesis that does not name the journal it holds. The custody key stays the same.

`sesame init` stops, and signs nothing, when:

- the earlier release still records. Stop its services first;
- files of an earlier history are here and its checkpoints are not, because the storage helper that
  kept them is not installed or no longer holds them;
- both the account and the helper hold a checkpoint journal, because a handover did not finish.
  Finish it with the earlier release's `sesame audit adopt-helper`;
- a genesis was already signed and the earlier journal has changed since.

Verify the earlier history with the release that wrote it, before upgrading. This release proves
only that the journal is the one the new history names. `sesame audit verify` checks that each time.
A journal that changed is an error. One that was archived elsewhere is a warning that prints the
digest, which is the file's plain BLAKE3 or SHA-256:

```bash
b3sum audit.checkpoints.jsonl
```

An account that keeps its own checkpoints can remove its earlier files before `sesame init`, and
nothing detects it. The helper's cannot be left out.

The profile daemon's agent id is `uuid::Uuid::new_v5(&install_ns, "agent:human:uid{uid}")`, from the
installation namespace and the process's Unix UID.

## Retention and Rotation

Open Sesame does not rotate or prune the log; it grows without bound. The custodian retains the
whole history's head, so a log that was rotated, truncated or removed no longer reaches the retained
checkpoint: verification fails and the profile daemon does not open it.
