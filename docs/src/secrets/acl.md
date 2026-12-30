# Access Control

The secrets daemon enforces per-principal per-key access control over secret operations. The
access rule is a pure function over the applied configuration with no I/O or mutable state.
Rate limiting bounds secret enumeration, and regulation bounds failed unlock attempts.

## Who a Requester Is

A requester is the principal the bus admitted its session under: a daemon's name
(`sesame-daemon-launcher`), or `user` for the user's own tools (the `sesame` CLI). The bus
admits a session only under a key it issued, so every request has a named requester; nothing a
request states names it. The secrets daemon reads the name the hub states for the asker and
the id of the asker's key.

The hub carries a secret read from the user and from the launcher, and a secret write, delete
or listing from the user alone. `check_secret_requester()` in
`crates/sesame-daemon-secrets/src/v1/acl.rs` logs an anomaly if any other principal's secret
request arrives.

## Per-Principal Per-Key Access

Access control is `check_access()` in `crates/sesame-daemon-secrets/src/v1/acl.rs`, over a
`Request` that is one key (get, set, delete) or the key names (list).

### Configuration

Rules are under `[profiles.<name>.secrets.access]`. Each entry maps a principal's name to the
secret keys that principal may use:

```toml
[profiles.work.secrets.access]
user = ["api-key", "db-password", "deploy-token"]
sesame-daemon-launcher = ["api-key", "db-password"]
```

Here the user's tools use three keys of the `work` profile and the launcher two. A profile's
map grants what it lists and nothing else: a principal the map does not name has no access to
that profile's secrets. **A profile with an access map therefore lists `user` for the CLI to
read or write its secrets.** A principal listed with an empty list has no access either.

### Evaluation Rules

The first matching rule decides:

| Condition | Result | Rationale |
| --- | --- | --- |
| No profile has an access map | **Allow** | There is no policy. |
| Profile not in the configuration, and another profile has an access map | **Deny** | A request cannot step around a policy by naming a profile the configuration does not have. |
| Profile has no access map | **Allow** | There is no policy for this profile. |
| Profile's map does not name the requester | **Deny** | A policy grants what it lists and nothing else. |
| Requester listed, key in its list | **Allow** | Explicit grant. |
| Requester listed, key not in its list | **Deny** | The list is exact. |
| Requester listed, listing asked, at least one key in its list | **Allow** | It may see the key names. |
| Requester listed with an empty list | **Deny** | No key, and not the key names. |

The rule is evaluated against the configuration this daemon has applied. While no accepted
configuration is applied (a rejected edit, a reload in progress), every secret operation is
denied with `PolicyUnavailable`; lock and the vault inventory stay available.

## Unlock Regulation

A factor whose key does not open its vault is a failed attempt by the requester that submitted
it against the profile it named. `Regulator`
(`crates/sesame-daemon-secrets/src/v1/unlock/regulation.rs`) refuses a requester further
attempts on a profile after 5 failures within 2 minutes, until 5 minutes after the last
failure. A successful unlock clears the count. The count is per requester and profile: one
requester's failures refuse no other requester, so a daemon that fails cannot keep the user
from unlocking. The table is kept in `~/.config/pds/operations/unlock-regulation.record` and
read at start, so restarting the daemon does not reset it; a time in it later than the
present (the clock was set back) is forgotten. The file is one binary record: a file that is
not a table stops the daemon's start, with an error that names it.

## Audit Logging

Every secret operation and every unlock step is recorded whether it succeeds or is denied, in
two places:

- a structured local log entry (`audit_secret_access()`), and
- a `SecretOperationAudit` event told to the hub, which the profile daemon commits to the
  authenticated audit log.

Each carries:

- `action`: `get`, `set`, `delete`, `list`, `factor-submit`, `factor-unlock`, `lock`.
- `requester`: the id of the requester's key, and the name the hub admitted it under.
- `profile`: the target trust profile.
- `key`: the secret key name, when the operation names one.
- `outcome`: `success`, `denied-locked`, `denied-profile-not-active`, `denied-acl`,
  `denied-policy-unavailable`, `rate-limited`, `not-found`, `accepted-partial`,
  `factor-verification-failed`, `refused-regulated`, and so on.

Neither record holds a secret value or a factor's key. The event is best effort: one that is
not told fails no operation and is logged.

## Rate Limiting

`crates/sesame-daemon-secrets/src/v1/rate_limit.rs` uses the `governor` crate's in-memory GCRA
token bucket:

- **Sustained rate**: 10 requests per second
- **Burst capacity**: 20 requests

Each principal has its own bucket, keyed on the name the hub admitted it under and created on
its first request. Every session of one principal shares its bucket, so a requester gains
nothing by dialling again, and one principal exhausting its quota does not take another's.

A lock resets the limiter to empty buckets (`handle_lock_request()` in
`crates/sesame-daemon-secrets/src/v1/unlock/lock.rs`).
