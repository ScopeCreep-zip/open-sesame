# Bus Integration Tests

`crates/sesame-bus/tests/v1/sessions.rs` holds 37 tests. Each one runs the bus over a real Unix socket: a hub, plus
daemons and the user's CLI that dial it, each under the key the hub issued it. Every session is Noise-encrypted on
`rekindle-transport-ipc`; the bus has no plaintext path.

## Test Infrastructure

**`Bus`** opens a hub under a `Layout` of its own (a `tempfile::TempDir`), so no test shares state with another. The
hub writes and registers a key for each daemon the test names and for the user, then serves on a task until `stop`. The
constructors differ in what they let a test set:

- **`Bus::with`** admits each daemon at its own level, and the user at the highest level, as the CLI asks for secrets.
- **`Bus::with_inboxes`** also sets the hub's bounds (`Inboxes`).
- **`Bus::under`** also sets the Noise cipher and hash the hub handshakes under.

**`join`** dials as a principal, with `Attempts::ONCE`.

**`refuses`** states whether a dial as a principal is refused a session.

**`key`**, **`public`** and **`put`** read and write the keypair on disk for a principal, so a test can put back a
revoked or foreign key.

**`rotate_to`** publishes `KeyRotationPending` and waits until the dialler's daemon id changes, which happens when the
dialler has swapped sessions.

## Test Coverage

### Requests

- **`a_request_is_carried_to_the_daemon_that_serves_it_with_its_asker_stated_and_its_reply_carried_back`**: the CLI
  asks `SnippetExpand`. The snippets daemon is asked it with the asker stated as `user`, at `Internal`. Its reply
  reaches the CLI.
- **`a_request_whose_daemon_is_absent_is_refused_at_once_with_why`**: a request whose daemon has no session is refused
  `ServerAbsent` at once; the asker does not wait out its timeout.
- **`a_daemons_refusal_is_its_askers_error`**: a daemon's `refuse(Unauthorized, detail)` reaches the asker as
  `AskError::Refused`, with the same refusal and detail.
- **`only_the_intended_receiver_dispatches_each_carried_family_and_explicit_target`**: one request of each family
  another daemon serves, and `ConfigStatus` asked of each of those daemons, is read by a session as every possible
  receiver in turn. A receiver that does not serve it refuses it `NotServed`, naming it, and hands nothing to its
  reader.
- **`deferred_launcher_questions_keep_identity_deadline_and_answer`**: the launcher takes a request apart into the one
  question it asks (`Asked::launcher`) and answers it later. Each of the six questions the window manager may ask
  keeps its asker, its deadline and its own fields, and its refusal reaches the asker.
- **`a_request_every_daemon_serves_is_carried_to_the_daemon_it_names`**: `DaemonRequest::ConfigStatus`, which every
  daemon serves, reaches the daemon it names as `Served::OfItself`. That holds when the CLI asks it and when the hub
  does (`ask_of_itself`). Asked of a daemon with no session, it is refused `ServerAbsent`.
- **`the_hub_answers_its_own_requests_and_is_told_who_asked`**: `HubRequest::ProfileList`, and `ConfigStatus` asked of
  the profile daemon, both reach the hub's own application (`Hub::asked`) with the asker stated.
- **`a_request_its_daemon_does_not_answer_is_unanswered_within_the_time_given`**: a daemon that never reads its request
  leaves its asker with `AskError::Unanswered` within the asker's time. That is not a refusal.
- **`leaving_waits_for_the_call_another_handle_has_in_flight_and_then_ends_the_session`**: `leave` on one handle does
  not end the session while another handle's call is in flight. The call is answered, then the session ends.

### Dropped Waits

A daemon's event loop waits for a request beside its other sources, and drops that wait whenever another source is
ready first. These tests drop the wait at its first suspension, then at its second, and so on:

- **`a_request_survives_every_wait_for_it_that_is_dropped`**: a request that arrived is served once, and answered.
- **`a_refusal_is_sent_though_the_wait_that_made_it_is_dropped`**: a request the end does not serve is refused
  `NotServed`; its asker is not left with an unanswered request.
- **`events_survive_every_wait_for_them_that_is_dropped_and_a_rotation`**: every event is read once and in order,
  those queued on the session before a key rotation included.

### Who May Ask and Publish

- **`a_request_is_refused_from_an_end_that_is_not_one_of_its_askers`**: the hub refuses a request from a session that is
  not one of its askers, `Unauthorized`. The request reaches neither the serving daemon nor the hub's application. The
  cases are:
  - the clipboard daemon asking a secret or a key rotation;
  - any daemon asking what only the hub asks (`SecretsState`).

  The secrets daemon's first request is the launcher's own, which shows none of the refused ones reached it.
- **`the_hub_asks_a_daemon_as_itself_and_is_told_when_the_daemon_is_absent`**: `Hub::ask` reaches the secrets daemon
  with the asker stated as the profile daemon. A request whose daemon has no session is `HubAskError::Absent`.
- **`an_event_is_carried_from_its_publisher_and_from_no_other_end`**: an event reaches the hub's application
  (`Hub::told`) and every subscribed session only from its publisher. These reach nobody:
  - the window manager's `LayerChanged`;
  - the user's `DaemonStopped`;
  - a daemon's `DaemonStopped` under an id that is not its own.
- **`an_end_does_not_hear_the_event_it_told`**: a publisher subscribed to its own topic does not hear its own event;
  every other subscriber does.
- **`an_event_told_before_leaving_is_carried`**: an event published just before `leave` reaches the hub.
- **`a_refusal_of_what_an_end_may_not_send_is_handed_to_the_hubs_application_to_record`**: every such refusal reaches
  `Hub::refused` with the principal as its admission established, the sender as its session's key names it, and what
  was refused: a request with the daemon it was asked of, or an event.
- **`a_session_that_causes_more_refusals_than_a_session_may_is_closed_and_the_close_recorded`**: past `most_refusals`,
  the session that caused them is closed by the hub, and the close is recorded as `RefusedWhat::Session`. Another end's
  session is untouched.

### Levels

- **`a_request_above_its_askers_level_is_not_sent`**: a daemon admitted at `Internal` that asks at `SecretsOnly` gets
  `AskError::NotSent`; nothing is carried.
- **`the_hubs_event_reaches_subscribers_at_its_level_and_none_below`**: a `SecretsOnly` event reaches the secrets
  daemon's session and is withheld from the snippets daemon's (`Internal`). An `Internal` event reaches both. A
  withheld event is not counted as missed.

### Keys, Endpoint and Noise Protocol

- **`the_hub_publishes_its_endpoint_and_writes_no_key_of_its_own`**: the runtime directory holds `bus.endpoint`,
  `bus.sock` and `keys`, with one key directory per admitted principal. The hub's private key is never written. An
  endpoint that names another key is one no end joins.
- **`every_cipher_and_hash_serves_ends_that_read_the_hubs_endpoint`**: under each of `ChaChaPoly`/`AesGcm` and
  `Blake2s`/`Sha256`, the endpoint names the protocol, and ends that read it join and are served.
- **`an_end_under_another_noise_protocol_is_refused`**: an end dialling under another cipher or hash than the hub's is
  refused a session.
- **`a_key_the_hub_did_not_issue_is_admitted_nowhere`**: a key of an end's own making is admitted under no name and at
  no level. A daemon that cannot read the user's key therefore cannot ask as the user.
- **`an_end_does_not_join_where_no_hub_is`**: with no published endpoint there is nothing to join, and the error says
  the endpoint was not read.

### Sessions

- **`a_wait_for_a_daemon_ends_at_its_admission_and_at_once_for_one_in_session`**: `Hub::in_session` waits until the
  daemon is admitted, and returns at once for a daemon already in session.
- **`the_user_holds_a_session_for_each_command_run_at_once`**: two CLI processes hold a session each under the user's
  key. One joining ends no other.
- **`a_daemon_that_dials_again_replaces_the_session_it_had`**: a daemon that dials again takes over its name's session,
  and the requests it serves go to the new one.

### Key Rotation

- **`a_key_reissued_replaces_the_one_revoked_which_is_admitted_no_longer`**: `Hub::reissue` raises the generation by
  one, and the revoked key is refused.
- **`a_key_in_rotation_is_admitted_beside_the_one_before_until_the_rotation_is_finalized`**: between `begin_rotation`
  and `finalize_rotation` both keys are admitted; after it, only the new one. A daemon with no registered key has none
  to rotate.
- **`a_daemon_in_session_dials_again_under_its_rotated_key_and_serves_from_there`**: on `KeyRotationPending`, the
  dialler's own task dials under the new key and replaces the session. The daemon id changes with the key, and the old
  key is refused once the rotation is finalized.
- **`a_daemon_is_announced_again_under_its_rotated_key_with_what_it_announced_before`**: the dialler re-announces
  `DaemonStarted` with the same announcement under the new key's id.
- **`a_request_in_flight_when_its_daemons_key_is_rotated_is_answered_and_the_next_goes_to_the_new_session`**: a request
  carried before the swap is answered on the session it arrived on, and the next request goes to the new session.
- **`cancelled_answers_on_retired_and_current_sessions_do_not_replay_requests`**: a request dropped unanswered, on the
  session before the swap or the one after, leaves its asker with `AskError::LetGo`. The daemon is not asked it
  again: the next request it reads is a new one.
- **`a_subscription_follows_its_dialler_to_the_session_under_the_rotated_key`**: an `Events` subscription goes on
  across the swap.
- **`a_session_still_under_the_key_before_is_closed_when_its_rotation_ends`**: `finalize_rotation` closes a session
  still under the old key. Other principals' sessions stay open.
