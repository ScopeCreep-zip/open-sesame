# IPC Bus Protocol

The bus connects the seven daemons and the `sesame` command line. `sesame-bus` states who may be on
it, what each end may ask and publish, and how a request reaches the daemon that serves it. The
sessions themselves are `rekindle-transport-ipc` v4's: the handshake, the encryption, correlation of
answers and flow control.

## Topology

The bus is a star. `sesame-daemon-profile` holds the one listener, the **hub**
(`sesame-bus/src/v1/hub.rs`). Every other daemon and every running `sesame` command is a **dialler**
(`sesame-bus/src/v1/dialler.rs`) with one session, to the hub. No two diallers have a session with
each other.

The hub does four things:

- It answers the requests it serves itself, and carries every other request to the one daemon that
  serves it.
- It takes the events daemons tell it and publishes them to the subscribers.
- It asks daemons, and publishes events, of its own accord.
- It issues every end its key, and admits an end by that key alone.

## Keys and Endpoint

`sesame-bus/src/v1/keys.rs` makes, writes and reads the keys. Every end has an X25519 static keypair.
The files are under the runtime directory, `$XDG_RUNTIME_DIR/pds/`:

| File | Mode | Content |
| ------------------------------- | ------ | ------------------------------------------------ |
| `bus.endpoint` | `0644` | The Noise protocol name and the hub's public key |
| `keys/<principal>/key.key` | `0600` | The principal's private key, 32 bytes |
| `keys/<principal>/key.pub` | `0644` | Its public key, 32 bytes |
| `keys/<principal>/key.checksum` | `0600` | BLAKE3 of the private key, keyed by the public |

`keys/` and each directory in it have mode `0700`. A principal has a directory of its own because
Landlock grants access by directory: a confined daemon is granted its own keys and no other end's.

The hub makes every key anew each time it opens, for the six other daemons and the user. Its own
private key stays in memory and is never written. The endpoint is published only once the socket is
bound.

A checksum that does not match its pair is an error naming the three files (`TAMPER DETECTED`), and
a missing checksum is an error too. This finds a half that was replaced or damaged alone. It does
not protect against someone who can write all three files.

## Session

The socket is `$XDG_RUNTIME_DIR/pds/bus.sock` on Linux and
`~/Library/Application Support/pds/bus.sock` on macOS, with mode `0600`. Other platforms have none.

A session begins with a Noise IK handshake over X25519, which must complete within five seconds. The
protocol is the one `bus.endpoint` names, chosen by `[crypto] noise_cipher` and `noise_hash`; the
default is `Noise_IK_25519_ChaChaPoly_BLAKE2s`. A dialler under another protocol completes no
handshake.

- **Both ends are authenticated.** The dialler already knows the hub's public key from the endpoint,
  and the hub looks the dialler's key up in its registry before it answers. An unregistered key gets
  no response.
- **The processes are bound in.** Both ends mix the process and user ids the kernel reports for the
  socket into the handshake, so ends that see different credentials do not agree.
- **A dialler accepts a listener of its own user only.**

The session's frames are then sealed with AES-256-GCM, whichever cipher the handshake used, under
keys derived from the handshake. A message is at most
16 MiB less 48 bytes (`MAX_MESSAGE_LEN`).

A daemon starting beside the hub tries to join five times, half a second apart; a command tries three
times, 100 ms apart.

## Principals and Levels

The registry admits a **principal**: a daemon under its name, or the user. Nothing an end writes in a
message names it. The hub knows who sent a message from the session it arrived on. An end's
`DaemonId` is made from its key, so it changes when the key does.

Every message is sent at one of four levels. A session is admitted at the level its principal is
registered at, and carries nothing above it:

| Level | Transport clearance | Sessions admitted at it |
| --------------- | ------------------- | ----------------------------------- |
| `Open` | Public | None |
| `Internal` | Internal | Every daemon but the secrets daemon |
| `ProfileScoped` | Confidential | None |
| `SecretsOnly` | Secret | The secrets daemon and the user |

A request above the sender's level is not sent. An event above a subscriber's level is withheld from
that subscriber.

## Messages

A message is one of four types, each carried by its own call of the transport, so the bytes never
need to say which type they are:

| Type | From and to | Declared in |
| --------- | ----------------------------------------- | ------------------------------- |
| `Request` | An end asks the hub | `sesame-types/src/v1/events.rs` |
| `Carried` | The hub asks the daemon that serves it | `sesame-bus/src/v1/carried.rs` |
| `Reply` | The answer, back along the same way | `sesame-types/src/v1/events.rs` |
| `Event` | Told to the hub, published to subscribers | `sesame-types/src/v1/events.rs` |

Each is one deterministic CBOR item. [Protocol Evolution](./protocol-evolution.md) describes the
encoding and how a message is changed. Message ids, correlation, the level and the time an asker
waits are the transport's and are not repeated in the payload.

A message that holds a secret or private text is encoded into memory that is erased when released.
Received, its secret is built directly in protected memory.

## Requests

### Which Daemon Serves a Request

A `Request` belongs to one of seven families, and each family has one server. An eighth form,
`Request::Daemon`, names a daemon and asks it something every daemon answers about itself, such as
its configuration status. The server follows from the request's type; there is no routing table to
keep beside it.

### Who May Ask

`askers` in `sesame-bus/src/v1/serve.rs` states, for every operation, whether the user may ask it and
which daemons may. For example, `SecretGet` is asked by the user and the launcher, and `KeyRotation`
by the user alone. A few, such as `SecretsState`, are asked only by the hub itself. The match covers
every operation, so a new one does not compile without a rule.

### How a Request Travels

1. The hub checks the whole request in the frame it arrived in and reads its operation there. No
   field is copied, so the hub does not construct a secret it only passes on.
2. It holds the operation to `askers`. A refusal here is recorded in the audit log.
3. If the hub serves the request, it constructs it and queues it for the profile daemon's own loop.
4. Otherwise it wraps the bytes it checked, unchanged, in a `Carried` with the asker's principal and
   key id, and asks the daemon that serves it. A task of its own waits for the answer, within the
   time the asker gave.
5. The daemon checks that the request is its own before constructing any of it, then answers.
6. The hub passes the reply's bytes to the asker without decoding them.

A request is held by the end that serves it until it is answered (`Asked`). It can be answered once,
by a reply or a refusal; the request, and any secret in it, is released before the answer is sent. If
it is dropped instead, the asker is told at once that the end let go of it (`AskError::LetGo`).

A daemon's loop waits for a request beside its other sources and drops the wait when another is ready
first. A request taken from the session stays with the dialler until it is decoded whole, so a wait
dropped meanwhile loses nothing: the next one decodes it. An event of a subscription is kept the same
way.

### When There Is No Reply

An end that refuses a request gives one of five reasons (`Refusal`):

| Refusal | Code | Meaning |
| -------------- | ---- | ----------------------------------------------------- |
| `Malformed` | 1 | The bytes are not a request |
| `NotServed` | 2 | The end it reached does not serve it |
| `ServerAbsent` | 3 | The daemon that serves it has no session with the hub |
| `Unauthorized` | 4 | This asker may not ask it |
| `Failed` | 5 | The end that serves it could not answer |

`AskError` also separates a request that was never sent from one with no answer in time
(`Unanswered`) and one its server let go of (`LetGo`). After either of the last two, whether the
request was acted on is unknown, so it is not repeated blindly: a profile transition is looked up by
its operation id instead.

## Events

`publisher` in `serve.rs` states the one daemon that may publish each event. Three events a daemon
says of itself, `DaemonStarted`, `DaemonStopped` and `ConfigReloaded`, are accepted from any daemon,
but only under the id of the key its session is under.

The hub checks an event in its frame, holds it to that rule, hands it to the profile daemon's loop,
and then publishes the same bytes on the event's topic to every other session subscribed to it. The
topic is the event's name. An event is not answered. A subscriber that falls behind is told how many
events on the topic it missed.

## Limits on an End

- The hub's queues hold 64 requests, 256 events and 256 refusals not yet taken. A request or an event
  that finds its queue full is refused.
- A session may cause 1,024 refusals. The next one closes the session, and that is recorded too.
- A refusal for a reason of the hub's own, such as no memory, is not counted against the sender.

## Key Rotation

The hub rotates every principal's key each hour, and when the user asks
(`sesame-daemon-profile/src/v1/key_rotation.rs`).

1. It writes a new key into each principal's directory, admits it beside the current one, and
   publishes `KeyRotationPending` with the public key.
2. Each daemon's dialler reads the key, compares it with the one announced, and dials a second
   session under it. The hub sends new requests there and closes the first session once every request
   already carried to it is settled. Subscriptions move across before the first session is left, so
   no event is lost, and one may be read twice. The daemon announces itself again under its new id.
3. After 30 seconds the new key is the only one admitted. Any session still under the old key is
   closed, and `KeyRotationComplete` is published.

A principal whose key could not be issued keeps the one it has; the others rotate.

## Before Installation

The hub serves before `sesame init` has run. A status or configuration status request is answered.
Any other makes the profile daemon read the configuration again; if there is still no installation,
the request is refused at once, naming `sesame init`.

## See Also

- [Protocol Evolution](./protocol-evolution.md) -- the encoding and how a message changes
- [Memory Protection](./memory-protection.md) -- how secrets are held and erased
- [Sandbox Model](./sandbox-model.md) -- what each daemon is granted
