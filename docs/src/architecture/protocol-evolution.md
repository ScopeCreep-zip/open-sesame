# Protocol Evolution

This page documents how Open Sesame's internal formats are encoded and how their schemas change. The
governing rule: every binary on a bus is built from one compilation unit and deployed together, so
there is exactly one form of each message at a time and no decode path for any other.

## One Encoding

Every internal contract is deterministic CBOR (dCBOR): the messages on the bus, the storage helper's
requests and replies, the launch specification, and every record kept on disk. A value has exactly
one encoding, so equal values have equal bytes and equal digests.

`sesame_types::v1::exact` is the only module that runs the codec. Each contract declares the most
bytes it can occupy, and encoding and decoding are held to it. Formats another program or an
operator writes stay as they are: the configuration is TOML, `--json` output is JSON, and the
system journal and Apple's tools are read in their own formats.

## No Compatibility Decode

The bus carries four types, declared in `sesame-types/src/v1/events.rs` and
`sesame-bus/src/v1/carried.rs`: a `Request`, the `Carried` request the hub forwards with its asker's
identity, a `Reply` and an `Event`. The direction of a message selects its type. A receiver never
tries one after another.

- **Records are closed.** A field the receiver does not know, a field stated twice and a missing
  required field are each refused. An optional field that is absent is omitted, never written as
  null.
- **Variants are closed.** A number the receiver does not know is refused.
- **One item, whole.** Bytes after the value, a value cut short, and any encoding other than the
  canonical one are refused.

A bus where one binary is older than another is a deployment fault. It fails at the first message
that differs rather than misinterpreting one.

## Fields and Variants Are Numbered

Every field and variant declares its number beside it:

```rust
#[cbor(n = 1)]
ClipboardClear {
    #[cbor(n = 0)]
    profile: TrustProfileName,
},
```

The number, not the declaration order or the Rust name, is what is written. Reordering or renaming a
declaration changes no byte. Changing a number changes the format, and two equal numbers in one type
do not compile.

| Rust declaration | On the wire |
| ------------------------- | ----------------------------------- |
| record | map from field number to value |
| variant without fields | its number |
| variant with named fields | `[number, {field number: value}]` |
| variant with a payload | `[number, payload]` |
| secret or arbitrary text | byte string, in its exact spelling |

## Changing a Message

1. Change the declaration, giving a new field or variant the next number.
2. For a variant, place it in the `named_and_redacted!` table of its message: under `sensitive` when
   its encoding needs storage that is erased, else under `transparent`. The table is matched
   exhaustively, so a missing variant does not compile. A new request also needs its rule in
   `sesame-bus/src/v1/serve.rs`, which decides who may ask it.
3. Update the literal bytes the type's tests compare against. They are written by hand, so an
   unintended change to the format fails them.
4. Rebuild and deploy every binary together.

## Stored Records

A record kept on disk outlives the binary that wrote it, so it states its schema where it has more
than one: the audit history, the storage journal, the lifecycle store, the boot enrollment and the
vault metadata. A reader accepts its own schema and refuses every other before it recovers, repairs
or removes anything. Nothing is translated from an earlier schema.

## Redaction

The `Debug` form of every message is its variant's name and no field, whether or not the variant
holds a secret. Secret bytes travel in `SensitiveBytes`, which is built directly in protected
memory, and private text in `GuardedText`, which is erased when released. Both print their length
alone.

## What a Deployment Must Change Together

- The four message types and everything they contain.
- The storage helper's requests and replies.
- The transport's framing and handshake.

## See Also

- [IPC Bus Protocol](./ipc-protocol.md) -- transport, framing, and routing details
