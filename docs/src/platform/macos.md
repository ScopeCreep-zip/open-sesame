# macOS Platform

`sesame-platform-macos` provides Authorization Services bindings and the storage helper's XPC
transport. The authorization ABI and acquisition logic compile on every target. Native calls, the
authorization database and XPC require macOS.

## Implementation Status

The desktop modules below are declarations. The storage helper uses the macOS 26 peer requirement
API. Each endpoint checks the sender's code identity on the received message before reading its
record. The listener requires a single `record` data field within the protocol limit and acquires
the native reply dictionary before dispatch. A one-way request cannot start an operation.

The client allows one exchange at a time. A timeout cancels the connection. A late reply cannot
complete another exchange, and the client refuses a new exchange when its generation counter is
exhausted. A missing reply leaves delivery uncertain. Never repeat an effect on that evidence.

Outgoing requests and replies use a contiguous dispatch data object backed by the original
wipe-on-release buffer. Its destructor holds the buffer until dispatch finishes reading it,
including when XPC maps the data after the send returns. The receiver copies authenticated replies
into guarded storage before leaving the callback. These safeguards cover application buffers. The
SDK gives no guarantee that macOS wipes additional transport copies.

## Dependencies

The platform crate uses these dependencies:

| Crate | Purpose |
| ---------------------------------------------- | ------------------------------------------------------------ |
| `sesame-types`, `sesame-storage-types` | Guarded records and storage authorization types |
| `sesame-product-identity` | Team and signing identifier rules |
| `security-framework`, `security-framework-sys` | Code signing and Authorization Services |
| `core-foundation` | Signing information and native errors |
| `block2`, `libc` | Native callbacks, process credentials and allocation cleanup |
| `thiserror` | Transport errors |
| `tracing` | Structured logging |

## Module Structure

### `accessibility`

Window management via the Accessibility API (`AXUIElement`). This module will provide the macOS
equivalent of the Linux compositor backends: window enumeration, activation, geometry manipulation,
and close operations. On macOS, all window management goes through the Accessibility framework
rather than compositor-specific protocols.

### `clipboard`

Clipboard access via `NSPasteboard`. This module will provide read, write, and change-notification
functionality equivalent to the Linux `DataControl` trait. macOS clipboard access does not require
special permissions.

### `input`

Input monitoring via `CGEventTap` (listen-only) and input injection via `CGEventPost`. Both
operations require the Accessibility permission in TCC. The module will provide keyboard event
observation equivalent to the Linux evdev module. Unlike Linux evdev, macOS input monitoring is
global by default and does not require group membership -- it requires a TCC permission grant
instead.

### `keychain`

Per-profile named keychains via the `security-framework` crate (Keychain Services API). This module
will store wrapped key-encryption keys, equivalent to the Linux `SecretServiceProxy` in the `dbus`
module. macOS uses per-user keychains rather than a D-Bus Secret Service.

### `launch_agent`

LaunchAgent plist generation and `launchctl` lifecycle management. This is the macOS equivalent of
systemd service units. The module will generate property list files for `~/Library/LaunchAgents/`,
register them with `launchctl`, and manage daemon lifecycle (start, stop, status). Unlike systemd's
`Type=notify`, LaunchAgents use process lifecycle for readiness signaling.

### `tcc`

Transparency, Consent, and Control (TCC) permission state introspection. This module will query the
TCC database to determine whether Accessibility and Input Monitoring permissions have been granted
before attempting operations that require them. This allows the system to provide actionable error
messages rather than silently failing.

## Platform-Specific Considerations

### Accessibility API vs. Wayland Protocols

On Linux, window management is mediated by compositor-specific Wayland protocols. On macOS, the
Accessibility API (`AXUIElement`) provides a single, compositor-independent interface for window
enumeration, activation, geometry, and close operations. The trade-off is that Accessibility access
requires an explicit TCC permission grant from the user, and the API surface is significantly
different from Wayland protocols.

### TCC Permissions

macOS requires explicit user consent for two operations that Open Sesame uses:

- **Accessibility:** Required for window management (`AXUIElement`) and input injection
  (`CGEventPost`).
- **Input Monitoring:** Required for keyboard event observation (`CGEventTap` in listen-only mode).

These permissions cannot be granted programmatically. The application must be added to the relevant
TCC lists in System Settings. The `tcc` module exists to detect permission state and guide the user
through the grant process.

### launchd vs. systemd

macOS uses `launchd` instead of `systemd` for daemon management. Key differences:

- **Readiness signaling:** systemd supports `Type=notify` with `sd_notify(READY=1)`. launchd uses
  process lifecycle -- a LaunchAgent is considered ready when the process is running.
- **Watchdog:** systemd supports `WatchdogSec` with periodic keepalive pings. launchd has
  `KeepAlive` which restarts crashed processes but does not support health-check pings.
- **Socket activation:** systemd supports `ListenStream` for socket-activated services. launchd
  supports `Sockets` in the plist for equivalent functionality.
- **Configuration format:** systemd uses INI-style unit files. launchd uses XML property lists in
  `~/Library/LaunchAgents/`.
- **Dependency ordering:** systemd supports `After=`, `Requires=`, `Wants=`. launchd has limited
  dependency support via `WatchPaths` and `QueueDirectories`.

### Keychain vs. Secret Service

Linux uses the freedesktop Secret Service API (`org.freedesktop.secrets`) over D-Bus for credential
storage. macOS uses the Keychain Services API directly. Both provide encrypted-at-rest storage
scoped to the user session, but the API surfaces are entirely different. The `keychain` module will
present the same logical operations (store, retrieve, delete, has) as the Linux
`SecretServiceProxy`.
