# Hint Assignment

The `hints` module (`daemon-wm/src/hints.rs`) gives every window a badge: every key that selects
it. Typing a key narrows the picker to that key's family, and the switcher's own cycling then
moves within it, so one key and the usual Alt+Tab motion reach any window of an application
however many are open. The same key launches the application when no window of it is open
(focus-or-launch), and `?` in the picker shows every assigned hint, those launches as rows of
their own after the windows. Open or not, a key reaches its application by the same keystrokes.

## Badges and Keys

One map binds keys to applications: the static bindings ([Key Bindings](#key-bindings):
configuration over the compiled defaults, roles resolved) and the dynamic keys below. A
window's badge is every key whose binding covers its application (`hints::badges`), and a key
selects exactly the windows its binding covers (`hints::members`). So every key a badge shows
selects that window, and every key that selects a window is on its badge. An application bound
to more than one key shows them all: with the web-browser role resolved to Edge, Edge windows
show `EW`, and `e` and `w` each narrow to them. Each alias spends a key that no other
application can have.

## Dynamic Keys

An application no static binding covers gets a dynamic key when daemon-wm first sees it open
(`hints::KeyRegistry`), and keeps it until its last window closes:

1. Every enabled static key is reserved, whether or not its application is open; a key turned
   off (`enabled = false`) is free.
2. Applications are keyed in the order they were first seen open (`winlist::OpenOrder`, kept
   from every window list poll); applications first seen in the same poll, such as at daemon
   start, in name order.
3. Each takes the first letter of its name (the last reverse-DNS segment, lowercased) that is
   neither reserved nor held by an application opened before it: its initial, else its next
   free letter. Without one, it takes the first free `hint_keys` key; without one, it has no
   key, shows `·`, and is reached by cycling.
4. A key held is never taken by an application opened later, whatever opens or closes around
   it. A configuration that comes to bind the key or the application takes it back.

With no static `f` or `b`, foo and bar opened take `f` and `b`; fizz and buzz opened next take
`i` and `u`; bop and fop opened next take `o` and `p`.

`hint_keys` (default `"asdfghjkl"`) must be a non-empty set: configuration validation reports
an error for an empty pool or a repeated key.

## Families

`members(family, app_ids, key_bindings)` is the one definition of a family: the windows the
key's binding covers, or every window when the picker is not narrowed, in window order. The
controller cycles through these windows and sends them to the overlay as the rows it draws, so
the rows drawn are the rows cycled and the highlighted row is the window a commit activates.

Window order is recency order with the window you are on last (see
[Snapshot](window-manager.md#snapshot)), so a family lists its windows from the most recently
used to the least, the origin last:

| Input | Picker | Selection |
| --- | --- | --- |
| A key | Narrowed to the key's family | The family's most recent window other than the origin |
| The same key again | Unchanged | One window on within the family, wrapping |
| Alt+Tab / Alt+Space again, Down | Unchanged | One window on within the family, wrapping |
| Shift with the activation, Up | Unchanged | One window back within the family, wrapping |
| Another key | Narrowed to that key's family | That family's most recent window other than the origin |
| Backspace | Every window | Unchanged |
| A key without windows, with a launch | Narrowed; shows `Launch <command>` (its row, with `?`) | Unchanged (its row, with `?`); the launch is staged |
| A key without windows or launch | Unchanged | Unchanged |
| `?` | Shows the assigned hints after the windows; again, Open Sesame's help | Unchanged |
| Backspace, the hints shown and not narrowed | Hides the assigned hints | A selected launch row returns to the selection before `?` |
| `/` | Searches windows and applications by name ([Search](window-manager.md#search)); Backspace on an empty query returns here | The top match |

The modifier release or Enter commits the selection, or the staged launch. With twelve Edge
windows open, Alt+Space then `w` (or `e`, both on the Edge badges) narrows to Edge at the most
recent one, and each further Space, Tab, or `w` moves to the next Edge window in recency order.

The launcher released before any key is a command line: a key then goes straight to its
application, its most recent window other than the origin when one is open, its launch
otherwise, in one commit ([Launcher Command Line](window-manager.md#launcher-command-line)).
Control with a key does the same from a search, whatever the query shows. An app key's commit
is a switch: it records no usage.

## Assigned Hints

`?` in the picker shows what the keys imply but the window rows do not: a row, after the
windows, for each application a statically assigned key would launch because no window of its
family is open (`hints::launch_keys`, the keys with a `launch` whose [family](#families) is
empty). Each launch is one row; its badge is every key that launches it, and its title column
names the application. The picker is otherwise unchanged: the rows are cycled, narrowed, and
committed as windows are, and the release or Enter on a launch row launches it as its key would
([Focus-or-Launch](#focus-or-launch)). Backspace hides them; `?` again opens Open Sesame's help
([Help](window-manager.md#help)). `sesame wm hints` lists the same rows (`WmHints`).

The rows are read from the same key bindings, by the same family rule, as the badges and the
keys: a key is on an open window's badge or on a launch row, never both, and a key that does
nothing (turned off, or without a launch and without a window) is on neither.

## Key Bindings

The `key_bindings` map in `WmConfig` maps a key to the applications it covers and what it
launches:

```toml
[profiles.default.wm.key_bindings.f]
apps = ["firefox", "org.mozilla.firefox"]
launch = "firefox"
```

A pattern of `apps` covers an application, ignoring case, when it equals the application ID or
the application's name (`org.mozilla.firefox` is named `firefox`): `core_types::app_is_named`,
the rule daemon-launcher resolves a launch name by. Every key is exactly one character:
configuration validation reports an error for any other.

`launch` names the desktop entry to start ([Name
Resolution](../launch/desktop-entries.md#name-resolution)): its ID, or a window class, last ID
segment or program name that only one shown entry has. When an activation starts
([Snapshot](window-manager.md#snapshot)), daemon-launcher resolves each enabled binding's launch
name, and the resolved application's window app IDs join the binding's `apps`. So a key covers
the windows of the application it launches whatever ID its packaging reports (a snap's
`chromium_chromium`, a Flatpak's reverse-DNS ID), and `apps` needs only the IDs of windows no
installed entry accounts for. A name that resolves to no entry, or to several, leaves the binding
as configured; launching it is denied with the reason.

### Roles

A binding with a `role` follows the desktop's default application for that role:

```toml
[profiles.default.wm.key_bindings.w]
role = "web-browser"
```

daemon-launcher resolves each role ([Default
Applications](../launch/desktop-entries.md#default-applications)) when an activation starts
([Snapshot](window-manager.md#snapshot)). The resolved
application's window app IDs join the binding's `apps`, and its desktop entry becomes the
`launch` when the binding names none. A role the desktop names no application for leaves the
binding as configured. The roles are `web-browser`, `files`, `mail`, `music`, `video`,
`photos`, `calendar`, `terminal`, `text-editor`, `app-store`, `settings`, and
`system-monitor`.

### Default Key Bindings

The compiled key bindings are the lowest configuration layer:

| Key | Binding | Launch |
| --- | --- | --- |
| `t` | terminal role | the role's application |
| `n` | files role | the role's application |
| `x` | text-editor role | the role's application |
| `w` | web-browser role | the role's application |
| `m` | mail role | the role's application |
| `u` | music role, and spotify | the role's application |
| `p` | video role | the role's application |
| `i` | photos role | the role's application |
| `k` | calendar role | the role's application |
| `a` | app-store role | the role's application |
| `o` | settings role | the role's application |
| `r` | system-monitor role | the role's application |
| `g` | ghostty, com.mitchellh.ghostty | `ghostty` |
| `f` | firefox, org.mozilla.firefox | `firefox` |
| `e` | microsoft-edge, com.microsoft.Edge | `microsoft-edge` |
| `c` | chromium, google-chrome | -- |
| `v` | com.microsoft.VSCode, code, Code, cursor, Cursor | `code` |
| `s` | slack, Slack | `slack` |
| `d` | discord, Discord | `discord` |

### Stacking

Every layer stacks a key's binding field by field, the compiled bindings as the lowest layer
and the configuration files over them as every table stacks (see the README's Configuration
section): a field a layer sets replaces that field below it, and a field it leaves out keeps the
value below. A key no layer binds keeps its compiled binding; an empty table changes nothing.

```toml
# w keeps following the web-browser role, but launches Firefox.
[profiles.default.wm.key_bindings.w]
launch = "firefox"
```

TOML has no null, so the two optional fields have a value that clears them, and `enabled` turns
a key off, freeing it for application initials:

| Field | Clears or turns off |
| --- | --- |
| `role` | `role = "none"`: the key follows no role |
| `launch` | `launch = ""`: the key focuses only |
| `enabled` | `enabled = false`: the key neither focuses nor launches |

```toml
# w is Firefox whatever the desktop's default browser.
[profiles.default.wm.key_bindings.w]
role = "none"
apps = ["firefox", "org.mozilla.firefox"]
launch = "firefox"

# p is free for application initials.
[profiles.default.wm.key_bindings.p]
enabled = false
```

## Focus-or-Launch

When a typed key has no window, the controller looks it up with
`hints::binding_for_key(key, key_bindings)` (case-insensitive). If the binding has a `launch`
command:

1. A pending launch is staged with the binding's command, `tags`, and `launch_args`.
2. The overlay shows the staged intent (`Launch <command>`), or, with the [assigned
   hints](#assigned-hints) shown, selects the key's row.
3. The launch executes on modifier release or Enter (see
   [Staged Launch](window-manager.md#staged-launch)).

A key with neither a window nor a launch command changes nothing.

## Tags and Launch Args

Each `WmKeyBinding` can carry `tags` and `launch_args`:

```toml
[profiles.default.wm.key_bindings.g]
apps = ["ghostty"]
launch = "ghostty"
tags = ["dev-rust", "ai-tools"]
launch_args = ["--working-directory=/workspace"]
```

- `tags` are forwarded to `daemon-launcher` in the `LaunchExecute` IPC message for launch
  profile composition (environment variable injection, secret fetching, Nix devshell
  activation). Tags support qualified cross-profile references using colon syntax (e.g.,
  `"work:corp"`).
- `launch_args` are appended to the launched command's argument list.

An application launched from the picker's [search](window-manager.md#search) takes the `tags`
and `launch_args` of the first binding (in key order) with a launch that covers its windows, so
a search finds what its key launches, configured alike.

## Pinned Applications

With `pinned_first = true` in the profile's `wm` table, the applications a key binding launches
(every enabled binding with a `launch`, the applications its `apps` name) are pinned: in a
search they rank above every other match of their tier, whatever the usage, and on an empty
query they come first among the windows and among the applications. With `false` (the default)
they rank as any other application.
