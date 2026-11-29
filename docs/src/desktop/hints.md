# Hint Assignment

The `hints` module (`daemon-wm/src/hints.rs`) gives every window a one-letter hint: its
application's key. Typing a key narrows the picker to that key's family, and the switcher's own
cycling then moves within it, so one key and the usual Alt+Tab motion reach any window of an
application however many are open. The same key launches the application when no window of it
is open (focus-or-launch).

## Hint Assignment

`assign_app_hints(app_ids, key_bindings, hint_keys)` returns one hint per window, in window
order. Every window of an application shares its key.

1. A bound application (one a binding in `key_bindings` covers, see
   [Key Bindings](#key-bindings)) takes the first covering key in key order.
2. The key of every binding that can act is reserved, so typing it always means its binding: a
   binding with a `launch` command (typed with no window open, it stages the launch), or one
   covering a window on screen. A binding that can do neither (a role whose desktop names no
   application, a focus-only application that is not open, a key turned off) leaves its key
   free.
3. The unbound applications on screen take keys in name order, not window order, so recency
   never reshuffles them. First each takes the first letter of its name (the last reverse-DNS
   segment, lowercased) that is not taken: its initial, else its next free letter.
4. Each application left without a free letter takes the first free `hint_keys` key, else the
   first pool key, shared.

| Windows | Bindings | Hints |
| --- | --- | --- |
| `firefox`, `com.mitchellh.ghostty`, `firefox` | none | `f`, `g`, `f` |
| `foot` | `f` launches Firefox | `o`: `f` stays Firefox's |
| `gnome-maps`, `gimp` | none | `n`, `g`: `gimp` sorts first and takes `g` |
| `calibre` | `c` covers Chromium, no launch, Chromium not open | `c` |
| `alacritty`, `org.x.123`, `org.y.456` (`hint_keys = "asd"`) | none | `a`, `s`, `d` |

`hint_keys` (default `"asdfghjkl"`) must be a non-empty set: configuration validation reports
an error for an empty pool or a repeated key.

## Families

`members(family, app_ids, hints, key_bindings)` is the one definition of a family: the windows
hinted with the key (ignoring ASCII case) and the windows its binding covers, or every window
when the picker is not narrowed, in window order. A window hinted with an earlier key is still
in a later key's family when that key's binding covers it: with the terminal role resolved to
Ghostty, Ghostty windows show `g` and are both the `g` and the `t` family. The controller
cycles through these windows and sends them to the overlay as the rows it draws, so the rows
drawn are the rows cycled and the highlighted row is the window a commit activates.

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
| A key without windows, with a launch | Narrowed; shows `Launch <command>` | Unchanged; the launch is staged |
| A key without windows or launch | Unchanged | Unchanged |

The modifier release or Enter commits the selection, or the staged launch. With twelve Edge
windows open, Alt+Space then `e` narrows to Edge at the most recent one, and each further Tab or
`e` moves to the next Edge window in recency order.

## Key Bindings

The `key_bindings` map in `WmConfig` maps a key to the applications it covers and what it
launches:

```toml
[profiles.default.wm.key_bindings.f]
apps = ["firefox", "org.mozilla.firefox"]
launch = "firefox"
```

A pattern of `apps` covers an application, ignoring case, when it equals the application ID or
the application's name (`org.mozilla.firefox` is named `firefox`). Every key is exactly one
character: configuration validation reports an error for any other.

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
| `v` | code, Code, cursor, Cursor | `code` |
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
2. The overlay shows the staged intent (`Launch <command>`).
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
