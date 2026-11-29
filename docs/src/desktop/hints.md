# Hint Assignment

The `hints` module (`daemon-wm/src/hints.rs`) gives every window a one-letter hint: its
application's key. The windows sharing a key are a family. Typing a key narrows the picker to
that family, and the switcher's own cycling then moves within it, so one key and the usual
Alt+Tab motion reach any window of an application however many are open. The same key launches
the application when no window of it is open (focus-or-launch).

## Hint Assignment

`assign_app_hints(app_ids, key_bindings, hint_keys)` returns one hint per window, in window
order: each window's key, resolved with `key_for_app()` (see [Key Selection](#key-selection)).
Every window of an application shares its key. For a window list of Firefox, Ghostty, Firefox
the hints are `f`, `g`, `f`.

An application without a key (no binding and no letter in its name) takes the first
`hint_keys` key that no other application on screen uses. When every pool key is taken, it
takes the first pool key. With `hint_keys = "asd"`, windows of `alacritty`, `org.x.123`, and
`org.y.456` receive `a`, `s`, `s`: `a` belongs to alacritty, so both letterless applications
share the `s` family.

`hint_keys` (default `"asdfghjkl"`) must be a non-empty set: configuration validation reports
an error for an empty pool or a repeated key.

## Families

`members(family, hints)` lists the windows the picker shows: the windows whose hint equals the
family's key (ignoring ASCII case), or every window when the picker is not narrowed, in window
order. The controller cycles and the renderer draws through this one function, so the rows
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

## Key Selection

`key_for_app(app_id, key_bindings)` resolves the key of each application.

### 1. Key Bindings

The `key_bindings` map in `WmConfig` maps a key to the application ID patterns it covers:

```toml
[profiles.default.wm.key_bindings.f]
apps = ["firefox", "org.mozilla.firefox"]
launch = "firefox"
```

A pattern matches an application, ignoring case, when it equals the application ID or the
application's name (the last reverse-DNS segment: `org.mozilla.firefox` is named `firefox`).
The first binding with a matching pattern supplies the key.

### 2. Mnemonic Key

Without a matching binding, `auto_key_for_app(app_id)` takes the first ASCII letter of the
application's name, lowercased:

- `com.mitchellh.ghostty` -- named `ghostty`, key `g`.
- `firefox` -- key `f`.
- `org.x.123` -- no letter, no key: the window takes a `hint_keys` key.

### Default Key Bindings

`WmConfig::default()` ships with bindings for common applications:

| Key | Applications | Launch Command |
| --- | --- | --- |
| `g` | ghostty, com.mitchellh.ghostty | `ghostty` |
| `f` | firefox, org.mozilla.firefox | `firefox` |
| `e` | microsoft-edge | `microsoft-edge` |
| `c` | chromium, google-chrome | -- |
| `v` | code, Code, cursor, Cursor | `code` |
| `n` | nautilus, org.gnome.Nautilus | `nautilus` |
| `s` | slack, Slack | `slack` |
| `d` | discord, Discord | `discord` |
| `m` | spotify | `spotify` |
| `t` | thunderbird | `thunderbird` |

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
