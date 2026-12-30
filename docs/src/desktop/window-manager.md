# Window Manager Daemon

The `daemon-wm` process implements a Wayland overlay window switcher with mnemonic letter hints,
application launching, and inline vault unlock. It runs a single-threaded tokio runtime
(`current_thread`) connected to the IPC bus as a `BusClient`, plus two OS threads: the overlay
(`overlay-sctk`) and the window list poll (`wm-winlist-poll`).

## Event Loop

`main.rs` drives a `core_daemon::EventLoop`. Each iteration wakes for one of:

| Wake | Source | Handling |
| --- | --- | --- |
| `Wake::Message` | IPC bus | `Runtime::message`: overlay activations, `InputKeyEvent`, `WmListWindows`, `WmActivateWindow`, `WmHints` |
| `Wake::Own(Local::Overlay(Some(event)))` | Overlay thread | `Runtime::overlay_event`: keyboard events, dismissal |
| `Wake::Own(Local::Overlay(None))` | Overlay thread exited | `Runtime::overlay_died`: discard the activation, release the keyboard, schedule a respawn |
| `Wake::Own(Local::Respawn)` | Respawn timer (2 s) | `Runtime::respawn_overlay`: a new overlay thread |
| `Wake::Own(Local::Deadline)` | `controller.next_deadline()` | `Event::DwellTimeout` |
| `Wake::Own(Local::Reply(event))` | An awaited daemon-launcher reply (`Pending`) | The launch's `Event::LaunchResult`, or the search's `Event::LaunchMatches` |
| `Wake::Own(Local::CompositorLost)` | Window list poll thread | The daemon stops with an error; systemd restarts it |
| `Wake::ConfigReloaded` | Configuration watcher | `Runtime::reconfigure`: new `WmConfig`, new theme, `ConfigReloaded` announced |
| `Wake::Shutdown` | SIGTERM/SIGINT | The overlay thread quits; `DaemonStopped` announced |

`serve::Respawns::next` orders the daemon's own sources: a lost compositor first, then the
pending respawn while the overlay thread is dead (otherwise its next event), then the
controller deadline. An overlay thread that dies more than 5 times within 2 minutes stops the
daemon for a systemd restart. A bus connection loss is an error from the event loop and stops
the daemon the same way.

## Controller State Machine

The `OverlayController` (`controller.rs`) is the single owner of all overlay state, timing, and
decisions. `Runtime::handle` feeds it an `Event`, and `Runtime::execute` performs the returned
`Command` list in order. The controller performs no I/O.

### Phases

- **Idle** -- Nothing happening. No overlay visible, no timers running.
- **Armed** -- The overlay surface is mapped but draws nothing, holding keyboard exclusivity.
  The controller waits for a modifier release (quick-switch) or the dwell deadline (Picking).
  Carries `entered_at`, the `Snapshot`, `selection`, `family`, `dwell_ms`, and an optional
  pending `LaunchRequest`.
- **Picking** -- The picker is visible. The user cycles through the windows or types an app
  key to narrow them to its family. Carries the `Snapshot`, `selection`, `family`, an optional
  pending launch, `reveal` (while `?` shows the assigned hints, the selection before it did), and
  `held` (the shortcut's modifier is still held: its release is still to come).
- **Searching** -- `/` was typed: the picker searches ([Search](#search)). Carries the
  `Snapshot`, the `search::Search` (query, merged rows, answered applications, selection,
  launch query serial, deferred commit), the picker state it returns to (`PickerState`:
  selection, family, reveal, held), and `recall`, the earlier query ↑ recalled.
- **Help** -- `??`: Open Sesame's help ([Help](#help)), and the `PickerState` it returns to.
- **Launching** -- A `LaunchExecute` request is in flight to `daemon-launcher`.
- **LaunchError** -- A launch failed. The overlay shows the reason; Enter retries the
  `LaunchRequest` it keeps, any other key dismisses.
- **Unlocking** -- Vault unlock in progress: `profiles_to_unlock`, `current_index`,
  `password_len`, `unlock_mode` (`Resolving`, `Password`, `Verifying`),
  and the `LaunchRequest` retried after unlock.

In Armed and Picking, `selection` indexes every entry of the snapshot (its windows, then its
launches) and `family` is the app key the picker is narrowed to (`None` for every window).

### Events

| Event | Source | Description |
| --- | --- | --- |
| `Activate` | IPC `WmActivateOverlay` | Forward activation (Alt+Tab) |
| `ActivateBackward` | IPC `WmActivateOverlayBackward` | Backward activation (Alt+Shift+Tab) |
| `ActivateLauncher` | IPC `WmActivateOverlayLauncher` | Launcher mode (`[global] launcher_key`, default Alt+Space) |
| `ActivateLauncherBackward` | IPC `WmActivateOverlayLauncherBackward` | Launcher mode, backward (launcher key with Shift) |
| `ModifierReleased` | Overlay keyboard or IPC `InputKeyEvent` | The last cycle modifier (Alt, Super, Control) released |
| `Char(char)` | Overlay or IPC key event | An app key typed (alphanumeric characters are kept), `?`: the assigned hints, then help, or `/`: search; while searching, query text in any script |
| `Hint(char)` | Overlay or IPC key event with Control | An app key typed with Control: as the key in the picker, straight to its app from a search or help |
| `LaunchMatches { serial, matches }` | Search executor | daemon-launcher's answer to the launch query `serial`, `None` without one |
| `Backspace` | Overlay or IPC key event | Backspace: widen to every window, then hide the assigned hints; while searching, delete the query's last character, or leave the search; in help, back |
| `SelectionDown` / `SelectionUp` | Overlay or IPC key event | Arrow navigation; ↑ on an empty search recalls an earlier query |
| `Confirm` | Overlay or IPC key event | Enter |
| `ConfirmNewInstance` | Overlay or IPC key event with Control | Control+Enter: the selected row's application launched again ([New Instance](#new-instance)) |
| `Forget` | Overlay or IPC key event with Shift | Shift+Delete: forget the selected row's choice for the query |
| `Escape` | Overlay or IPC key event | Clear a search's query, leave help, else dismiss |
| `Dismiss` | Stale activation, lost focus | Dismiss whatever is shown |
| `DwellTimeout` | Controller deadline | Dwell expired |
| `LaunchResult` | Launch executor | The `LaunchOutcome` of a request |
| `UnlockStatus` | Unlock executor | Where a vault's unlock stands: `Unlocked`, `NeedsPassword { error }`, or `Failed { message }` |

The four activations are `core_types::OverlayRequest`, the one definition of each request's bus
event, shortcut id (the `sesame wm overlay` fast-path datagram and the GlobalShortcuts portal id),
description, `sesame` command arguments, and shortcut (`OverlayRequest::trigger`). The shortcuts
reach daemon-wm through the session's keybinding backend ([Linux
Platform](../platform/linux.md#overlay-shortcuts)).

### Transitions

```text
Idle ──Activate──> Armed ──DwellTimeout──> Picking (held)
                     |                        |
                     |──Activate──> Picking   |──Activate──> Picking (selection cycles)
                     |                        |
                     |──Char / Selection──> Picking
                     |                        |──?──> Picking (assigned hints) ──?──> Help
                     |──/──> Searching        |──/──> Searching
                     |                        |──ModifierReleased──> Idle (activate selection),
                     |                        |    or, the assigned hints shown, Picking (released)
                     |                        |──Confirm──> Idle (activate selection)
                     |                        |──ConfirmNewInstance──> Launching (new instance)
                     |                        |──Escape──> Idle
                     |
                     |──ModifierReleased──> Idle (quick-switch or selection),
                     |    or, no window, Picking (released)
                     +──staged launch + ModifierReleased / Confirm──> Launching

Picking (released) ──app key──> Idle (its window) or Launching (its app): one commit

Searching ──Char / Backspace──> Searching (query changed, top row selected)
Searching ──Selection / Activate──> Searching (selection moves; ↑ on an empty query recalls)
Searching ──LaunchMatches(latest serial)──> Searching (rows merged again), or the deferred commit
Searching ──Confirm / ConfirmNewInstance, latest query answered──> Idle (the row's window)
                                                                  or Launching (its app)
Searching ──Confirm / ConfirmNewInstance, latest query awaited──> Searching (deferred)
Searching ──Hint──> Idle or Launching (the app the key names)
Searching ──Forget──> Searching (the choice forgotten, the query asked again)
Searching ──Backspace on an empty query──> Picking (as it was)
Searching ──ModifierReleased──> Searching (nothing commits)
Searching ──Escape──> Searching (query cleared), on an empty query Idle

Help ──? / Backspace / Escape──> Picking (as it was)
Help ──app key, Hint──> Idle or Launching (the app the key names)

Launching ──LaunchResult(Launched)──> Idle
Launching ──LaunchResult(VaultsLocked)──> Unlocking
Launching ──LaunchResult(other)──> LaunchError ──Confirm──> Launching (retry)
                                               ──any other key──> Idle

Unlocking ──UnlockStatus(Unlocked)──> next profile or Launching (retry)
Unlocking ──UnlockStatus(NeedsPassword)──> password prompt (with the error, if any)
Unlocking ──UnlockStatus(Failed)──> LaunchError
Unlocking ──Escape──> Idle
```

An activation in Help, Launching, LaunchError, or Unlocking is ignored.

### Snapshot

A fresh activation builds a `Snapshot` that carries all window data through the overlay
lifecycle:

1. MRU entries for windows that no longer exist are pruned.
2. The window list is MRU-ordered (`mru::reorder`) and truncated to `max_visible_windows`
   (default 20).
3. The origin, the window the compositor reports focused, is moved to the last index. With no
   focused window (an empty workspace) there is no origin, and the most recently used window is
   the quick-switch target.
4. Badges are computed with `hints::badges` (see [Hints](hints.md#badges-and-keys)), parallel
   to the window list, from the key bindings the Runtime passes: each binding completed from
   what daemon-launcher last resolved (`WmConfig::with_resolved`), and the dynamic keys of the
   open applications (`hints::KeyRegistry`, in the order the window list poll first saw each
   open).
5. After the windows, one entry per launch a key would stage (`hints::launch_keys`, see
   [Assigned Hints](hints.md#assigned-hints)), its badge every key that stages it.
6. Those key bindings are copied for families and focus-or-launch, and, with `pinned_first`,
   the applications they launch are the search's pins (`pins_of`).
7. A launcher activation (Alt+Space) marks the snapshot `launcher`: its card has the input
   line, and it activates with no window. Its dwell, quick-switch, and release are the
   switcher's.

Every entry is drawn as one `PickerRow` (`Snapshot::entry_row`): its badge, its app name
(`hints::display_name`), its title (a launch, having no window, names the application), and
whether it launches. A search shows these same rows ([Search](#search)).

The snapshot reads recency and writes none: the MRU stack is the compositor's focus history,
recorded from its activation reports (see [MRU Stack](#mru-stack)), so the window focused before
the current one is the quick-switch target however focus moved.

Keyboard actions only update the selection, the family, and the assigned hints shown. Every
card the overlay draws is one `Command::ShowPicker(PickerView)` (`Snapshot::show`): the rows
the controller computed (`Snapshot::rows`: the family's windows by the [family
rule](hints.md#families), then, with `?`, its launches), the selected row's index among them,
what the card says without a row (the staged launch, `Launch <command>`; a family without
windows; or no window), the family key (its rows' badges take the matched colors), and the
input line at the top of the card (`InputLine`: `?` for the assigned hints, `›` and the key
narrowed to, or the commands it takes, for the launcher; none in the Alt+Tab picker). The
highlighted row is the one a release or Enter commits: one commit, `OverlayController::commit`
of a `Target` (a window, or a launch), the picker's `Target::of_picker` (the staged launch, then
an assigned hint's launch row, otherwise the window), the search's `Target::of_search`, and an
app key's `Snapshot::hint_target` (the family's most recent window other than the origin, else
the binding's launch) alike.

Before every activation, `Runtime::activate` asks the poll thread for a fresh window list,
waiting up to 200 ms (`FRESH_WINDOWS_WAIT`) so windows closed since the last poll are not
offered. A fresh activation (from Idle) also re-reads the theme (dark/light, accent, and
frosted-glass changes apply without a restart) and, within the same wait, asks daemon-launcher
which application each desktop role resolves to (`LaunchDefaultApps`, see [Default
Applications](../launch/desktop-entries.md#default-applications)), so a default changed in the
desktop's settings applies at the next activation. Without an answer in time the previous
resolution stands; before the first answer, role keys have no application.

## Families

Typing an app key with the shortcut held narrows the picker to that key's family and selects its
most recent window other than the origin (`Snapshot::family_entry`). Every later motion -- the
same key again, a reactivation, `SelectionDown`/`SelectionUp` -- steps within the family the
picker is narrowed to (`Snapshot::step`), wrapping. Another key switches family; Backspace widens
back to every window and keeps the selection. `?` shows the assigned hints as rows after the
windows, which every motion then steps through too; Backspace hides them. [Hints](hints.md#families)
lists each input's effect.

## Launcher Command Line

The launcher (Alt+Space) is the Alt+Tab picker with an input line, a command line rather than a
text field, naming its activators (`hint · / search · ? hints · ?? help`). Its dwell,
quick-switch, cycling, and release are the switcher's: the release commits the selection in the
plain picker. An activator pressed while the shortcut is held disarms the release commit: `?`
(the assigned hints, then help) and `/` (search). Released there, the card persists (`held:
false`), and an app key goes straight to its app in one commit (`Snapshot::hint_target`): its
window focused when one is open, its binding's launch otherwise. Whether the release commits is
the mode the card is in when it comes, not a latch: Backspace back to the plain picker while the
shortcut is held arms it again. With no window to switch to, the release has nothing to commit and
the card persists too. Shift is the backward direction, as with Alt+Tab. Until `/`, letters are
commands, never text.

With Control held, an app key (`Event::Hint`) goes to its app from a search or help too, though
the query has filtered it out; in the picker it is the key itself. An app key commits a switch,
which records no usage.

## Help

`?` with the assigned hints shown opens Open Sesame's help (`Phase::Help`, `??` on its input
line): a row per command, its keys in the badge, what it does and its command-line twin in the
title (`HELP`). An app key still goes to its app; `?`, Backspace, and Escape return to the
picker as it was; Enter and the release commit nothing.

## Search

`/` in the picker (Armed or Picking, so also straight after Alt+Tab) searches windows and
applications by name (`search::Search`):

- **Windows** are matched in daemon-wm on two fields, the app name (`hints::display_name`), then
  the title, each with its rank key (`core_fuzzy::RankKey`), each window's usage the standing of
  the application its app id resolves to. Until daemon-launcher answers, and for an app id
  resolving to no one application, a window has no usage.
- **Applications** are daemon-launcher's: each query is sent as `LaunchQuery` (up to 50
  results, `search::MAX_LAUNCHES`, the configured default profile's usage, and the windows' app
  ids, each once) through `Command::SearchLaunches`. The answer brings the applications, each
  with the rank key daemon-launcher ranked it by (`LaunchResult::rank`, a `MatchRank`), and,
  for each app id resolving to one application (`Catalog::resolve`), its standing
  (`AppStanding`: how often it was chosen for the query, its frecency). It is awaited beside
  the daemon's other events (`search_pending`, 1-second `SEARCH_REPLY_TIMEOUT`) and fed back
  as `Event::LaunchMatches`.
- **Rows** are one ranking (`Search::merge`): windows and applications ordered by the one order
  of their rank keys (`RankKey::order`: tier, pinned, chosen, field rank, position, score). An
  application whose windows are open is those windows: its launch row is dropped, and each of
  its windows ranks by the better of its own key and the application's, so an open application
  is found by everything its launch is found by and reached as its window. Keys that tie put
  windows before applications, windows by recency, applications in daemon-launcher's order. A
  window's row is its picker row with the characters the query matched; windows are matched on
  the text those rows show, so the matched characters are the characters drawn. An
  application's row has the badge of its windows' ids (`hints::badge`, the picker's one badge
  rule; `hints::UNKEYED` without a key), its name, and the characters matched
  (`LaunchResult::name_matches`), drawn in the accent color, and the `↗` mark of a launch.
- **An empty query** has no match signal: every window by recency, then the applications that
  are not open and have usage, by frecency (daemon-launcher answers an empty query by frecency
  alone; an entry without usage scores exactly 1). With `pinned_first`, the pinned windows and
  applications come first among their kind.
- **The input line** holds `/`, the query, the top row's completion (the rest of its name when
  the query starts it, ignoring case; otherwise its name after a dash; `Search::completion`),
  and the counts, items matched of items searched, marked `⋯` while the latest query awaits its
  answer. Without a row the card says nothing matches.

Every launch query carries a serial (`OverlayController::serial`, one per query), and
`Search::answer` takes only the answer to the latest one asked: an answer that later typing
overtook is dropped, never drawn. While a query that extends the previous one awaits its answer,
the previous query's applications stay among the rows, so they do not flicker away at each
keystroke (nucleo narrows an appended pattern alike); any other edit drops them. Standings are
dropped until the new query's own answer arrives, so no window is ranked by another query's
usage.

Typing selects the top row, and an answer that re-ranks the rows keeps the top row selected.
Once the selection is moved, it stays on its window or application through an answer (zed's tab
switcher keeps it on its item), and falls back to the row it was at, or the last, when that
item is gone. Enter while the latest query awaits its answer (`Search::is_awaiting`) is
deferred and commits when the answer arrives, or when the query goes unanswered at
`SEARCH_REPLY_TIMEOUT` (zed's picker confirms on the latest matches): a commit never takes a row
of an earlier query's ranking.

| Input | Effect |
| --- | --- |
| Characters, in any script, including space, `?`, `/`, and app keys | Appended to the query; the top row is selected |
| Control with an app key | Goes to the app the key names, though the query filtered it out; records no choice |
| Backspace | Deletes the query's last character; on an empty query returns to the picker as it was |
| Down / Up | Next / previous row, wrapping (the picker's step, `Direction::step`) |
| Up on an empty query, or on one recalled | The query committed before it (`OverlayController::history`, the latest 50, each once) |
| Alt+Tab / Alt+Shift+Tab (reactivation) | Next / previous row |
| Enter | Commits the selected row, once the latest query is answered |
| Control+Enter | The selected row's application launched again ([New Instance](#new-instance)), once the latest query is answered |
| Shift+Delete | Forgets the selected row's application's choices for the query (`Command::ForgetChoice`, `LaunchForget`, awaited), then asks the query again |
| Escape | Clears the query; on an empty query dismisses the overlay |
| Modifier release | Nothing: the query is typed with the shortcut let go |

A key is query text in a search, never a commit, and no commit depends on a row's position:
what a row commits is what it shows. Committing an application launches its entry with the tags
and arguments of the binding that configures its key's launch (`hints::launch_binding`: the
first, in key order, with a launch that covers its windows), and sends its query
(`LaunchExecuteRequest.query`). Committing a window activates it and, for a query with words,
sends its app id and the query (`Command::RecordChoice`, `LaunchChoice`), an advisory request
nothing waits for. Either way daemon-launcher records the application as used and as chosen for
the query, so it ranks first, its windows and its launch alike, the next time the query or a
shorter query it begins is typed ([Frecency and Query
Choices](../launch/desktop-entries.md#frecency-and-query-choices)). A window whose app id
resolves to no one application records nothing, as GNOME Shell saves no usage of a window
matched to no application. Switching by Alt+Tab or a hint key records no use: as zed's command
palette counts only what is run from it, usage ranks what is searched for. Every launch, a key's
and a search's, is built by one constructor (`launch_request`).

## New Instance

Control+Enter launches the selected row's application again, in the picker and in a search: a
window's application by the launch of the binding that launches it (`hints::launch_binding`),
else by the window's app id, which daemon-launcher resolves; a search's launch carries its query.
Open Sesame does not decide what a second launch does; the application does, as it does for any
second start:

- An application that opens windows on a second start opens another: a browser (Firefox,
  Chrome, Edge) or a terminal hands the request to its running instance, which opens a new
  window.
- A single-instance application (System Monitor, Disks, Calculator, and most GTK and
  libadwaita applications, which hand a second start to the running instance over D-Bus)
  brings its window forward, focused by the launch's activation token: the same as Enter.
- An application with no single-instance handling starts a second, independent instance.

The launch is reported as any launch is, the overlay dismissed, and recorded as a launch (and,
from a search, a choice for the query). The desktop entry's `SingleMainWindow` is not read: an
application that refuses a second start is its own report.

## Quick-Switch

On `ModifierReleased` in Armed, the controller activates `initial_forward()` (the MRU previous
window) when all of these hold:

1. Less than `dwell_ms` has elapsed since `entered_at`.
2. No app key has been typed (the picker is not narrowed).
3. The selection has not moved from `initial_forward()`.

Otherwise it activates the current selection. A fast Alt+Tab or Alt+Space release therefore
switches to the previous window without the picker ever drawing; with no window to switch to, the
card is shown, released ([Launcher Command Line](#launcher-command-line)).

## Dwell

`controller.next_deadline()` returns `entered_at + dwell_ms` in Armed. `dwell_ms` (default 250) is
the one dwell of every shortcut, Alt+Tab and Alt+Space, forward and backward: a practiced release
inside it switches without the card interrupting. The launcher activates even with no windows; the
switcher requires at least one.

At the deadline, `on_dwell_timeout()` enters Picking and shows the picker.

## Reactivation

An activation while Armed or Picking (a repeated Alt+Tab or launcher key the compositor
intercepted) moves the selection one step in its direction within the family the picker is
narrowed to (every window when it is not), wrapping, enters Picking, and emits
`Command::ResetGrace` so the overlay's modifier grace period restarts (the shortcut's modifier
is still held). The restart keeps the activation's confirmed keyboard source (compositor or IPC)
and its last input; only the grace and timeout clocks start again. The advance is timestamped:
one `SelectionDown`/`SelectionUp` within 100 ms (`REACTIVATION_DEDUP`) is the same keystroke
arriving through the keyboard and is suppressed.

## Staged Launch

When a typed key has no open window and its binding has a `launch` command
(`hints::binding_for_key`), the controller narrows to the key's empty family, stages a
`LaunchRequest` (command, tags, launch args), and shows the picker with the staged launch named
on its card (`Launch <command>`). The launch is not executed yet:

- **ModifierReleased** or **Confirm** with a staged launch enters Launching and emits
  `Command::ShowLaunching` (the card of the launch: the application's row, its badge and name,
  marked launching, `launching_view`) and `Command::LaunchApp`.
- A key with open windows replaces the staged launch with its family; Backspace cancels it.
- **Escape** dismisses the overlay.

`Runtime::launch_app` releases the keyboard grab and sends `LaunchExecute` under the configured
default profile. The outcome is awaited beside the daemon's other events (`launch_pending`), for
`core_types::LAUNCH_REPLY_TIMEOUT`, and fed back as `Event::LaunchResult`. A request that ends
without the launcher's outcome is `LaunchOutcome::NotLaunched(LaunchFailure::Unconfirmed)`: it may
have been delivered.

## Overlay Thread

`surface::wayland::spawn_overlay` starts the `overlay-sctk` thread, themed and laid out from
`WmConfig`. The daemon sends it `OverlayCmd` over `std::sync::mpsc` and receives
`OverlayEvent` over a tokio channel (capacity 64).

### Layer-Shell Surface

`OverlayApp::recreate_layer_surface` creates a `zwlr_layer_shell_v1` surface:

- `Layer::Overlay`, namespace `sesame`, anchored to all four edges, exclusive zone `-1`.
- Keyboard interactivity `None` and an empty input region while hidden or armed, so the
  surface takes no input until it is shown.
- An `ext_background_effect_surface_v1` object for blur when the compositor offers
  `ext_background_effect_manager_v1`.

### Loop

`run_sctk_overlay` repeats until `Quit`, a dropped command channel, or a failed Wayland
connection:

1. Flush requests, poll the display fd for up to 4 ms (`POLL_TIMEOUT`), read, and dispatch.
2. Apply every queued `OverlayCmd`.
3. Poll the activation (modifier release, stale activation).
4. Render when the view changed.

Without `wl_compositor` or `wl_shm` the thread ends. Without a layer shell it runs a stub loop
that answers activations with `Dismiss` and `HideAndSync` with `SurfaceUnmapped`, so the daemon
never waits on a surface that does not exist.

### Views

The overlay shows one `View`: `Hidden`, `Border` (armed: an invisible surface holding the
keyboard), `Picker`, `Launching`, `LaunchError`, `UnlockPrompt`, or `UnlockProgress`.

| Command | Effect |
| --- | --- |
| `ShowBorder` | Starts an activation, view `Border`, keyboard `Exclusive` |
| `ShowPicker(PickerView)` | View `Picker`: its rows (`PickerRow`: badge, app name, title, the matched ranges of each, whether it launches), the selected row, the empty text, the family key, and the input line (`InputLine`: mode, text, ghost, status). The first picker of an activation starts one when none runs and rearms the release; a picker replacing one shown is input, which neither rearms the release (a release already reported does not commit again) nor lets an IPC keyboard's idle timeout dismiss |
| `ShowLaunching(PickerView)` | View `Launching`: the card the controller built, the launched application's row marked launching |
| `ShowLaunchError` | The launch failed, drawn as the card (`render_frame::state_view`): its input line says so, with `⏎ retry · ⎋ dismiss`, the reason as its text |
| `ShowUnlockPrompt` / `ShowUnlockProgress` | Unlock states, drawn as the card: the input line holds one dot per character (the prompt receives `password_len`, never password bytes), the card's text the profile or the last attempt's error |
| `Hide` | View `Hidden`: keyboard `None`, empty input region, no blur |
| `HideAndSync` | `Hide`, then `SurfaceUnmapped` to the daemon |
| `ResetGrace` | Restarts the activation's grace period |
| `ConfirmKeyboardInput` | Keyboard input arrives over IPC this activation |
| `Reconfigure { theme, columns, reply }` | New renderer settings, redraw; acknowledged on `reply` when given (a configuration application) |
| `Quit` | The thread ends |

`Runtime::hide_and_sync` releases the keyboard grab, sends `HideAndSync`, and waits up to
5 seconds (`UNMAP_TIMEOUT`) for `SurfaceUnmapped` before a window is activated, so the window
activated next receives focus from an overlay already gone.

### Activation Polling

`poll::Activation` tracks the keyboard source of one activation (`Unconfirmed`, `Compositor`,
or `Ipc`) and reports at most one end:

- No key event within 3 seconds (`STALE_ACTIVATION_TIMEOUT`): `Dismiss`. While unconfirmed,
  the overlay re-requests exclusive keyboard focus on every poll.
- IPC keyboard but no input within 30 seconds (`IPC_IDLE_TIMEOUT`): `Dismiss`.
- Compositor keyboard, past the 150 ms grace period (`MODIFIER_POLL_GRACE`), no cycle
  modifier held: `ModifierReleased`. This catches a release made before keyboard focus arrived.
  A cycle modifier held again rearms the release.

The cycle modifiers are Alt, Super, and Control (`core_types::keysym::CYCLE_MASK`); Shift only
reverses the direction. The keyboard handler tracks whether one is held (`cycle_held`):

- **Enter**: from the keys pressed as focus arrives.
- **Modifiers**: from the compositor's modifier state. The update that leaves no cycle modifier
  held reports `ModifierReleased` at once. The modifier state is the one source of the release:
  releasing Alt while Super is still held ends nothing.
- **Leave**: nothing is held. Losing focus while a view is shown dismisses the overlay
  (`Dismiss`): the release that ends the cycle can no longer reach it.

The overlay keyboard and IPC report one release under one deduplicator key (`CYCLE_END`),
whichever modifier was released last; a release outside Armed and Picking commits nothing, so a
search stays open once the shortcut is let go, and the picker it returns to is released.

### Scale and Buffers

The output scale comes from SCTK's `scale_factor_changed` (the preferred buffer scale on
`wl_surface` v6, the largest output scale otherwise). The buffer is the configured logical size
times the scale, in a shm `SlotPool` resized with the surface.

## Rendering

`render::Canvas` draws one frame on a transparent `tiny_skia::Pixmap` (tiny-skia zero-fills
it, so the Armed view draws nothing). Each view returns the card it drew:

- **The card** (`Canvas::picker`, every view: the window rows, a family, the assigned hints, a
  search, help, a launch, an unlock): a centered card. Its input line, when the view has one,
  takes the first row's place: the mode in `text_matched`, the text typed, the ghost after it
  dimmed, and the status at the card's right, the text and ghost ellipsized to the room left.
  Then one row per `PickerRow`: the badge on the left, every key that selects the window or
  launches the application (the matched colors for a narrowed family's rows), then the app name
  column (`show_app_id`) and the title column (`show_title`, ellipsized), the characters a
  search matched drawn bold in `text_matched` (`render::text::Marks`, shaped as cosmic-text rich
  text), and `↗` at the right of a row that launches. The selected row gets the selection wash.
  The card holds at most the rows that fit 80% of the screen height (`Layout::max_rows`, the
  input line counted); with more, it shows the rows from the first while the selected row fits,
  else the rows ending at it, so the selection is always in view. Without a row the card shows
  the view's empty text, ellipsized (`Launch <command>` for a staged launch, what matched
  nothing for a search, a launch's failure, the unlock's profile or error). Nothing is drawn
  outside the card.

Layout metrics (`render::layout::Layout`) follow a 4-point grid in logical pixels -- padding 20,
row height 48, row spacing 8, badge 48x32 with radius 8 (every badge widened to fit the longest
badge of the rows drawn, plus padding), app column 180, text 16, column gap 16, card outline
1 -- scaled by the output scale. Text is shaped and rasterized with cosmic-text
(`FontSystem`, `SwashCache`) in the theme's font family.

`render_frame::present` attaches the ARGB8888 buffer, sets the buffer scale and damage, sets the
blur region behind the drawn card (converted to surface-local logical coordinates), and commits
once: the blur region is double-buffered state applied by that same commit.

### Theme

`OverlayTheme` holds `card_background`, `card_border`, `text_primary`, `text_secondary`,
`badge_background`, `badge_text`, `badge_matched_background`, `badge_matched_text`,
`text_matched` (a search's matched characters), `selection_highlight`, `corner_radius`, and
`font_family`. `OverlayTheme::from_config` builds
it in priority order:

1. **COSMIC system theme** (`platform_linux::cosmic_theme::CosmicTheme`): primary, accent,
   and secondary component colors, the medium corner radius, and the interface font. The card
   is translucent so the compositor blur shows through: the theme's blurred alpha when frosted,
   half opacity otherwise.
2. **Configuration**: each `WmConfig` color set to other than its default overrides the theme
   (`card_color`, `border_color`, `text_color`, `hint_color`, `hint_matched_color`).
3. **Defaults** when no COSMIC theme is available.

Colors are CSS hex (`#RRGGBB` or `#RRGGBBAA`) parsed by `Color::from_hex`.

## MRU Stack

`mru::MruStore` keeps the most-recently-used window stack in the file `Layout::mru_file`
names: one window ID per line, most recent first, capped at 64 entries.

It has one writer: `winlist::record_activations` saves each window the compositor backend
reports activated ([Linux Platform](../platform/linux.md#activation-reports)), in order, from
the window focused when the backend connects onward. Every focus change is recorded, whether by
pointer, keyboard shortcut, a newly mapped window, a workspace switch, or daemon-wm's own
activation. The file persists history across daemon restarts; COSMIC window IDs are stable
across them.

- `load()` reads under a shared `flock`; a missing file is an empty stack.
- `save(target)` moves `target` to the top under an exclusive `flock`.
- `prune(live_ids)` drops entries for windows that no longer exist.
- `reorder(windows, get_id, state)` sorts by stack position; windows not in the stack keep
  their compositor order after the tracked ones.

The stack orders the overlay and is not authoritative: `MruStore` logs I/O failures and
degrades to an empty stack or an unchanged file.

## Inline Vault Unlock

A launch denied with `LaunchDenial::VaultsLocked { locked_profiles }` enters Unlocking without
dismissing the overlay, keeping the `LaunchRequest` for the retry.

1. **Resolve** (`Command::ResolveUnlock`): `Runtime::resolve_unlock` shows "Authenticating"
   and runs the unlock loop of [Factor Architecture](../authentication/factor-architecture.md#the-unlock-loop):
   it asks `daemon-secrets` which factors the vault still requires (`VaultAuthQuery`,
   5-second `QUERY_TIMEOUT`), looks each one up (`AuthDispatcher::backend`), and submits
   every factor that needs no interaction (the SSH agent) as a `FactorSubmit` (30-second
   `FACTOR_TIMEOUT`) under the vault's keying (`core_auth::VaultMetadata::load_keying`). The
   platform keyring factor is submitted by daemon-launcher (`KeyringUnlockRequest`, 2-minute
   `KEYRING_TIMEOUT`: the keyring's own unlock prompt may wait for the user), because the
   credential store is on the session D-Bus bus, which this daemon's sandbox does not grant.
   `daemon-secrets` applies the vault's auth policy. The result is an `Event::UnlockStatus`:
   - `Unlocked` when a submission completed the unlock (or the vault already was unlocked);
   - `NeedsPassword` when a remaining factor is the password;
   - `Failed` when the vault requires a factor the overlay cannot provide (no backend, or a
     hardware touch), its metadata or enrollment is unreadable, or no factor is available. The
     overlay shows the message as a launch error.
2. **Password**: the controller enters `Password` and shows the prompt. Characters go to the
   runtime's `SecureVec` password buffer; the overlay receives only the length.
3. **Submission** (`Command::SubmitPasswordUnlock`): `Runtime::submit_password_unlock` shows
   "Verifying", moves the buffer into `core_auth::PasswordBackend` (the runtime keeps an
   unallocated one), unwraps the master key, and submits it as a factor. A password that does not
   unwrap the key shows the prompt again with "Wrong password"; a factor `daemon-secrets`
   rejects shows its reason. An accepted password of a vault whose policy requires more
   factors resolves the remaining factors (step 1) instead of reporting a wrong password.
4. **Next profile**: after each unlock the next locked profile starts at step 1. A status for
   any profile but the one being unlocked is ignored.
5. **Retry**: with every profile unlocked, the controller emits `Command::ActivateProfiles`
   (`ProfileActivate` per profile, 10-second `ACTIVATE_TIMEOUT`) and `Command::LaunchApp` with
   the original request.

Escape in Unlocking zeroizes and releases the password buffer and dismisses the overlay. The
password buffer is allocated in secure memory at the first character of an entry
(`Runtime::password_char`, `SecureVec::try_for_password`), moves into the password backend at
submission, and never leaves the daemon thread: the daemon holds protected memory for a password
only while one is entered. Protected memory with no room for it is shown in the prompt.

## Keyboard Input

Key events arrive from two sources:

1. **The overlay keyboard**: the layer surface's SCTK `KeyboardHandler` while it holds
   exclusive focus, sent as `OverlayEvent`s. A key means what the modifiers the compositor
   reports held make it (`keyboard::pressed`): with Control, a letter or digit is its app key
   (`Hint`, from the keysym's character, lowercase) and Enter `ConfirmNewInstance`; with Shift,
   Delete is `Forget`. A held key repeats the events of its press.
2. **IPC `InputKeyEvent`**: `daemon-input` forwards evdev key events while this daemon holds a
   grab. `ipc_keys::map_ipc_key_to_event` maps X11 keysyms (`core_types::keysym`) and the
   event's modifier mask to the same controller events; Tab is ignored (cycling comes from
   reactivation). Of releases only the one that ends the cycle counts: a cycle modifier released
   with no other cycle modifier in the event's mask (`keysym::ends_cycle`).

Both pass through one `KeyDeduplicator` (8 recent entries, 50 ms window, direction-aware), keyed
by one identity of the controller event (`ipc_keys::key_identity`: a character, typed or an app
key, by its code point; Enter alike with or without Control; the cycle's end as `CYCLE_END`), so
the first arrival of each keystroke is handled. `Command::ShowBorder` publishes
`InputGrabRequest`; hiding publishes `InputGrabRelease` (before the overlay hides). The first
IPC key event of an activation sends `ConfirmKeyboardInput`. A launcher activation with no
windows confirms IPC input at once: the compositor grants no focus without a toplevel.

## Window List

When `platform_linux::compositor::detect_compositor` finds a backend, its activation reports
feed the MRU stack and the `wm-winlist-poll` thread re-enumerates every 2 seconds
(`POLL_INTERVAL`) and on request (`Refresh::fresh`); the compositor backend's synchronous
Wayland roundtrips would otherwise stall the single-threaded runtime. After 10 consecutive
failed enumerations (`MAX_FAILURES`) the compositor connection is dead: the thread reports it
(`Refresh::lost`), and the event loop stops the daemon with an error for a systemd restart.

Without a backend no window is listed or activatable; the launcher still launches.

Window activation (`Runtime::activate_window`) sends the backend's `activate_window` on the
blocking pool; the compositor's activation report then records the window in the MRU stack.
Without a backend, or when the request cannot be delivered, the activation fails
(`WmActivateWindowResponse { success: false }`).

## IPC Interface

| Message | Response | Description |
| --- | --- | --- |
| `WmListWindows` | `WmListWindowsResponse { windows }` | The MRU-ordered window list |
| `WmActivateWindow { window_id }` | `WmActivateWindowResponse { success }` | Activates the window with that ID or app ID |
| `WmHints` | `WmHintsResponse { hints }` | The rows of the picker's `?` (`controller::hint_listing`, the keys of `Runtime::controller_config`): each open window, then each application a statically assigned key launches, as `HintEntry { keys, app, title, open }`; `sesame wm hints` |
| `WmActivateOverlay` | -- | Forward activation |
| `WmActivateOverlayBackward` | -- | Backward activation |
| `WmActivateOverlayLauncher` | -- | Launcher activation |
| `WmActivateOverlayLauncherBackward` | -- | Launcher activation, backward |
| `InputKeyEvent` | -- | Key event from daemon-input (handled only while not idle) |

The daemon publishes `WmOverlayShown` on activation and `WmOverlayDismissed` when the overlay
closes.

## Process Hardening

- `platform_linux::security::harden_process()`, then `sesame_daemon::v1::prepare_resources`:
  4096 open files, the locked memory `[global.memory]` states, which a password being entered
  counts against, and secure memory initialized under it (the `memfd_secret` probe), before the
  sandbox.
- `core_daemon::confine` applies the capabilities daemon-wm declares (`BusClient`, `Wayland`,
  `ConfigRead`, `SshAgent`, `Notify`, `Overlay`, `Cache`, `MruStack`) with Landlock and seccomp on
  the only thread, before the runtime, configuration watcher, Wayland, and overlay threads start,
  and the daemon announces the confinement it applied (`sesame status`). There are no DRI or GPU
  grants (rendering is CPU `wl_shm`) and no D-Bus bus
  ([Sandbox Model](../architecture/sandbox-model.md)).
- `platform_linux::systemd::notify_ready()` at startup; the event loop sends watchdog
  notifications.

## Configuration

`WmConfig` (`core-config/src/schema_wm.rs`), from the configured default profile:

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `hint_keys` | String | `"asdfghjkl"` | Keys for apps with no key binding and no free letter in their name |
| `dwell_ms` | u32 | 250 | The dwell of Alt+Tab and Alt+Space: released within it, the shortcut switches without drawing the card |
| `border_color` | String | `"#89b4fa"` | Card outline color |
| `card_color` | String | `"#1e1e1ef0"` | Card background color |
| `text_color` | String | `"#ffffff"` | Text color |
| `hint_color` | String | `"#646464"` | Hint badge color |
| `hint_matched_color` | String | `"#4caf50"` | Hint badge color of a narrowed family's rows, and a search's matched characters |
| `key_bindings` | BTreeMap | (see [Hints](hints.md)) | Per-key app bindings and launch commands |
| `show_title` | bool | true | Title column |
| `show_app_id` | bool | false | App name column |
| `max_visible_windows` | u32 | 20 | Windows in the picker |
| `pinned_first` | bool | false | The applications a key binding launches rank above every other match of their tier in the search, and first among their kind on an empty query |

On a configuration reload the daemon adopts the new `WmConfig`, sends the overlay its theme, and
announces `ConfigReloaded`.

## Dependencies

Workspace crates: `sesame-types`, `sesame-config`, `sesame-daemon`, `sesame-layout`,
`sesame-logging`, `sesame-bus`, `sesame-crypto`, `sesame-auth`, and `sesame-fuzzy` (without its
`frecency` feature: no `SQLite`). `dcbor` supplies the fallible copies of what a reply lends. On
Linux: `sesame-platform-linux`, `sesame-platform-linux-bus` (with `cosmic`),
`smithay-client-toolkit`, `wayland-client`, `wayland-protocols`, `tiny-skia`, `cosmic-text`,
and `rustix`.
