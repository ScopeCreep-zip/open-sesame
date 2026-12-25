# Desktop Entry Discovery

Daemon-launcher holds the desktop's applications in a catalog
(`sesame-daemon-launcher/src/v1/catalog.rs`), builds a fuzzy search index of them, and ranks results
using frecency (frequency + recency). The catalog says which applications exist, what they are
called, and which windows are theirs.

## Applications Directories

`Layout::application_dirs` lists the directories desktop entries are read from, highest precedence
first, each once:

1. `$XDG_DATA_HOME/applications`
2. each `$XDG_DATA_DIRS` directory's `applications`, in order
3. the user and system Flatpak exports (`$XDG_DATA_HOME/flatpak/exports/share/applications`,
   `/var/lib/flatpak/exports/share/applications`) and snapd's entries
   (`/var/lib/snapd/desktop/applications`), where the data directories lack them

Each directory carries its source: user, Flatpak, Snap, Nix profile or store, or system.

A directory that does not exist holds no entries. One that exists and cannot be listed is a fault of
the scan: its entries are missing, and the layers below it are exposed.

## Rescanning

The catalog is scanned at startup on the blocking pool and again whenever what it is read from
changes (`sesame-daemon-launcher/src/v1/watch.rs`):

- every applications directory, with its subdirectories;
- every directory of the daemon's `$PATH`, and the directory of every `TryExec` program an entry
  names by an absolute path: a program installed or removed changes which entries are listed;
- for a directory that does not exist, its nearest existing ancestor, whose entries announce its
  creation;
- for a path that passes through symbolic links (a Nix profile's `share`), the directory of each
  link on the way, so that retargeting one is a change.

Only an event naming a watched path, something inside one, or something a watched path lies under
counts; reads and access-time updates do not. Changes settle for 500 ms before one rescan covers
them, and the watches are renewed before each rescan.

A rescan with a directory fault the catalog in use does not have does not replace that catalog: the
directory may be unreadable for a moment. The same faults on three consecutive rescans are taken as
the directory's state, and the rescan is adopted without its applications.

## Entries

An entry's ID is its path below its `applications` directory with `/` as `-` (`kde4/konsole.desktop`
is `kde4-konsole`). The first directory holding an ID decides it:

| Condition in the deciding file | Effect |
| ----------------------------------------- | ---------------------------------------------- |
| `Hidden=true` | No entry; lower layers stay masked. |
| `Exec=false` | No entry (disabled); lower layers stay masked. |
| `Type` other than `Application` | No entry; lower layers stay masked. |
| Neither `Exec` nor `DBusActivatable=true` | No entry; lower layers stay masked. |
| Unreadable or unparsable | Skipped; masks nothing. |

An entry is launchable when it is shown on this desktop (`OnlyShowIn`/`NotShowIn` against every
`$XDG_CURRENT_DESKTOP` name) and its `TryExec` program is installed. The scan records that for
listing, with the daemon's own `$PATH`. A launch decides it again, in the search path the launched
program resolves in (the launch profile's `PATH`, else the service manager's), and is denied with
the reason (`LaunchDenial::NotShownIn`, `LaunchDenial::TryExecMissing`). An entry is listed
(searched) when the scan found it launchable and it is not `NoDisplay=true`; a `NoDisplay` entry
stays launchable by its ID, as a URI handler or a desktop's default application.

Localized keys are read in the session's message locales (`Layout::locales`: the languages of
`$LANGUAGE` before the first of `$LC_ALL`, `$LC_MESSAGES`, `$LANG`, encodings dropped; none in the
`C` locale). Each locale is followed by the forms the Desktop Entry Specification matches it by, in
its order: `lang_COUNTRY@MODIFIER`, `lang_COUNTRY`, `lang@MODIFIER`, `lang`.

### Window App IDs

An entry's window app IDs are, each once (ASCII case-insensitive): its ID, `StartupWMClass`,
`X-Flatpak`, and `X-SnapAppName`. A native and a Flatpak or Snap build of one application carry
different IDs and the same window class (snap `chromium_chromium` has class `chromium`).

## Name Resolution

A launch names its entry exactly or loosely. `Catalog::resolve` takes the first of:

1. the entry of that exact ID;
2. the one entry one of whose window app IDs the name names: the ID itself or its last dot-separated
   segment, ignoring ASCII case (`firefox` resolves to `org.mozilla.firefox`);
3. the one entry whose `Exec` runs a program of that file name (`code` resolves to
   `com.microsoft.VSCode`, whose `Exec` is `/usr/share/code/code %F`).

Steps 2 and 3 pass over `NoDisplay=true` entries: a name that is not an ID means an application the
user sees. No match is `LaunchDenial::EntryNotFound`; several at one step are
`LaunchDenial::EntryAmbiguous`, listing them sorted, never an arbitrary pick and never a reason to
try the next step.

daemon-wm matches a key binding's `apps` patterns to window app IDs by the rule of step 2
(`sesame_types::v1::app_is_named`).

## Command Lines

`sesame-daemon-launcher/src/v1/exec.rs` splits `Exec` (or a declared desktop action's) by the
Desktop Entry Specification's quoting rules and expands field codes outside quotes, also inside a
larger argument (`--file=%f`). Inside double quotes a `%` is literal: the specification leaves a
field code in a quoted argument undefined.

| Code | Expansion |
| ---------------------------------- | ------------------------------------------------------------------------------------------------- |
| `%f`, `%u` | One file or URL; the entry runs once per file given. `%f` passes a `file:` URL as its local path. |
| `%F`, `%U` | Every file or URL, one argument each. |
| `%i` | `--icon <Icon>` as a whole argument; nothing without `Icon`. |
| `%c` | The localized `Name`. |
| `%k` | The entry's file. |
| `%%` | `%`. |
| `%d %D %n %N %v %m`, unknown codes | Nothing. |

Files given to an `Exec` without a file code follow its arguments one at a time. A `file:` URL names
a local path as `g_filename_from_uri` of GLib reads it: the query and fragment are not part of the
path, the host is empty or `localhost`, and an escaped `/`, a NUL, or a path that is not UTF-8 is
`LaunchDenial::UriInvalid`.

The program, the first argument, stays as written. The process that executes it resolves it, by its
path (relative to the working directory) or in the `PATH` it runs with: a missing program is
`LaunchDenial::ProgramNotFound`, one this user may not execute `LaunchDenial::ProgramNotExecutable`
(see [Process Management](process-management.md)). An unmatched quote, an empty command, or a first
argument assigning a variable is `LaunchDenial::ExecInvalid`; an undeclared action
`LaunchDenial::ActionNotFound`, whichever way the launch is then carried out.

## Terminals

A `Terminal=true` entry runs in the first of (`sesame-daemon-launcher/src/v1/terminal.rs`):

1. the terminal role's application (`x-scheme-handler/terminal` in `mimeapps.list`, which COSMIC
   Settings writes; else COSMIC Terminal on COSMIC)
2. the `xdg-terminals.list` files' first listed terminal entry, else the first
   `Categories=TerminalEmulator` entry they do not exclude
3. `x-terminal-emulator`, then the first installed terminal GLib knows

A terminal entry without an `Exec` is passed over. The command follows the terminal's own command
line and its `X-TerminalArgExec`, else the argument GLib knows for its program (`gnome-terminal --`,
`mate-terminal -x`, `xfce4-terminal -x`), else `-e`. No terminal is
`LaunchDenial::TerminalUnavailable`; a terminal whose own command line is invalid is
`LaunchDenial::ExecInvalid` naming the terminal.

The command a terminal is given is the launch's helper, not the application: a single-instance
terminal hands its command to the instance already running, with that instance's environment, and
the helper applies the launch's environment where the command runs (see
[Process Management](process-management.md#wrappers)). The activation token is the terminal's.

## Default Applications

`LaunchDefaultApps` asks daemon-launcher two things; daemon-wm asks when an activation starts
([Snapshot](../desktop/window-manager.md#snapshot)), and
`sesame-daemon-launcher/src/v1/default_apps.rs` answers from the files and the catalog as they are
at each request.

**The application of each desktop role** (`AppRole`: web browser, files, mail, music, video, photos,
calendar, terminal, text editor, app store, settings, system monitor). The `[Default Applications]`
groups of the XDG MIME Applications Associations specification's `mimeapps.list` files
(`Layout::mimeapps_lists`) are read, highest precedence first:

1. `$XDG_CONFIG_HOME/<desktop>-mimeapps.list`, then `$XDG_CONFIG_HOME/mimeapps.list`
2. the same in each `$XDG_CONFIG_DIRS` directory (default `/etc/xdg`)
3. the same in `$XDG_DATA_HOME/applications`
4. the same in each `$XDG_DATA_DIRS` directory's `applications`

`<desktop>` is each `$XDG_CURRENT_DESKTOP` name, lowercased, most specific first (`unity` is
`gnome`). The first file naming an eligible entry for any of the role's MIME types decides the role;
within a file the role's MIME types are taken in order (the types COSMIC Settings' Default
Applications page writes: `x-scheme-handler/http` for the web browser, `inode/directory` for files,
`x-scheme-handler/terminal` for the terminal, `text/plain` for the text editor), and within a type
its listed entries in order. An entry is eligible when the catalog holds it launchable on this
desktop and it is not `Terminal=true`: such an entry's windows belong to the terminal it runs in. A
list that exists and cannot be read is skipped, and the lists below it decide. When no file decides,
the desktop's shipped application is the last resort (on COSMIC: Files, Player, Viewer, Terminal,
Edit, Store, Settings, and Monitor). A role with no eligible application is absent from the answer.

**The application of each launch name** the request carries: the `launch` names of daemon-wm's
enabled key bindings. Each resolves as a launch of it would ([Name Resolution](#name-resolution)); a
name that resolves to no entry, or to several, is absent.

Each resolved application carries its entry ID and its window app IDs
([Window App IDs](#window-app-ids)). daemon-wm adds those IDs to the binding's `apps`, so a key
covers the windows of the application it launches whatever ID its packaging reports.

## Search

`LaunchQuery` searches the listed entries (`sesame_fuzzy::v1::SearchEngine`); a rescan replaces them
(`SearchEngine::reindex`). Each entry is searched in four fields, ranked in the order of GLib's
`g_desktop_app_info_search` (`Catalog::search_entries`):

| Rank | Field |
| ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0 | The localized `Name` |
| 1 | The file name of the program `Exec` runs, unless it runs the application through a shell, interpreter or sandbox runner (`bash`, `env`, `flatpak`, `snap`, `gjs`, `pkexec`, `python`, `python2`, `python3`, `sh`, `wine`, `wine64`) |
| 2 | The localized `Keywords` |
| 3 | The localized `GenericName` |

`Categories` are not searched.

Text is folded before matching (`sesame_fuzzy::v1::Folded`): decomposed by compatibility, its
combining marks dropped and lowercased, with the letters decomposition leaves whole written out (`ß`
as `ss`, `æ` as `ae`, `œ` as `oe`, `ø` as `o`, `ł` as `l`, `đ` as `d`, `þ` as `th`). `Frédéric` and
`frederic` match alike, and so do `Straße` and `strasse`.

The query is its whitespace-separated words, and every word must match the entry, in some field. A
word's match is the first of these tiers that holds:

1. **Exact**: a word of the field, or the whole field, is the query word.
2. **Prefix**: a word of the field starts with it.
3. **Substring**: the field contains it.
4. **Fuzzy**: its characters appear in the field in order (frizbee's Smith-Waterman alignment).
5. **Typo**: they do allowing one typo in a word of 4 to 7 characters, two from 8.

A word takes its best match: the best tier, then the lowest-ranked field, then the earliest word,
then the highest score. An entry is as good as its worst word: `lib w` finds LibreOffice Writer (two
prefixes) above LibreOffice Draw (`w` inside `draw`).

The picker ranks windows and applications together using `sesame_fuzzy::v1::RankKey::order`: by
tier; then pinned before unpinned (the picker's pins, with `pinned_first`; daemon-launcher ranks
with none); then by how often the entry was chosen for the query
([Frecency and Query Choices](#frecency-and-query-choices)); then by field rank; then by the
position matched; then by the match score scaled by frecency, `(score + 1) * (1 + f)` with `f` the
entry's frecency over the profile's highest; then by entry ID. An empty query lists every entry by
frecency, an entry without usage scoring exactly 1. An entry's usage in that order is its standing
(`sesame_fuzzy::v1::Standing`: its choices for the query and its frecency,
`SearchEngine::standing`).

Each `LaunchResult` carries the entry ID, localized name, generic name, comment, icon, desktop
actions (ID and localized name), window app IDs, its rank key (`rank`, a `MatchRank`: the tier's
number, 0 for an exact match, the choice weight, the field rank, the position, and the scaled
score), so a picker orders it among its own matches by the same comparator, and `name_matches`: the
byte ranges of the name the query matched, ascending and on character boundaries, what a picker
highlights (empty when the query matched another field, or was empty). `Reply::LaunchQuery` also
carries `matched`, every entry the query matched past `max_results`, and `total`, every entry
searched; a query with `max_results` 0 asks for the counts alone. A `LaunchQuery` may name window
app IDs (`window_app_ids`): the reply's `standings` field gives, for each that resolves to one
application ([Name Resolution](#name-resolution)), that application's standing for the query
(`AppStanding`), so a picker ranks the application's windows by the usage that ranks its launch; an
ID resolving to no application, or to several, has none. The picker's search
([Window Manager](../desktop/window-manager.md#search)) is a client of `LaunchQuery`, as
`sesame launch search` is. The query is not logged: the log records the counts.

## Frecency and Query Choices

Launches are tracked in a per-profile SQLite database managed by `sesame_fuzzy::v1::FrecencyDb`,
stored at:

```text
~/.config/pds/launcher/{profile_name}.frecency.db
```

The launcher initializes an empty database with schema version 1. It refuses an existing database
with any other version before pruning usage or changing journal mode. It checks both usage queries
before pruning launches and choices in one transaction.

An entry's frecency is the sum, over its launches, of `0.5^(age / 30 days)`. A launch chosen from a
search also records a choice of the entry for the query: `LaunchExecuteRequest::query`, the query as
typed, recorded by its folded words one space apart, so `Fi` and `fi` are one query. Choices decay
alike. As Firefox's adaptive history counts them (`moz_inputhistory`), a choice recorded for a query
counts for that query and every query it begins: an entry's choice weight is its highest among the
recorded queries the typed one begins, doubled for the typed query itself. An entry chosen after
typing `fire` therefore ranks above the other entries of its tier for `f`, `fi`, `fir` and `fire`.
Records older than ten half-lives are deleted when the database opens.

A window chosen from the picker's search records the same use and choice for the application its app
ID resolves to (`LaunchChoice`, answered `Reply::LaunchChoice { recorded }`), under the request's
profile, else the default profile; an app ID resolving to no application, or to several, records
nothing. Only daemon-wm, by its bus-verified name, may record a window choice
([Sandbox Model](../architecture/sandbox-model.md)): another sender is refused, `recorded: false`.

### Inspecting and Forgetting Usage

`LaunchUsage { profile, query }` answers a profile's usage (`Reply::LaunchUsage`): every application
with launches or choices, its frecency over the profile's highest, and, for a query, its choice
weight by the prefix rule above; the applications chosen for the query first, then by frecency.
`LaunchForget { profile, target }` deletes usage (`Reply::LaunchForget` reports the count, a refusal
or an unconfirmed outcome): every record (`ForgetTarget::All`), or an application's
(`ForgetTarget::App { name, query }`, the name resolved as a launch name is,
[Name Resolution](#name-resolution)): all its launches and choices, or only its choices for
`query`'s key. Forgetting through the profile the engine ranks by ranks without the records at once.

| Command | Effect |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------------------ |
| `sesame launch search <query> --window <app_id>` | The applications matched, and the standing each window app ID resolves to (none: `no one application`) |
| `sesame launch usage [--query Q] [-p P]` | The usage `P` ranks by, each application's choices for `Q` |
| `sesame launch forget <name> [--query Q] [-p P]` | An application's usage, or its choices for `Q` |
| `sesame launch forget --all [-p P]` | Every launch and choice of `P` |

The launcher logs each window choice (`window choice`: the query's word count and whether the choice
was recorded), each usage read and each successful forget at info level, never a query's text;
daemon-wm logs each search commit (row, rows, word count, window or launch, new instance, whether a
choice is sent), each deferred commit, each choice's answer, each choice forgotten from the picker
(Shift+Delete: the word count, then the count forgotten), and each app key committed (window or
launch: a switch, which records no usage).

Each trust profile has its own usage database. When a `LaunchQuery` names a different profile, the
launcher opens its database and calls `SearchEngine::switch_profile`. If either step fails, the
launcher logs `launcher-usage-storage` locally and refuses the query. The engine retains its
previous profile for subsequent queries and returns no rankings for the failed request.

When a `LaunchExecute` starts or activates its entry, in whole or in part, the resolved entry ID
(and its choice for the request's query) is recorded in the database of the profile the launch ran
under (the request's `profile`, else the default profile), whichever profile the engine currently
ranks by. A denied or failed launch, and one whose outcome is unconfirmed, records nothing.
