# Secret Injection

Secrets flow from per-profile SQLCipher vaults into launched processes as environment variables. Two
mechanisms exist: the `sesame env` CLI command for interactive use, and the daemon-launcher IPC path
for overlay-driven launches.

## Vault to Environment Pipeline

### daemon-launcher Path

When daemon-launcher processes a `LaunchExecute` request with tags, the pipeline is:

1. **Tag resolution**: each tag is resolved to a `LaunchProfile` from the hot-reloaded
   configuration. Cross-profile tags (`work:corp`) route to different trust profiles.
2. **Secret collection**: the launcher converts each secret name to its variable name. The last tag
   supplying a variable selects the secret and its owning trust profile. A secret targeting
   `XDG_ACTIVATION_TOKEN` or `DESKTOP_STARTUP_ID` produces `LaunchDenial::ProtectedVariable` before
   any vault lookup.
3. **IPC fetch**: for each selected `(secret_name, trust_profile_name)` pair, daemon-launcher sends
   a `SecretGet` request over the Noise IK bus to daemon-secrets. The request specifies the trust
   profile that owns the vault.
4. **Activation**: only the process creating the window receives the request's activation token
   under both names. For terminal launches this is the terminal. The inner application receives
   neither name, even if GPU or profile settings supplied stale values.
5. **Environment injection**: the launcher sends a guarded specification to the service helper. The
   helper borrows its fields, removes stale activation variables from the inherited environment,
   applies the specification and sets the application's own PID last. Duplicate names within a layer
   are refused. The helper resolves a bare program name using absolute directories from the
   resulting `PATH` and passes the resolved path and guarded tables to `execvpe`.
6. **Release**: the launcher drops the specification after sending it. The helper builds its
   argument, environment and working-directory tables from a borrow, then wipes the received frame
   before changing process state. On failure it wipes the tables before reporting the resolved
   executable. The report excludes arguments and environment values.

### Batched Denial Collection

Daemon-launcher does not abort on the first secret fetch failure. Instead, it collects all denials
and returns them in a single response so the window manager can prompt for all required vault
unlocks at once:

- **Locked vaults**: `SecretDenialReason::Locked` or `ProfileNotActive` denials are collected into a
  `locked_profiles` list.
- **Missing secrets**: `SecretDenialReason::NotFound` denials increment a `missing_count`.
- **Rate limiting**: `SecretDenialReason::RateLimited` causes an immediate abort with
  `LaunchDenial::RateLimited`.

After iterating all secrets, locked vaults take priority: if any vaults are locked,
`LaunchDenial::VaultsLocked` is returned with the full list. Otherwise, if secrets are missing,
`LaunchDenial::SecretNotFound` is returned.

## sesame env

The `sesame env` command spawns a child process with vault secrets injected as environment
variables:

```bash
sesame env -p work -- my-command --flag
```

The CLI keeps the first successful lookup for each normalized name in profile order and leaves the
IPC session before spawning. On Unix, `sesame env` and `sesame workspace shell` prepare the same
guarded execution tables as the launcher. Values can contain non-UTF-8 bytes. A NUL byte prevents
execution. Private values override public command settings. Preparation fixes the arguments and
environment for one spawn attempt. A bare program name uses the resulting `PATH`, including relative
entries resolved in the child's working directory. Bare names longer than 255 bytes fail before
search. The CLI skips `PATH` entries of `PATH_MAX` bytes or more and tries the next entry. The CLI
releases the tables and fetched values before waiting for the child's exit status, including when
spawn fails. The executed program controls its own environment and any copies it makes.

The child also receives a `SESAME_PROFILES` environment variable containing a comma-separated list
of the profile specs that were used.

## sesame export

The `sesame export` command outputs secrets in shell, dotenv, or JSON format without spawning a
child:

```bash
sesame export -p work --format shell
sesame export -p work --format dotenv
sesame export -p work --format json
```

The CLI validates every field and renders the entire document in guarded storage before writing to
stdout. It releases the input values before writing. A failed write can leave a visible prefix; the
CLI never retries the document from the beginning. The recipient owns the bytes it receives.

## Secret Name to Env Var Conversion

One conversion serves every process that injects secrets, `env_var_name()` in
`crates/sesame-types/src/v1/secret_env.rs`: the launcher, `sesame env`, `sesame export` and
`sesame workspace shell`.

- ASCII letters and digits are uppercased.
- Every other character becomes an underscore.

Examples: `github-token` becomes `GITHUB_TOKEN`. `db.host-name` becomes `DB_HOST_NAME`.

## Prefix System

The `--prefix` flag (available on `sesame env` and `sesame export`) prepends a string to every
generated environment variable name, separated by an underscore:

```bash
sesame env --prefix MYAPP -p work -- my-command
```

With prefix `MYAPP`, the secret `api-key` becomes `MYAPP_API_KEY`.

The prefix is also configurable per-workspace via `.sesame.toml`:

```toml
secret_prefix = "MYAPP"
```

The prefix is applied after the name-to-env-var conversion, so the full transformation is:
`secret_name` -> uppercase + substitute -> prepend prefix.

## Denied Environment Variables

`is_protected_env_var()` in `crates/sesame-types/src/v1/secret_env.rs` names the variables no secret
may set. Every process that injects secrets applies it, so a secret with an adversarial name does
not direct the dynamic linker, the shell, the search path or a language runtime. The list includes:

- Dynamic linker variables: `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, and others.
- Core execution: `PATH`, `HOME`, `SHELL`, `USER`.
- Desktop activation: `XDG_ACTIVATION_TOKEN`, `DESKTOP_STARTUP_ID`.
- Shell injection vectors: `BASH_ENV`, `IFS`, `PROMPT_COMMAND`, and others.
- Language runtime injection: `PYTHONPATH`, `NODE_OPTIONS`, `RUBYOPT`, and others.
- Open Sesame's own namespace: every name that starts with `SESAME_`.

Matching is case-insensitive. The `BASH_FUNC_` prefix blocks Bash function export injection.

The launcher refuses a launch whose secret maps to a protected variable. The CLI skips the secret
and warns.

A workspace's `.sesame.toml` is a file of its repository, which its user did not write.
`sesame workspace shell` holds its `env` entries to the same list: a protected variable is skipped
with a warning, and the shell's own `SESAME_PROFILES` and `SESAME_WORKSPACE` are set after the
file's variables.

## Implicit Environment Variables

Every launched process receives these environment variables regardless of tag configuration:

| Variable | Value |
| ---------------- | ------------------------------------------------- |
| `SESAME_PROFILE` | The trust profile name used for the launch. |
| `SESAME_APP_ID` | The desktop entry ID of the launched application. |
| `SESAME_SOCKET` | Path to the IPC bus Unix socket. |

These are injected after the composed environment, so they cannot be overridden by launch profile
`env` entries.
