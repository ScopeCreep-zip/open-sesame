# Secret Injection

The `sesame` CLI provides two commands for injecting vault secrets into running processes:
`sesame env` for spawning a child process with secrets as environment variables, and
`sesame export` for emitting secrets in shell, dotenv, or JSON format. Both commands enforce a
runtime denylist that blocks security-sensitive environment variable names.

## sesame env

`sesame env` spawns a child process with all secrets from the specified profile(s) injected as
environment variables.

```bash
sesame env -p work -- my-application --flag
```

The command resolves profile specs from the `-p` flag or, if omitted, from the
`SESAME_PROFILES` environment variable. If neither is set, the default profile name is used.

The child process also receives a `SESAME_PROFILES` environment variable containing a CSV of
the resolved profile specs (e.g., `work,braincraft:operations`), allowing it to know its
security context.

After the child process exits, all secret byte vectors are zeroized via `zeroize::Zeroize`
before the parent process exits with the child's exit code.

### Multi-Profile Support

Multiple profiles can be specified as a comma-separated list:

```bash
sesame env -p "default,work" -- my-application
```

Secrets are fetched from each profile in order and merged with left-wins collision resolution:
if the same secret key name exists in multiple profiles, the value from the first profile in
the list is used. This is `fetch_multi_profile_secrets()` in
`crates/sesame-cli/src/v1/ipc.rs`.

### Prefix

The `--prefix` flag prepends a string to all generated environment variable names:

```bash
sesame env -p work --prefix MYAPP -- my-application
# Secret "api-key" becomes MYAPP_API_KEY
```

## sesame export

`sesame export` emits secrets in one of three formats, suitable for shell evaluation or file
generation.

### Shell Format

```bash
sesame export -p work --format shell
```

Output:

```bash
export API_KEY="the-secret-value"
export DB_PASSWORD="another-value"
```

### Dotenv Format

```bash
sesame export -p work --format dotenv
```

Output:

```text
API_KEY="the-secret-value"
DB_PASSWORD="another-value"
```

### JSON Format

```bash
sesame export -p work --format json
```

Output:

```json
{"API_KEY":"the-secret-value","DB_PASSWORD":"another-value"}
```

The document and each quoted value are held in `Zeroizing` strings, wiped when the command has
printed them.

## Secret Name to Environment Variable Conversion

`env_var_name()` in `crates/sesame-types/src/v1/secret_env.rs` converts secret key names to
environment variable names using the following rules:

| Input character | Output |
| --- | --- |
| Hyphen (`-`) | Underscore (`_`) |
| Dot (`.`) | Underscore (`_`) |
| ASCII alphanumeric | Uppercased |
| Underscore (`_`) | Preserved |
| All other characters | Underscore (`_`) |

The entire result is uppercased. If a prefix is provided, it is prepended with an underscore
separator.

**Examples** (from the tests beside it):

| Secret key | Prefix | Environment variable |
| --- | --- | --- |
| `api-key` | None | `API_KEY` |
| `api-key` | `MYAPP` | `MYAPP_API_KEY` |
| `db.host-name` | None | `DB_HOST_NAME` |

## Environment Variable Denylist

`is_protected_env_var()` in `crates/sesame-types/src/v1/secret_env.rs` names the environment
variables no secret may set, compared without regard to case. Two prefixes are protected whole:
`BASH_FUNC_`, and Open Sesame's own `SESAME_`.

If a secret's converted name is protected, the secret is skipped with a warning printed to
stderr and is not fetched. It is not injected into the child process or emitted in export
output. `sesame workspace shell` holds the `env` entries of a workspace's `.sesame.toml` to the
same list.

### Full Denylist

**Dynamic linker -- arbitrary code execution:**

- `LD_PRELOAD`
- `LD_LIBRARY_PATH`
- `LD_AUDIT`
- `LD_DEBUG`
- `LD_DEBUG_OUTPUT`
- `LD_DYNAMIC_WEAK`
- `LD_PROFILE`
- `LD_SHOW_AUXV`
- `LD_BIND_NOW`
- `LD_BIND_NOT`
- `DYLD_INSERT_LIBRARIES`
- `DYLD_LIBRARY_PATH`
- `DYLD_FRAMEWORK_PATH`

**Core execution environment:**

- `PATH`
- `HOME`
- `USER`
- `SHELL`
- `LOGNAME`
- `LANG`
- `TERM`
- `DISPLAY`
- `WAYLAND_DISPLAY`
- `XDG_RUNTIME_DIR`

**Shell injection vectors:**

- `BASH_ENV`
- `ENV`
- `BASH_FUNC_` (prefix match)
- `CDPATH`
- `GLOBIGNORE`
- `SHELLOPTS`
- `BASHOPTS`
- `PROMPT_COMMAND`
- `PS1`, `PS2`, `PS4`
- `MAIL`, `MAILPATH`, `MAILCHECK`
- `IFS`

**Language runtime code execution:**

- `PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONHOME`
- `NODE_OPTIONS`, `NODE_PATH`, `NODE_EXTRA_CA_CERTS`
- `PERL5LIB`, `PERL5OPT`
- `RUBYLIB`, `RUBYOPT`
- `GOPATH`, `GOROOT`, `GOFLAGS`
- `JAVA_HOME`, `CLASSPATH`, `JAVA_TOOL_OPTIONS`

**Security and authentication:**

- `SSH_AUTH_SOCK`
- `GPG_AGENT_INFO`
- `KRB5_CONFIG`, `KRB5CCNAME`
- `SSL_CERT_FILE`, `SSL_CERT_DIR`
- `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`
- `GIT_SSL_CAINFO`
- `NIX_SSL_CERT_FILE`

**Nix:**

- `NIX_PATH`
- `NIX_CONF_DIR`

**Sudo and privilege escalation:**

- `SUDO_ASKPASS`
- `SUDO_EDITOR`
- `VISUAL`
- `EDITOR`

**Systemd and D-Bus:**

- `SYSTEMD_UNIT_PATH`
- `DBUS_SESSION_BUS_ADDRESS`

**Open Sesame namespace:**

- every name that starts with `SESAME_`

## Export Quoting

`render_export()` in `crates/sesame-cli/src/v1/env.rs` writes each format. A value that is not
UTF-8, or that holds a NUL byte, is an error in every format: no format carries it.

| Format | Quoting |
| --- | --- |
| `shell` | `export NAME='value'`: a POSIX single-quoted word, every byte literal, `'` written as `'\''` |
| `dotenv` | `NAME="value"`: `\`, `"`, newline and carriage return escaped |
| `json` | one object, written by `serde_json` |
