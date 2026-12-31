//! The `sesame` command line: its definition ([`cli`], which xtask renders
//! the man page and completions from) and every command.
//!
//! A run has one session with the hub at most, joined by the first command
//! that needs it and left once, however the command ends (`ipc::Bus`).
//!
//! Exit status:
//!   0 — success; `sesame env` and `sesame workspace shell` end with their
//!       program by the runner's convention (`sesame_types::v1`'s runner
//!       statuses: 126, 127, 128 + N), `sesame status --doctor
//!       --exit-code` with the check summary
//!   1 — error (daemon unreachable, request refused, invalid input)
//!   2 — a request received no answer in time

pub mod cli;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod audit;
mod child;
mod clipboard;
mod doctor;
mod enrollment;
mod env;
mod helpers;
mod init;
mod input;
mod ipc;
#[cfg(all(target_os = "linux", feature = "desktop"))]
mod keybinding;
mod keyring;
mod launch;
mod profile;
mod prompt;
mod secrets;
mod snippets;
mod ssh;
mod status;
mod storage;
mod style;
mod unlock;
mod wm;
mod workspace;

use std::process::ExitCode;

use crate::v1::style::Paint as _;
use clap::Parser;
use sesame_layout::v1::Layout;
use sesame_types::v1::exact::driver::Governance;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use cli::AuditCmd;
use cli::{
    Cli, ClipboardCmd, Command, InputCmd, KeyringCmd, LaunchCmd, ProfileCmd, SecretCmd, SnippetCmd,
    SshCmd, WmCmd, WorkspaceCmd,
};
use ipc::Bus;

/// The `sesame` executable: parse the command line, run the command on a
/// single-threaded runtime, and end with its status.
#[must_use]
pub fn main(owner: Governance) -> ExitCode {
    restore_default_sigpipe();
    style::decide();
    let cli = Cli::parse();
    let installed = sesame_logging::v1::install(sesame_logging::v1::Process::CommandLine)
        .map_err(anyhow::Error::from);
    let result = installed.and_then(|()| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(anyhow::Error::from)
    });
    let result = match result {
        Ok(runtime) => runtime.block_on(run_once(Layout::from_process(), cli, owner)),
        Err(error) => Err(error),
    };
    result.unwrap_or_else(|error| {
        eprintln!("{}: {}", "error".red().bold(), diagnostic(&error));
        failure_code(&error)
    })
}

/// A library marks the start of its private source chain.
fn diagnostic(error: &anyhow::Error) -> String {
    sesame_types::v1::Diagnostic(error.as_ref()).to_string()
}

/// Output to a pipe whose reader has gone ends the process quietly, as a
/// filter's does (`sesame export | head`): the default `SIGPIPE` action,
/// which the Rust runtime replaces with "ignore" before `main`.
#[cfg(unix)]
#[expect(
    unsafe_code,
    reason = "signal(2) has no safe binding; the SAFETY comment states why the call is sound"
)]
fn restore_default_sigpipe() {
    // SAFETY: called first in `main`, before the runtime or any other
    // thread exists; `SIG_DFL` installs no handler, so no code of this
    // process runs on the signal.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

#[cfg(not(unix))]
fn restore_default_sigpipe() {}

/// Run `operation` with `SIGPIPE` ignored, then restore the disposition it
/// replaced, also when `operation` panics.
///
/// Git operations write to programs the user configured (content filters
/// such as `git-lfs`). One that is not installed, or that ends early,
/// leaves a pipe without a reader: the write has to fail with `EPIPE`,
/// which gix reports for the repository, and not end this process as the
/// disposition [`restore_default_sigpipe`] sets would.
///
/// The disposition is the process's, so `operation` writes nothing to
/// standard output, where a reader that has gone is to end the process.
/// Programs started meanwhile are unaffected: `std::process` gives a child
/// the default action.
#[cfg(unix)]
#[expect(
    unsafe_code,
    reason = "signal(2) has no safe binding; the SAFETY comments state why the calls are sound"
)]
pub(crate) fn with_pipe_errors<T>(operation: impl FnOnce() -> T) -> T {
    struct Restore(libc::sighandler_t);
    impl Drop for Restore {
        fn drop(&mut self) {
            // SAFETY: the value is a disposition signal(2) returned, SIG_DFL
            // or SIG_IGN in this process, which installs no handler.
            unsafe {
                libc::signal(libc::SIGPIPE, self.0);
            }
        }
    }
    // SAFETY: SIG_IGN installs no handler, so no code of this process runs
    // on the signal. SIGPIPE is a valid signal, so the call cannot fail.
    let _restore = Restore(unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) });
    operation()
}

#[cfg(not(unix))]
pub(crate) fn with_pipe_errors<T>(operation: impl FnOnce() -> T) -> T {
    operation()
}

/// The exit status of a failed command: 2 when a request was not answered
/// in time, else 1.
fn failure_code(error: &anyhow::Error) -> ExitCode {
    let timed_out = sesame_types::v1::diagnostic_chain(error.as_ref()).any(|cause| {
        matches!(
            cause.downcast_ref::<sesame_types::v1::Error>(),
            Some(sesame_types::v1::Error::Timeout { .. })
        )
    });
    ExitCode::from(if timed_out { 2 } else { 1 })
}

/// Run `cli` with one session at most, left once the command ends,
/// whether it succeeded or not.
async fn run_once(layout: Layout, cli: Cli, owner: Governance) -> anyhow::Result<ExitCode> {
    let mut bus = Bus::new(owner, layout);
    let result = run(&mut bus, cli).await;
    bus.leave().await;
    result
}

/// `result` as a successful exit.
fn done(result: anyhow::Result<()>) -> anyhow::Result<ExitCode> {
    result.map(|()| ExitCode::SUCCESS)
}

async fn run(bus: &mut Bus, cli: Cli) -> anyhow::Result<ExitCode> {
    let layout = &bus.layout().clone();
    match cli.command {
        Command::Init {
            wipe_reset_destroy_all_data: true,
            ..
        } => done(init::cmd_wipe(bus.owner(), layout).await),
        Command::Init {
            no_keybinding,
            wipe_reset_destroy_all_data: false,
            org,
            ssh_key,
            password,
            auth_policy,
            ask,
        } => done(
            init::cmd_init(
                bus,
                no_keybinding,
                org.as_deref(),
                ssh_key.as_ref().map(|value| value.as_deref().into()),
                password,
                auth_policy,
                ask.interaction(),
            )
            .await,
        ),
        Command::Status {
            doctor,
            output,
            exit_code,
            quiet,
            rotate_keys,
        } => match (rotate_keys, doctor) {
            (true, _) => done(status::cmd_rotate_keys(bus).await),
            (false, Some(categories)) => {
                doctor::cmd_doctor(bus, &categories, output, exit_code || quiet, quiet).await
            }
            (false, None) => done(status::cmd_status(bus, output).await),
        },
        Command::Unlock { profile } => done(unlock::cmd_unlock(bus, &profile).await),
        Command::Lock { profile } => done(unlock::cmd_lock(bus, profile).await),
        Command::Profile(sub) => done(run_profile(bus, sub).await),
        Command::Ssh(sub) => done(run_ssh(bus, sub).await),
        Command::Keyring(sub) => done(run_keyring(bus, sub).await),
        Command::Secret(sub) => done(run_secret(bus, sub).await),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::Audit(sub) => done(run_audit(bus, sub).await),
        Command::Wm(sub) => done(run_wm(bus, sub).await),
        Command::Launch(sub) => done(run_launch(bus, sub).await),
        Command::Clipboard(sub) => done(run_clipboard(bus, sub).await),
        Command::Input(sub) => done(run_input(bus, sub).await),
        Command::Snippet(sub) => done(run_snippet(bus, sub).await),
        #[cfg(all(target_os = "linux", feature = "desktop"))]
        Command::SetupKeybinding { launcher_key } => {
            done(keybinding::cmd_setup(layout, launcher_key).await)
        }
        #[cfg(all(target_os = "linux", feature = "desktop"))]
        Command::RemoveKeybinding => done(keybinding::cmd_remove(layout).await),
        #[cfg(all(target_os = "linux", feature = "desktop"))]
        Command::KeybindingStatus => done(keybinding::cmd_status(layout).await),
        Command::Clone {
            url,
            depth,
            profile,
            no_workspace,
            project,
            include_forks,
            include_archived,
            include_private,
        } => {
            // `sesame clone` is `sesame workspace clone` with its defaults.
            let clone = WorkspaceCmd::Clone {
                url,
                depth,
                profile,
                adopt: true,
                workspace_init: false,
                workspace_update: false,
                no_workspace,
                force: false,
                project,
                include_forks,
                include_archived,
                include_private,
            };
            workspace::cmd_workspace(bus, clone).await
        }
        Command::Env {
            profile,
            prefix,
            command,
        } => env::cmd_env(bus, &profile, prefix.as_deref(), &command).await,
        Command::Export {
            profile,
            format,
            prefix,
        } => done(env::cmd_export(bus, &profile, format, prefix.as_deref()).await),
        Command::Workspace(sub) => workspace::cmd_workspace(bus, sub).await,
    }
}

async fn run_input(bus: &mut Bus, sub: InputCmd) -> anyhow::Result<()> {
    match sub {
        InputCmd::Layers => input::cmd_input_layers(bus).await,
        InputCmd::Status => input::cmd_input_status(bus).await,
    }
}

async fn run_profile(bus: &mut Bus, sub: ProfileCmd) -> anyhow::Result<()> {
    match sub {
        ProfileCmd::List => profile::cmd_profile_list(bus).await,
        ProfileCmd::Activate { name } => profile::cmd_profile_activate(bus, name).await,
        ProfileCmd::Deactivate { name } => profile::cmd_profile_deactivate(bus, name).await,
        ProfileCmd::Default { name } => profile::cmd_profile_default(bus, name).await,
        ProfileCmd::Show { name } => profile::cmd_profile_show(bus.layout(), &name),
    }
}

async fn run_ssh(bus: &Bus, sub: SshCmd) -> anyhow::Result<()> {
    match sub {
        SshCmd::Enroll { profile, ssh_key } => {
            ssh::cmd_ssh_enroll(bus, &profile, ssh_key.as_deref()).await
        }
        SshCmd::List { profile } => ssh::cmd_ssh_list(bus.layout(), &profile).await,
        SshCmd::Revoke { profile } => ssh::cmd_ssh_revoke(bus, &profile).await,
    }
}

async fn run_keyring(bus: &Bus, sub: KeyringCmd) -> anyhow::Result<()> {
    match sub {
        KeyringCmd::Enroll { profile } => keyring::cmd_keyring_enroll(bus, &profile).await,
        KeyringCmd::Status { profile, json } => {
            keyring::cmd_keyring_status(bus, &profile, json).await
        }
        KeyringCmd::Revoke { profile } => keyring::cmd_keyring_revoke(bus, &profile).await,
    }
}

async fn run_secret(bus: &mut Bus, sub: SecretCmd) -> anyhow::Result<()> {
    match sub {
        SecretCmd::Set { profile, key } => secrets::cmd_secret_set(bus, &profile, &key).await,
        SecretCmd::Get { profile, key } => secrets::cmd_secret_get(bus, &profile, &key).await,
        SecretCmd::Delete { profile, key, yes } => {
            secrets::cmd_secret_delete(bus, &profile, &key, yes).await
        }
        SecretCmd::List { profile } => secrets::cmd_secret_list(bus, &profile).await,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn run_audit(bus: &Bus, sub: AuditCmd) -> anyhow::Result<()> {
    let layout = bus.layout();
    match sub {
        AuditCmd::Verify => audit::cmd_audit_verify(bus.owner(), layout).await,
        AuditCmd::Recover => audit::cmd_audit_recover(bus.owner(), layout).await,
        AuditCmd::AdoptHelper { ask } => {
            audit::cmd_audit_adopt_helper(bus.owner(), layout, ask.interaction()).await
        }
        AuditCmd::Tail { count, follow } => {
            audit::cmd_audit_tail(bus.owner(), layout, count, follow).await
        }
    }
}

async fn run_launch(bus: &mut Bus, sub: LaunchCmd) -> anyhow::Result<()> {
    match sub {
        LaunchCmd::Search {
            query,
            max_results,
            profile,
            windows,
        } => launch::cmd_launch_search(bus, &query, max_results, profile, windows).await,
        LaunchCmd::Usage { query, profile } => launch::cmd_launch_usage(bus, query, profile).await,
        LaunchCmd::Forget {
            name,
            query,
            all,
            profile,
        } => {
            let target = match name {
                Some(name) if !all => sesame_types::v1::ForgetTarget::App {
                    name: launch::named("the application", &name)?,
                    query: query.map(Into::into),
                },
                _ => sesame_types::v1::ForgetTarget::All,
            };
            launch::cmd_launch_forget(bus, target, profile).await
        }
        LaunchCmd::Run {
            entry_id,
            files,
            action,
            tags,
            profile,
        } => {
            let run = launch::Run {
                entry_id: &entry_id,
                action: action.as_deref(),
                files: &files,
                tags: &tags,
                profile,
            };
            launch::cmd_launch_run(bus, run).await
        }
    }
}

async fn run_wm(bus: &mut Bus, sub: WmCmd) -> anyhow::Result<()> {
    match sub {
        WmCmd::List => wm::cmd_wm_list(bus).await,
        WmCmd::Hints => wm::cmd_wm_hints(bus).await,
        WmCmd::Switch { backward } => wm::cmd_wm_switch(bus, backward).await,
        WmCmd::Focus { window_id } => wm::cmd_wm_focus(bus, &window_id).await,
        WmCmd::Overlay { launcher, backward } => wm::cmd_wm_overlay(bus, launcher, backward).await,
        WmCmd::OverlayResident => wm::cmd_wm_overlay_resident(bus).await,
    }
}

async fn run_clipboard(bus: &mut Bus, sub: ClipboardCmd) -> anyhow::Result<()> {
    match sub {
        ClipboardCmd::History { profile, limit } => {
            clipboard::cmd_clipboard_history(bus, profile, limit).await
        }
        ClipboardCmd::Clear { profile } => clipboard::cmd_clipboard_clear(bus, profile).await,
        ClipboardCmd::Get { entry_id } => clipboard::cmd_clipboard_get(bus, entry_id).await,
    }
}

async fn run_snippet(bus: &mut Bus, sub: SnippetCmd) -> anyhow::Result<()> {
    match sub {
        SnippetCmd::List { profile } => snippets::cmd_snippet_list(bus, profile).await,
        SnippetCmd::Expand { profile, trigger } => {
            snippets::cmd_snippet_expand(bus, profile, &trigger).await
        }
        SnippetCmd::Add {
            profile,
            trigger,
            template,
        } => snippets::cmd_snippet_add(bus, profile, &trigger, &template).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_diagnostics_preserve_context_and_stop_at_the_public_error() {
        use sesame_types::v1::{CredentialError, PrivateCause};
        let native = CredentialError::Platform(PrivateCause::new("private"));
        let error =
            anyhow::Error::new(sesame_auth::v1::AuthError::from(native)).context("enrollment");
        assert!(error.root_cause().is::<PrivateCause>());
        assert!(!format!("{error:#} {error:?}").contains("private"));
        assert_eq!(
            diagnostic(&error),
            "enrollment: platform keyring: credential store failure"
        );
        let locked = CredentialError::Locked(PrivateCause::new("private"));
        assert_eq!(diagnostic(&locked.into()), "credential store is locked");
        let ordinary = anyhow::anyhow!("offline").context("bus");
        assert_eq!(diagnostic(&ordinary), "bus: offline");
        assert_eq!(
            diagnostic(&ordinary.context("retry: bus")),
            "retry: bus: bus: offline"
        );
        let buffer = sesame_auth::v1::AuthError::from(sesame_types::v1::OutputError::TooLarge);
        assert_eq!(buffer.to_string(), "vault metadata buffer unavailable");
        assert_eq!(
            diagnostic(&buffer.into()),
            "vault metadata buffer unavailable: output exceeds its byte limit"
        );
        for cause in [
            CredentialError::Unavailable(PrivateCause::new("private")),
            CredentialError::Locked(PrivateCause::new("private")),
            CredentialError::Platform(PrivateCause::new("private")),
        ] {
            let expected = format!("lookup: {cause}");
            let error = anyhow::Error::new(cause).context("lookup");
            assert_eq!(diagnostic(&error), expected);
            assert!(error.root_cause().is::<PrivateCause>());
            assert!(!format!("{error:#} {error:?}").contains("private"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn metadata_diagnostic_stops_before_the_decoder() {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let layout = Layout::under(root.path());
        let profile = sesame_types::v1::TrustProfileName::try_from("work").unwrap();
        let path = sesame_auth::v1::VaultMetadata::path(&layout, &profile).unwrap();
        sesame_layout::v1::file::write(
            &path,
            // This version, then a field its record does not have.
            b"\xa2\x00\x04\x18\x63\x6dprivate-field",
            sesame_layout::v1::file::Mode::OwnerOnly,
        )
        .unwrap();
        let owner = Governance::start();
        let cause =
            sesame_types::v1::exact::test_seams::finished(sesame_auth::v1::VaultMetadata::load(
                &owner.scope(),
                &layout,
                &profile,
                std::future::pending(),
            ))
            .unwrap_err();
        let error = anyhow::Error::new(cause).context("unlock");
        assert_eq!(
            sesame_types::v1::PrivateCause::decode_class(error.as_ref()),
            Some(sesame_types::v1::exact::DecodeError::Malformed)
        );
        assert!(!format!("{error:#} {error:?}").contains("private-field"));
        assert_eq!(
            diagnostic(&error),
            format!(
                "unlock: vault metadata {} is corrupt, or was written by a release before \
                 version {}. Remediation: Export its secrets with the release that wrote it, \
                 then re-create the vault: {}",
                path.display(),
                sesame_auth::v1::VAULT_META_VERSION,
                sesame_auth::v1::RESET
            )
        );
    }

    #[test]
    fn timeouts_exit_2_and_other_failures_exit_1() {
        let timeout = anyhow::Error::from(sesame_types::v1::Error::Timeout {
            operation: "Status".into(),
            after: std::time::Duration::from_secs(5),
        })
        .context("status failed");
        assert_eq!(failure_code(&timeout), ExitCode::from(2));
        assert_eq!(failure_code(&anyhow::anyhow!("refused")), ExitCode::from(1));
        let ipc = anyhow::Error::from(sesame_types::v1::Error::Ipc("closed".into()));
        assert_eq!(failure_code(&ipc), ExitCode::from(1));
    }
}
