//! `sesame launch`: search, usage, forget and run through the launcher.

use std::path::Path;

use crate::v1::style::Paint as _;
use anyhow::Context;
use sesame_types::v1::exact::identifier::{Identifier, Text};
use sesame_types::v1::{
    ForgetResult, ForgetTarget, LAUNCH_REPLY_TIMEOUT, LaunchExecuteRequest, LaunchFailure,
    LaunchForget, LaunchOutcome, LaunchQuery, LaunchTarget, LaunchUsage, LaunchedProcess,
    LauncherRequest, ProcessState, Reply, SecurityLevel, TrustProfileName, UsageResult,
    path_to_file_uri, uri_scheme,
};

use super::helpers::{table, unexpected};
use super::ipc::{Bus, rpc, rpc_within};

/// `name`, a `what` of the command line, as the launcher names it.
pub(crate) fn named(what: &'static str, name: &str) -> anyhow::Result<Identifier> {
    Identifier::new(name).with_context(|| format!("{what} is not an identifier"))
}

/// `sesame launch search`: the applications `query` matches and, for each
/// of `windows` (window app ids), the standing that ranks its windows in
/// the picker's search; an app id without one resolves to no one
/// application.
pub(crate) async fn cmd_launch_search(
    bus: &mut Bus,
    query: &str,
    max_results: u32,
    profile: Option<TrustProfileName>,
    windows: Vec<String>,
) -> anyhow::Result<()> {
    let window_app_ids = windows
        .iter()
        .map(|app_id| named("the window app id", app_id))
        .collect::<anyhow::Result<_>>()?;
    let client = bus.joined().await?;
    let request = LauncherRequest::LaunchQuery(LaunchQuery {
        query: query.into(),
        max_results,
        profile,
        window_app_ids,
    });
    let reply = rpc(client, request, SecurityLevel::Internal).await?;
    let Reply::LaunchQuery {
        results,
        matched,
        total,
        standings,
    } = &*reply
    else {
        return Err(unexpected(&reply));
    };
    if results.is_empty() {
        println!("{}", "No results.".dimmed());
    } else {
        let mut table = table(&["Name", "ID", "Actions", "Score"]);
        for r in results {
            let actions: Vec<&str> = r.actions.iter().map(|a| a.id.as_str()).collect();
            table.add_row(vec![
                r.name.to_string(),
                r.entry_id.to_string(),
                actions.join(", "),
                format!("{:.2}", f64::from(r.rank.score)),
            ]);
        }
        println!("{table}");
        println!(
            "{}",
            format!(
                "{} shown of {matched} matched, {total} searched",
                results.len()
            )
            .dimmed()
        );
    }
    if !windows.is_empty() {
        let mut table = table(&["Window app id", "Chosen", "Frecency"]);
        for app_id in &windows {
            let standing = standings
                .iter()
                .find(|standing| standing.app_id.as_str() == app_id);
            table.add_row(match standing {
                Some(standing) => vec![
                    app_id.clone(),
                    format!("{:.2}", f64::from(standing.chosen)),
                    format!("{:.2}", f64::from(standing.frecency)),
                ],
                None => vec![
                    app_id.clone(),
                    "no one application".to_owned(),
                    String::new(),
                ],
            });
        }
        println!("{table}");
    }
    Ok(())
}

/// `sesame launch usage`: the usage `profile` ranks by, each application's
/// standing for `query`.
pub(crate) async fn cmd_launch_usage(
    bus: &mut Bus,
    query: Option<String>,
    profile: Option<TrustProfileName>,
) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    let ranked_for_query = query.is_some();
    let request = LauncherRequest::LaunchUsage(LaunchUsage {
        profile,
        query: query.map(Text::from),
    });
    let reply = rpc(client, request, SecurityLevel::Internal).await?;
    let Reply::LaunchUsage { profile, usage } = &*reply else {
        return Err(unexpected(&reply));
    };
    let usage = match usage {
        UsageResult::Entries(entries) => entries,
        UsageResult::InvalidProfile => anyhow::bail!("the default profile name is invalid"),
        UsageResult::Unavailable => {
            anyhow::bail!("usage of {profile} unreadable: storage unavailable")
        }
    };
    if usage.is_empty() {
        println!("{}", format!("No usage recorded in {profile}.").dimmed());
        return Ok(());
    }
    let headers: &[&str] = if ranked_for_query {
        &["ID", "Chosen", "Frecency"]
    } else {
        &["ID", "Frecency"]
    };
    let mut table = table(headers);
    for entry in usage {
        let mut row = vec![entry.entry_id.to_string()];
        if ranked_for_query {
            row.push(format!("{:.2}", f64::from(entry.chosen)));
        }
        row.push(format!("{:.2}", f64::from(entry.frecency)));
        table.add_row(row);
    }
    println!("{table}");
    println!(
        "{}",
        format!("{} applications with usage in {profile}", usage.len()).dimmed()
    );
    Ok(())
}

/// `sesame launch forget`: `target` forgotten in `profile`'s usage.
pub(crate) async fn cmd_launch_forget(
    bus: &mut Bus,
    target: ForgetTarget,
    profile: Option<TrustProfileName>,
) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    let request = LauncherRequest::LaunchForget(LaunchForget { profile, target });
    match &*rpc(client, request, SecurityLevel::Internal).await? {
        Reply::LaunchForget {
            profile,
            forgotten: ForgetResult::Forgotten(count),
        } => {
            println!("Forgot {count} records in {profile}");
            Ok(())
        }
        Reply::LaunchForget {
            profile,
            forgotten: ForgetResult::Unconfirmed,
        } => anyhow::bail!(
            "deletion in {profile} unconfirmed: records may already have been removed"
        ),
        Reply::LaunchForget {
            forgotten: ForgetResult::InvalidProfile,
            ..
        } => anyhow::bail!("nothing forgotten: the default profile name is invalid"),
        Reply::LaunchForget {
            profile,
            forgotten: ForgetResult::Unresolved,
        } => anyhow::bail!("nothing forgotten in {profile}: no unique application matches"),
        Reply::LaunchForget {
            profile,
            forgotten: ForgetResult::Unavailable,
        } => anyhow::bail!("nothing forgotten in {profile}: storage unavailable"),
        other => Err(unexpected(other)),
    }
}

/// What `sesame launch run` launches.
pub(crate) struct Run<'a> {
    pub entry_id: &'a str,
    pub action: Option<&'a str>,
    pub files: &'a [String],
    pub tags: &'a [String],
    pub profile: Option<TrustProfileName>,
}

/// One line per process a launch started.
fn print_processes(entry_id: &str, processes: &[LaunchedProcess]) {
    for process in processes {
        let pid = process.pid.map_or_else(
            || "in another PID namespace".to_owned(),
            |pid| format!("PID {pid}"),
        );
        let state = match process.state {
            ProcessState::Running => "running",
            ProcessState::Ended => "ended before observation",
            ProcessState::Unobserved => "process state unobserved",
        };
        println!(
            "Launched {} ({pid}, unit {}, {state})",
            entry_id.green(),
            process.unit
        );
    }
}

pub(crate) async fn cmd_launch_run(bus: &mut Bus, run: Run<'_>) -> anyhow::Result<()> {
    let id = named("the application", run.entry_id)?;
    let target = match run.action {
        Some(action) => LaunchTarget::Action {
            id,
            action: named("the action", action)?,
        },
        None => LaunchTarget::Entry { id },
    };
    let tags = run
        .tags
        .iter()
        .map(|tag| {
            tag.parse()
                .with_context(|| format!("'{tag}' names no launch profile"))
        })
        .collect::<anyhow::Result<_>>()?;
    let cwd = std::env::current_dir()?;
    let uris = run
        .files
        .iter()
        .map(|arg| commandline_uri(arg, &cwd).map(Text::from))
        .collect::<anyhow::Result<_>>()?;
    let client = bus.joined().await?;
    let request = LauncherRequest::LaunchExecute(LaunchExecuteRequest {
        target,
        profile: run.profile,
        tags,
        launch_args: Vec::new(),
        uris,
        // No surface of its own: the compositor decides the new window's
        // focus.
        activation_token: None,
        // Named on the command line, not chosen from a search.
        query: None,
    });
    let reply = rpc_within(
        client,
        request,
        SecurityLevel::Internal,
        LAUNCH_REPLY_TIMEOUT,
    )
    .await?;
    let Reply::LaunchExecute { outcome } = &*reply else {
        return Err(unexpected(&reply));
    };
    match outcome {
        LaunchOutcome::Launched { processes } => {
            print_processes(run.entry_id, processes);
            Ok(())
        }
        LaunchOutcome::PartiallyLaunched { processes, failure } => {
            print_processes(run.entry_id, processes);
            anyhow::bail!("launch incomplete: {failure}")
        }
        LaunchOutcome::Activated { bus_name } => {
            println!("Activated {} on {bus_name}", run.entry_id.green());
            Ok(())
        }
        LaunchOutcome::NotLaunched(LaunchFailure::Denied(denial)) => {
            anyhow::bail!("launch denied: {denial}")
        }
        LaunchOutcome::NotLaunched(LaunchFailure::Failed(reason)) => {
            anyhow::bail!("launch failed: {reason}")
        }
        LaunchOutcome::NotLaunched(LaunchFailure::Unconfirmed(reason)) => {
            anyhow::bail!("launch not confirmed: {reason}")
        }
    }
}

/// The URI a command-line argument names, as `g_file_new_for_commandline_arg`
/// of `GLib` 2.91 (`gio/gfile.c`) reads it: an absolute path as a path,
/// else an argument with a URI scheme (`uri_scheme`) as that URI, else a
/// path relative to `cwd`; a path as its `file://` URI (`path_to_file_uri`).
///
/// # Errors
///
/// A relative argument with a relative `cwd`: it names no absolute path.
fn commandline_uri(arg: &str, cwd: &Path) -> anyhow::Result<String> {
    if !Path::new(arg).is_absolute() && uri_scheme(arg).is_some() {
        return Ok(arg.to_owned());
    }
    let path = cwd.join(arg);
    path_to_file_uri(&path)
        .ok_or_else(|| anyhow::anyhow!("{} is not an absolute path", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_pass_through_and_paths_become_file_uris() {
        let cwd = Path::new("/home/a/docs");
        let uri = |arg: &str| commandline_uri(arg, cwd).unwrap();
        assert_eq!(
            uri("https://example.invalid/x?y"),
            "https://example.invalid/x?y"
        );
        assert_eq!(uri("file:///etc/hosts"), "file:///etc/hosts");
        assert_eq!(uri("notes 1.md"), "file:///home/a/docs/notes%201.md");
        assert_eq!(uri("/tmp/ä#"), "file:///tmp/%C3%A4%23");
        assert_eq!(
            uri("mailto:a@example.invalid"),
            "mailto:a@example.invalid",
            "any scheme, with or without //"
        );
        assert_eq!(
            uri("/srv/x:y"),
            "file:///srv/x:y",
            "an absolute path is a path before a scheme is looked for"
        );
        assert_eq!(
            uri("./a:b"),
            "file:///home/a/docs/a:b",
            "no scheme: a relative path, '.' resolved"
        );
        assert_eq!(uri("../b.md"), "file:///home/a/b.md");
        let relative = commandline_uri("notes.md", Path::new("relative"));
        assert!(relative.is_err(), "{relative:?}");
    }
}
