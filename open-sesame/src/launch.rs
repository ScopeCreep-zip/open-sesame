use core_layout::Layout;
use core_types::{
    EventKind, LaunchFailure, LaunchOutcome, LaunchTarget, SecurityLevel, TrustProfileName,
};
use owo_colors::OwoColorize;
use std::path::Path;

use crate::helpers::{table, unexpected};
use crate::ipc::{connect, rpc, rpc_within};

pub(crate) async fn cmd_launch_search(
    layout: &Layout,
    query: &str,
    max_results: u32,
    profile: Option<TrustProfileName>,
) -> anyhow::Result<()> {
    let client = connect(layout).await?;
    let event = EventKind::LaunchQuery {
        query: query.to_owned(),
        max_results,
        profile,
        window_app_ids: Vec::new(),
    };
    match rpc(&client, event, SecurityLevel::Internal).await? {
        EventKind::LaunchQueryResponse { results, .. } if results.is_empty() => {
            println!("{}", "No results.".dimmed());
        }
        EventKind::LaunchQueryResponse {
            results,
            matched,
            total,
            ..
        } => {
            let mut table = table(&["Name", "ID", "Actions", "Score"]);
            for r in &results {
                let actions: Vec<&str> = r.actions.iter().map(|a| a.id.as_str()).collect();
                table.add_row(vec![
                    r.name.clone(),
                    r.entry_id.clone(),
                    actions.join(", "),
                    format!("{:.2}", r.score),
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
        other => return Err(unexpected(&other)),
    }
    Ok(())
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
fn print_processes(entry_id: &str, processes: &[core_types::LaunchedProcess]) {
    for process in processes {
        let pid = process.pid.map_or_else(
            || "in another PID namespace".to_owned(),
            |pid| format!("PID {pid}"),
        );
        let state = match process.state {
            core_types::ProcessState::Running => "running",
            core_types::ProcessState::Ended => "ended before observation",
            core_types::ProcessState::Unobserved => "process state unobserved",
        };
        println!(
            "Launched {} ({pid}, unit {}, {state})",
            entry_id.green(),
            process.unit
        );
    }
}

pub(crate) async fn cmd_launch_run(layout: &Layout, run: Run<'_>) -> anyhow::Result<()> {
    let target = match run.action {
        Some(action) => LaunchTarget::Action {
            id: run.entry_id.to_owned(),
            action: action.to_owned(),
        },
        None => LaunchTarget::Entry {
            id: run.entry_id.to_owned(),
        },
    };
    let cwd = std::env::current_dir()?;
    let uris = run
        .files
        .iter()
        .map(|arg| commandline_uri(arg, &cwd))
        .collect::<anyhow::Result<_>>()?;
    let client = connect(layout).await?;
    let event = EventKind::LaunchExecute {
        request: core_types::LaunchExecuteRequest {
            target,
            profile: run.profile,
            tags: run.tags.to_vec(),
            launch_args: Vec::new(),
            uris,
            // No surface of its own: the compositor decides the new
            // window's focus.
            activation_token: None,
            // Named on the command line, not chosen from a search.
            query: None,
        },
    };
    let response = rpc_within(
        &client,
        event,
        SecurityLevel::Internal,
        core_types::LAUNCH_REPLY_TIMEOUT,
    )
    .await?;
    let outcome = match response {
        EventKind::LaunchExecuteResponse { outcome } => outcome,
        other => return Err(unexpected(&other)),
    };
    match outcome {
        LaunchOutcome::Launched { processes } => {
            print_processes(run.entry_id, &processes);
            Ok(())
        }
        LaunchOutcome::PartiallyLaunched { processes, failure } => {
            print_processes(run.entry_id, &processes);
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
/// else an argument with a URI scheme (`core_types::uri_scheme`) as that
/// URI, else a path relative to `cwd`; a path as its `file://` URI
/// (`core_types::path_to_file_uri`).
///
/// # Errors
///
/// A relative argument with a relative `cwd`: it names no absolute path.
fn commandline_uri(arg: &str, cwd: &Path) -> anyhow::Result<String> {
    if !Path::new(arg).is_absolute() && core_types::uri_scheme(arg).is_some() {
        return Ok(arg.to_owned());
    }
    let path = cwd.join(arg);
    core_types::path_to_file_uri(&path)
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
