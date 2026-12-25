//! `cargo xtask sandbox-docs`: the user guide's sandbox tables, rendered
//! from `sesame_daemon::v1::sandbox` (each capability's grants, each
//! daemon's declared capabilities, and the system call tables of `x86_64`
//! and `aarch64`). `--check` fails when the committed file differs.

use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result, bail};
use sesame_daemon::v1::sandbox::{Call, Grants, Need, aarch64, declared, x86_64};
use sesame_types::v1::Daemon;
use sesame_types::v1::DaemonCapability;

/// The rendered file, relative to the workspace root; included by
/// `docs/src/architecture/sandbox-model.md`.
pub(super) const OUTPUT: &str = "docs/src/architecture/sandbox-tables.md";

/// One architecture's table: the runtime's calls and each capability's.
struct Table {
    arch: &'static str,
    runtime: &'static [Call],
    calls: fn(DaemonCapability) -> &'static [Call],
}

const TABLES: [Table; 2] = [
    Table {
        arch: "x86_64",
        runtime: x86_64::RUNTIME,
        calls: x86_64::calls,
    },
    Table {
        arch: "aarch64",
        runtime: aarch64::RUNTIME,
        calls: aarch64::calls,
    },
];

/// `text` as one table cell: a `|` in it would end the cell (GFM's `\|`
/// keeps it).
fn cell(text: &str) -> String {
    text.replace('|', "\\|")
}

fn names(capabilities: &[DaemonCapability]) -> String {
    capabilities
        .iter()
        .map(|c| format!("`{c:?}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The calls of `calls` a probe proves, as one cell.
fn proven(calls: &[Call]) -> String {
    let proven: Vec<String> = calls
        .iter()
        .filter(|call| call.need == Need::Probe)
        .map(|call| format!("`{}`", call.name))
        .collect();
    if proven.is_empty() {
        "none".to_owned()
    } else {
        proven.join(", ")
    }
}

/// The rendered Markdown.
fn render() -> String {
    let mut out = String::new();
    out.push_str(
        "<!-- Rendered by `cargo xtask sandbox-docs` from crates/sesame-daemon/src/v1/sandbox. -->\n\
         <!-- Edit the tables there, then render again. -->\n\
         <!-- An include fragment of sandbox-model.md, which holds its title. -->\n\
         <!-- markdownlint-disable-file MD041 -->\n\n",
    );
    out.push_str("### Capabilities\n\n| Capability | Grants |\n| --- | --- |\n");
    for capability in DaemonCapability::ALL {
        let _ = writeln!(out, "| `{capability:?}` | {} |", cell(capability.grants()));
    }
    out.push_str("\n### Daemons\n\n| Daemon | Capabilities |\n| --- | --- |\n");
    for daemon in Daemon::ALL {
        let cell = match declared(daemon) {
            None => "none: no in-process sandbox".to_owned(),
            Some(declared) => {
                let mut cell = names(declared.always);
                if !declared.desktop.is_empty() {
                    let _ = write!(cell, "; desktop build: {}", names(declared.desktop));
                }
                if !declared.wayland_session.is_empty() {
                    let _ = write!(
                        cell,
                        "; in a Wayland session: {}",
                        names(declared.wayland_session)
                    );
                }
                cell
            }
        };
        let _ = writeln!(out, "| {daemon} | {cell} |");
    }
    for table in &TABLES {
        let _ = write!(
            out,
            "\n### System calls: {arch}\n\n\
             Every sandboxed daemon's allowlist is the runtime's calls and its capabilities'\n\
             calls. A call listed as proven is made by its capability probe's work, which\n\
             is refused that call during the work without it on every CI architecture.\n\n\
             | Table | Calls proven by the probe |\n| --- | --- |\n",
            arch = table.arch
        );
        let _ = writeln!(out, "| runtime | {} |", proven(table.runtime));
        for capability in DaemonCapability::ALL {
            let calls = (table.calls)(capability);
            if !calls.is_empty() {
                let _ = writeln!(out, "| `{capability:?}` | {} |", proven(calls));
            }
        }
        out.push_str("\n| Table | Call | The code path that makes it |\n| --- | --- | --- |\n");
        let tables = std::iter::once(("runtime".to_owned(), table.runtime)).chain(
            DaemonCapability::ALL
                .iter()
                .map(|c| (format!("`{c:?}`"), (table.calls)(*c))),
        );
        for (name, calls) in tables {
            for call in calls {
                if let Need::Path(why) = call.need {
                    let _ = writeln!(out, "| {name} | `{}` | {} |", call.name, cell(why));
                }
            }
        }
    }
    out
}

/// Write the tables to `path`, or with `check` fail when the file there
/// differs from them, naming the task that writes it.
pub(super) fn sandbox_docs(path: &Path, check: bool) -> Result<()> {
    let rendered = render();
    if check {
        let committed =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        if committed != rendered {
            bail!(
                "{} differs from the daemons' sandbox tables: run `cargo xtask sandbox-docs`",
                path.display()
            );
        }
        println!("{} is current", path.display());
        return Ok(());
    }
    std::fs::write(path, rendered).with_context(|| format!("write {}", path.display()))?;
    println!("created {}", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a run writes, the check then holds current; a file that differs,
    /// it refuses and names the task.
    #[test]
    fn the_check_holds_what_a_run_writes_and_refuses_anything_else() {
        let scratch = tempfile::tempdir().unwrap();
        let path = scratch.path().join("sandbox-tables.md");

        sandbox_docs(&path, false).unwrap();
        sandbox_docs(&path, true).unwrap();

        std::fs::write(&path, render().replace("runtime", "runtime, edited")).unwrap();
        let refused = sandbox_docs(&path, true).unwrap_err().to_string();
        assert!(refused.contains("cargo xtask sandbox-docs"), "{refused}");
    }

    /// Every capability, and every daemon, has its row.
    #[test]
    fn every_capability_and_every_daemon_has_its_row() {
        let rendered = render();
        for capability in DaemonCapability::ALL {
            assert!(
                rendered.contains(&format!("| `{capability:?}` | ")),
                "{capability:?}"
            );
        }
        for daemon in Daemon::ALL {
            assert!(rendered.contains(&format!("| {daemon} | ")), "{daemon}");
        }
    }

    /// The committed file is the one the run writes: the repository's own
    /// check, as `--check` runs it.
    #[test]
    fn the_committed_tables_are_current() {
        let root = super::super::workspace_root().unwrap();
        sandbox_docs(&root.join(OUTPUT), true).unwrap();
    }
}
