//! The application launcher daemon (`sesame_daemon_launcher::v1::daemon`),
//! and, with the `exec` subcommand, the helper each application process
//! starts as (`sesame_daemon_launcher::v1::spawn`).

#![deny(clippy::unreachable)]

fn main() -> anyhow::Result<std::process::ExitCode> {
    sesame_daemon_launcher::v1::main(sesame_types::v1::exact::driver::Governance::start())
}
