//! daemon-launcher: the application launcher daemon
//! (`daemon_launcher::daemon`), and, as `daemon-launcher exec`, the helper
//! each application process starts as (`daemon_launcher::spawn`).

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<std::process::ExitCode> {
    daemon_launcher::daemon::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("daemon-launcher runs on Linux only");
    std::process::ExitCode::FAILURE
}
