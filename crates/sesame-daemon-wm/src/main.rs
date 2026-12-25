//! The window manager daemon (`sesame_daemon_wm::v1::daemon`).

fn main() -> anyhow::Result<()> {
    sesame_daemon_wm::v1::main(sesame_types::v1::exact::driver::Governance::start())
}
