//! The storage helper (`sesame_storage_helper::v1::entry`).

fn main() -> std::process::ExitCode {
    sesame_storage_helper::v1::entry::run(sesame_types::v1::exact::driver::Governance::start())
}
