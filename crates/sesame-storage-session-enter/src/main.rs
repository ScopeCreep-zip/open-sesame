#[path = "v1/executable.rs"]
mod v1;

fn main() -> std::process::ExitCode {
    v1::run(sesame_types::v1::exact::driver::Governance::start())
}
