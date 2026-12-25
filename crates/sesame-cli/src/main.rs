//! The `sesame` executable.

fn main() -> std::process::ExitCode {
    sesame_cli::v1::main(sesame_types::v1::exact::driver::Governance::start())
}
