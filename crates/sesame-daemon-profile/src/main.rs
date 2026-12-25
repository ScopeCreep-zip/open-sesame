//! The profile daemon's executable.

mod v1;

fn main() -> anyhow::Result<()> {
    v1::main(sesame_types::v1::exact::driver::Governance::start())
}
