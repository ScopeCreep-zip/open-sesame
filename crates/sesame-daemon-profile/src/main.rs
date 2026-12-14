//! The profile daemon's executable.

mod v1;

fn main() -> anyhow::Result<()> {
    v1::main()
}
