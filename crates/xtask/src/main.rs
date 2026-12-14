//! The repository tool (`cargo xtask <task>`).

mod v1;

fn main() -> anyhow::Result<()> {
    v1::main()
}
