#[macro_use]
#[path = "../../src/v1/configuration_names.rs"]
mod configuration_names;

#[derive(Clone, Copy)]
pub enum Mode {
    Read,
    Write,
}
configuration_names!(Mode { Write => "write", Read => "read" });

fn main() {}
