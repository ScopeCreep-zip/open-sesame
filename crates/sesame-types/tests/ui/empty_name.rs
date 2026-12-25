#[macro_use]
#[path = "../../src/v1/configuration_names.rs"]
mod configuration_names;

#[derive(Clone, Copy)]
pub enum Mode {
    Read,
}
configuration_names!(Mode { Read => "" });

fn main() {}
