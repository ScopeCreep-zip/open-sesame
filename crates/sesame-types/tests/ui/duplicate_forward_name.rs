#[macro_use]
#[path = "../../src/v1/configuration_names.rs"]
mod configuration_names;

const RIGHT: &str = "workspace.admin";

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Right {
    Admin = 0,
    Destroy = 1,
}
configuration_names!(@forward Right { Admin => RIGHT, Destroy => RIGHT });

fn main() {}
