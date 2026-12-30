#[macro_use]
#[path = "../../src/v1/configuration_names.rs"]
mod configuration_names;
#[macro_use]
#[path = "../../src/v1/members.rs"]
mod members;
mod v1 {
    pub use sesame_types::v1::MemberSet;
}

members! {
    Kinds,
    Kind,
    "kind",
    Read = 0 => "read",
    Write = 2 => "write",
}

fn main() {}
