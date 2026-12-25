#[macro_use]
#[path = "../../src/v1/capabilities.rs"]
mod capabilities;

capabilities! { enum { Inspect = 0, Plan = 0 } }

fn main() {}
