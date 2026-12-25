#[macro_use]
#[path = "../../src/v1/authentication/refusals.rs"]
mod refusals;

refusals! { Required => "required", Failed => "required", }

fn main() {}
