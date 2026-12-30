#[macro_use]
#[path = "../../src/v1/helper_calls.rs"]
mod helper_calls;
use sesame_types::v1::HelperCapability;

fn main() {
    let _: Option<HelperCapability> = helper_calls!(@gate Negotiate [Inspect]);
}
