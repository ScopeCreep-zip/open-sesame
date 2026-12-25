#[macro_use]
#[path = "../../src/v1/helper_calls.rs"]
mod helper_calls;
use sesame_storage_protocol::v1::HelperCapability;

fn main() {
    let _: Option<HelperCapability> = helper_calls!(@gate Negotiate [Inspect]);
}
