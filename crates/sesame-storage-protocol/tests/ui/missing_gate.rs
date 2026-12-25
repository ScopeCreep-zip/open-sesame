#[macro_use]
#[path = "../../src/v1/helper_calls.rs"]
mod helper_calls;

fn main() {
    let _: Option<sesame_storage_protocol::v1::HelperCapability> = helper_calls!(@gate Apply []);
}
