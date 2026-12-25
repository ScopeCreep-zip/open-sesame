#[macro_use]
#[path = "../../src/v1/authorization/effects/classifications.rs"]
mod classifications;

enum StorageEffect {
    Mount,
}
enum AuthorizationRequirement {
    Administrative,
    None,
}

classifications! { Mount => Administrative, Mount => None }

fn main() {}
