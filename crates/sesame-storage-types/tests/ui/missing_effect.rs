#[macro_use]
#[path = "../../src/v1/authorization/effects/classifications.rs"]
mod classifications;

enum StorageEffect {
    Mount,
    Destroy,
}
enum AuthorizationRequirement {
    Administrative,
}

classifications! { Mount => Administrative }

fn main() {}
