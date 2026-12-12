//! The build script: the product identity constants and manifest
//! (`build/v1`).

#[path = "build/v1/mod.rs"]
mod v1;

fn main() {
    v1::main();
}
