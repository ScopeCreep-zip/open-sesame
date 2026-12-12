//! Generate literal product identity constants and the identity
//! manifest from exactly two authoritative inputs:
//! `OPEN_SESAME_TEAM_ID` and `OPEN_SESAME_DOMAIN`, validated and derived
//! by `sesame_product_identity::v1`.
//!
//! `OPEN_SESAME_REQUIRE_PRODUCTION_IDENTITY=1` (set by release and
//! packaging builds) makes missing or development identity a build
//! failure. Partial production identity always fails.

use std::env;
use std::fs;
use std::path::PathBuf;

use sesame_product_identity::v1 as identity;

const TEAM_ID_VAR: &str = "OPEN_SESAME_TEAM_ID";
const DOMAIN_VAR: &str = "OPEN_SESAME_DOMAIN";
const REQUIRE_VAR: &str = "OPEN_SESAME_REQUIRE_PRODUCTION_IDENTITY";

/// The value of build input `name`, registered with cargo for rebuilds.
#[expect(
    clippy::disallowed_methods,
    reason = "the product identity inputs are build inputs read by the build script, not locations"
)]
fn read_var(name: &str) -> Option<String> {
    println!("cargo:rerun-if-env-changed={name}");
    match env::var(name) {
        Ok(value) => Some(value),
        Err(env::VarError::NotPresent) => None,
        Err(env::VarError::NotUnicode(_)) => {
            fail(&format!("{name} is not valid Unicode"));
        }
    }
}

fn fail(message: &str) -> ! {
    eprintln!("error: product identity: {message}");
    std::process::exit(1);
}

/// Write `OUT_DIR/product_identity.rs` (the constants `sesame-types`
/// splices into `v1::product_identity`) and `OUT_DIR/product-identity.json`
/// (the manifest packaging and release validation read).
#[expect(
    clippy::disallowed_methods,
    reason = "OUT_DIR is cargo's contract with a build script"
)]
pub fn main() {
    let team_id = read_var(TEAM_ID_VAR);
    let domain = read_var(DOMAIN_VAR);
    let require_production = match read_var(REQUIRE_VAR).as_deref() {
        None | Some("0") => false,
        Some("1") => true,
        Some(other) => fail(&format!("{REQUIRE_VAR} must be 0 or 1, found {other:?}")),
    };

    let inputs =
        identity::resolve_inputs(team_id.as_deref(), domain.as_deref(), require_production)
            .unwrap_or_else(|error| fail(&error.to_string()));
    let derived = identity::derive(&inputs).unwrap_or_else(|error| fail(&error.to_string()));

    let manifest = manifest_json(&derived);
    let out_dir = PathBuf::from(
        env::var_os("OUT_DIR").unwrap_or_else(|| fail("OUT_DIR is not set by cargo")),
    );
    fs::write(
        out_dir.join("product_identity.rs"),
        derived.to_rust_source(&manifest),
    )
    .unwrap_or_else(|error| fail(&format!("writing generated identity: {error}")));
    fs::write(out_dir.join("product-identity.json"), &manifest)
        .unwrap_or_else(|error| fail(&format!("writing identity manifest: {error}")));
}

/// Structurally encoded identity manifest consumed by packaging and
/// release validation.
fn manifest_json(derived: &identity::DerivedIdentity) -> String {
    let mut object = serde_json::Map::new();
    object.insert(
        "schema_version".to_owned(),
        serde_json::Value::from(identity::MANIFEST_SCHEMA_VERSION),
    );
    object.insert(
        "development".to_owned(),
        serde_json::Value::Bool(derived.development),
    );
    for (name, value) in derived.string_fields() {
        if object
            .insert(name.to_owned(), serde_json::Value::String(value.to_owned()))
            .is_some()
        {
            fail(&format!("duplicate manifest key {name}"));
        }
    }
    let mut json = serde_json::to_string_pretty(&serde_json::Value::Object(object))
        .unwrap_or_else(|error| fail(&format!("encoding identity manifest: {error}")));
    json.push('\n');
    json
}
