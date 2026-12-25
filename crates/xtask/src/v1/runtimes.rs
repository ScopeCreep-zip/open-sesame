//! Check binary feature selections independently of workspace unification.

use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    process::Command,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Runtime {
    None,
    Tokio,
}

fn runtime(name: &str, manifest: &toml::Table) -> Result<Runtime> {
    match manifest
        .get("package")
        .and_then(|p| p.get("metadata"))
        .and_then(|m| m.get("sesame"))
        .and_then(|s| s.get("runtime"))
        .and_then(toml::Value::as_str)
    {
        Some("none") => Ok(Runtime::None),
        Some("tokio") => Ok(Runtime::Tokio),
        _ => bail!("{name}: package.metadata.sesame.runtime must be 'none' or 'tokio'"),
    }
}

fn selections(matrix: &toml::Table) -> Result<BTreeMap<&str, BTreeSet<Vec<&str>>>> {
    let mut result = BTreeMap::<_, BTreeSet<_>>::new();
    for (profile, selection) in matrix {
        if profile == "targets" {
            continue;
        }
        let strings = |key: &str| {
            selection
                .get(key)
                .and_then(toml::Value::as_array)
                .with_context(|| format!("missing {profile}.{key}"))?
                .iter()
                .map(|v| {
                    v.as_str()
                        .filter(|s| !s.is_empty())
                        .with_context(|| format!("invalid {profile}.{key}"))
                })
                .collect::<Result<Vec<_>>>()
        };
        let flags = strings("flags")?;
        let packages = strings("packages")?;
        ensure!(!packages.is_empty(), "empty package selection {profile}");
        for package in packages {
            result.entry(package).or_default().insert(flags.clone());
        }
    }
    ensure!(!result.is_empty(), "empty package matrix");
    Ok(result)
}

pub(super) fn check(root: &Path) -> Result<()> {
    let manifest: toml::Table = toml::from_str(&fs::read_to_string(root.join("Cargo.toml"))?)?;
    let members = manifest
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(toml::Value::as_array)
        .context("missing workspace members")?;
    let matrix = toml::from_str(&fs::read_to_string(root.join("nix/packages.toml"))?)?;
    let mut builds = selections(&matrix)?;
    let mut checked = 0;
    for member in members {
        let directory = root.join(member.as_str().context("invalid workspace member")?);
        let package: toml::Table =
            toml::from_str(&fs::read_to_string(directory.join("Cargo.toml"))?)?;
        if !directory.join("src/main.rs").is_file()
            && !directory.join("src/bin").is_dir()
            && !package.contains_key("bin")
        {
            continue;
        }
        let name = package
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
            .context("missing package name")?;
        let policy = runtime(name, &package)?;
        // Keep both development configurations covered even for binaries
        // shipped outside the Linux derivations (e.g. the macOS mounter).
        let mut configurations = builds.remove(name).unwrap_or_default();
        configurations.extend([vec![], vec!["--no-default-features"]]);
        for flags in configurations {
            let mut command = Command::new(super::CARGO);
            command.current_dir(root).args([
                "tree",
                "--locked",
                "-e",
                "normal",
                "-p",
                name,
                "--target",
                "all",
                "--prefix",
                "depth",
                "--format",
                "|{p}|{f}|",
                "--color",
                "never",
            ]);
            command.args(flags);
            let output = command
                .output()
                .with_context(|| format!("run {command:?}"))?;
            ensure!(
                output.status.success(),
                "{command:?}: {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            inspect(name, policy, std::str::from_utf8(&output.stdout)?)
                .with_context(|| format!("{command:?}"))?;
            checked += 1;
        }
    }
    ensure!(checked > 0, "workspace contains no binary packages");
    ensure!(
        builds.is_empty(),
        "package matrix entries without binaries: {builds:?}"
    );
    Ok(())
}

fn inspect(binary: &str, policy: Runtime, tree: &str) -> Result<()> {
    let synchronous = policy == Runtime::None;
    let mut path = Vec::new();
    for line in tree.lines() {
        let mut parts = line.split('|');
        let depth: usize = parts.next().context("missing depth")?.trim().parse()?;
        let (name, _) = parts
            .next()
            .and_then(|p| p.split_once(" v"))
            .with_context(|| format!("invalid package line {line}"))?;
        let features = parts.next().context("missing features")?;
        ensure!(
            parts.next().is_some() && depth <= path.len(),
            "invalid tree line {line}"
        );
        ensure!(
            depth != 0 || (path.is_empty() && name == binary),
            "unexpected root: {line}"
        );
        path.truncate(depth);
        // --target all includes uuid's JS bindings. Only this third-party
        // edge is JS-specific; the Linux metadata check traverses every edge.
        let js_binding = name == "futures-util" && path.last() == Some(&"js-sys");
        path.push(name);
        let forbidden = match name {
            "async-io" | "async-executor" => true,
            "zruntime" => synchronous || features.split(',').any(|f| f == "runtime"),
            "zbus" => synchronous || features.split(',').any(|f| f == "default-rt"),
            "tokio" | "ashpd" | "oo7" | "sesame-platform-linux-bus" => synchronous,
            "futures-util" => synchronous && !js_binding,
            _ => false,
        };
        if forbidden {
            bail!(
                "forbidden runtime dependency: {} [{features}]",
                path.join(" → ")
            );
        }
    }
    ensure!(!path.is_empty(), "empty tree for {binary}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_policy_is_mandatory_and_independent_of_the_package_name() {
        for declaration in ["", "runtime = 'async'", "runtime = 3"] {
            let manifest =
                toml::from_str(&format!("[package.metadata.sesame]\n{declaration}")).unwrap();
            assert!(runtime("custom", &manifest).is_err());
        }
        for (name, expected) in [("none", Runtime::None), ("tokio", Runtime::Tokio)] {
            let manifest =
                toml::from_str(&format!("[package.metadata.sesame]\nruntime='{name}'")).unwrap();
            assert_eq!(runtime("custom", &manifest).unwrap(), expected);
        }
    }

    #[test]
    fn package_features_are_scoped_to_their_build() {
        let matrix = toml::from_str(
            "[server]\npackages=['a','b']\nflags=['--no-default-features','--features','probe']\n[desktop]\npackages=['b']\nflags=[]"
        ).unwrap();
        let builds = selections(&matrix).unwrap();
        let flags = vec!["--no-default-features", "--features", "probe"];
        assert_eq!(builds["a"], BTreeSet::from([flags.clone()]));
        assert_eq!(builds["b"], BTreeSet::from([vec![], flags]));
    }

    #[test]
    fn packaged_feature_exposes_a_renamed_runtime_in_a_real_tree() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        for directory in ["nix", "app/src", "tokio/src"] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers=['app','tokio']\nresolver='2'",
        )
        .unwrap();
        fs::write(root.join("app/Cargo.toml"), "[package]\nname='app'\nversion='1.0.0'\nedition='2024'\n[package.metadata.sesame]\nruntime='none'\n[dependencies]\nhidden={package='tokio',path='../tokio',optional=true}\n[features]\nprobe=['dep:hidden']").unwrap();
        fs::write(
            root.join("tokio/Cargo.toml"),
            "[package]\nname='tokio'\nversion='1.0.0'\nedition='2024'",
        )
        .unwrap();
        fs::write(root.join("app/src/main.rs"), "fn main() {}").unwrap();
        fs::write(root.join("tokio/src/lib.rs"), "").unwrap();
        let output = Command::new(super::super::CARGO)
            .current_dir(root)
            .args(["generate-lockfile", "--offline"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let matrix = root.join("nix/packages.toml");
        fs::write(&matrix, "[test]\npackages=['app']\nflags=[]").unwrap();
        check(root).unwrap();
        fs::write(
            &matrix,
            "[test]\npackages=['app']\nflags=['--features','probe']",
        )
        .unwrap();
        let error = check(root).unwrap_err();
        assert!(format!("{error:#}").contains("app → tokio"), "{error:#}");
    }

    #[test]
    fn injected_edges_are_checked_by_package_and_feature() {
        let stage = "sesame-storage-session-enter";
        let tree = |root: &str, edge: &str| {
            format!("0|{root} v1.0.0||\n1|client v1.0.0||\n2|{edge} v1.0.0||")
        };
        for name in [
            "tokio",
            "zbus",
            "ashpd",
            "oo7",
            "futures-util",
            "zruntime",
            "async-io",
            "async-executor",
            "sesame-platform-linux-bus",
        ] {
            let error = inspect(stage, Runtime::None, &tree(stage, name)).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(&format!("{stage} → client → {name}"))
            );
        }
        inspect(stage, Runtime::None, &tree(stage, "tokio-macros")).unwrap();
        for (name, feature) in [("zbus", "default-rt"), ("zruntime", "runtime")] {
            let base = tree("xtask", name);
            inspect("xtask", Runtime::Tokio, &base).unwrap();
            assert!(
                inspect(
                    "xtask",
                    Runtime::Tokio,
                    &base.replace("||", &format!("|other,{feature}|"))
                )
                .is_err()
            );
        }
        assert!(inspect(stage, Runtime::None, "").is_err());
        assert!(inspect(stage, Runtime::None, "not a tree").is_err());
        assert!(inspect(stage, Runtime::None, &tree("xtask", "client")).is_err());
        let js = tree(stage, "js-sys") + "\n3|futures-util v0.3.0||";
        inspect(stage, Runtime::None, &js).unwrap();
        assert!(
            inspect(
                stage,
                Runtime::None,
                &(js + "\n1|futures-util v0.3.0|| (*)")
            )
            .is_err()
        );
    }
}
