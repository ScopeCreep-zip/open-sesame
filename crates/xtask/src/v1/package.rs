//! `cargo xtask package-inputs --helper <executable>`: what the deb and rpm
//! packages take from a build beside its executables.
//!
//! - `target/helper`: the storage helper's system units, tmpfiles, polkit
//!   actions, preset and identity manifest, rendered by the built helper
//!   itself (`render-linux-units`), so they carry the identity it was built
//!   with.
//! - `target/man`, `target/completions`: as `man` and `completions` render
//!   them.
//! - `target/package-scripts`: each package's maintainer scripts. The
//!   user units each package ships are the daemons' (`Daemon::unit`,
//!   `Daemon::target_of`); the system units are the ones the built helper
//!   rendered. The scripts are the platforms' own fragments: debhelper's
//!   user-unit autoscripts (`postinst-systemd-user-enable`,
//!   `postinst-systemd-user-restart`, `prerm-systemd-user-stop`,
//!   `postrm-systemd-user`, `postrm-systemd-user-reload-only`, as
//!   `dh_installsystemduser` composes them), cargo-deb's port of
//!   `dh_installsystemd` for the system units (`#DEBHELPER#`), and the
//!   bodies of systemd's RPM macros (`%systemd_user_post`,
//!   `%systemd_post`, `%systemd_user_preun`, `%systemd_preun`,
//!   `%systemd_user_posttrans_with_restart`,
//!   `%systemd_posttrans_with_restart`, `%tmpfiles_create`). No script
//!   names a unit by hand.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use anyhow::{Context, Result, bail};
use sesame_types::v1::Daemon;

use super::{
    COMPLETIONS_DIR, HELPER_DIR, MAN_DIR, SCRIPTS_DIR, completions, entries, man,
    replace_directory, report,
};

/// The program that applies systemd's unit policy from an RPM scriptlet
/// (`macros.systemd.in`: `{{SYSTEMD_UPDATE_HELPER_PATH}}`).
const UPDATE_HELPER: &str = "/usr/lib/systemd/systemd-update-helper";

/// Where the tmpfiles configuration is installed.
const TMPFILES_DIR: &str = "/usr/lib/tmpfiles.d";

/// The first line of every script after its interpreter.
const PREAMBLE: &str = "# Rendered by `cargo xtask package-inputs` from the daemons' definitions and\n\
                        # the storage helper's units as the build rendered them: render again rather\n\
                        # than edit.\n";

/// What the debhelper fragments act on in each maintainer script phase.
const DEB_CONFIGURE: &str = "if [ \"$1\" = \"configure\" ] || [ \"$1\" = \"abort-upgrade\" ] || [ \"$1\" = \"abort-deconfigure\" ] || [ \"$1\" = \"abort-remove\" ] ; then";

/// What the headless package prints when it is first installed.
const FIRST_INSTALL: &str = "open-sesame: first-time setup is 'sesame init', run as the user";

/// What the headless package prints when it is upgraded. Whether a release
/// needs setup again is each installation's own state, which `sesame
/// status` reads: no script names a release.
const UPGRADED: &str =
    "open-sesame: run 'sesame status' as each user; it names any setup this release needs";

/// The two packages and the daemons each ships.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Package {
    /// `open-sesame`: the headless daemons, the command line, the storage
    /// helper.
    Headless,
    /// `open-sesame-desktop`: the desktop daemons.
    Desktop,
}

impl Package {
    const ALL: [Self; 2] = [Self::Headless, Self::Desktop];

    /// The directory of its scripts under `deb/` and `rpm/`.
    const fn directory(self) -> &'static str {
        match self {
            Self::Headless => "headless",
            Self::Desktop => "desktop",
        }
    }

    const fn desktop(self) -> bool {
        matches!(self, Self::Desktop)
    }

    /// The services of its daemons, in name order.
    fn services(self) -> Vec<String> {
        let mut services: Vec<String> = Daemon::ALL
            .into_iter()
            .filter(|daemon| daemon.desktop() == self.desktop())
            .map(Daemon::unit)
            .collect();
        services.sort();
        services
    }

    /// Every user unit it ships: its services and their target, in name
    /// order.
    fn user_units(self) -> Vec<String> {
        let mut units = self.services();
        units.push(Daemon::target_of(self.desktop()).to_owned());
        units.sort();
        units
    }
}

/// The storage helper's system units and tmpfiles configuration, by the
/// names the built helper rendered them under.
#[derive(Debug)]
pub(super) struct HelperUnits {
    socket: String,
    service: String,
    tmpfiles: String,
}

impl HelperUnits {
    /// The one `.socket`, `.service` and `.conf` in `dir`.
    pub(super) fn found_in(dir: &Path) -> Result<Self> {
        let names: Vec<String> = entries(dir)?
            .iter()
            .filter_map(|path| path.file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        let one = |suffix: &str| -> Result<String> {
            let found: Vec<&String> = names.iter().filter(|name| name.ends_with(suffix)).collect();
            match found.as_slice() {
                [name] => Ok((*name).clone()),
                _ => bail!(
                    "{} holds {} files ending {suffix}, where the helper renders one: {names:?}",
                    dir.display(),
                    found.len()
                ),
            }
        };
        Ok(Self {
            socket: one(".socket")?,
            service: one(".service")?,
            tmpfiles: one(".conf")?,
        })
    }
}

/// Render the helper's artifacts with the built `helper`, then the man
/// pages, the completions and the maintainer scripts.
pub(super) fn package_inputs(root: &Path, helper: &Path) -> Result<()> {
    let helper = root.join(helper);
    let helper_dir = root.join(HELPER_DIR);
    replace_directory(&helper_dir, |staging| {
        let status = process::Command::new(&helper)
            .arg("render-linux-units")
            .arg(staging)
            .stdout(process::Stdio::null())
            .status()
            .with_context(|| format!("run {}", helper.display()))?;
        if !status.success() {
            bail!("{} render-linux-units failed: {status}", helper.display());
        }
        Ok(())
    })?;
    report(&helper_dir)?;
    man(&root.join(MAN_DIR))?;
    completions(&root.join(COMPLETIONS_DIR))?;
    let units = HelperUnits::found_in(&helper_dir)?;
    let scripts_dir = root.join(SCRIPTS_DIR);
    replace_directory(&scripts_dir, |staging| write_scripts(staging, &units))?;
    for package in Package::ALL {
        for format in ["deb", "rpm"] {
            report(&scripts_dir.join(format).join(package.directory()))?;
        }
    }
    Ok(())
}

/// Every package's scripts written under `out`, executable.
fn write_scripts(out: &Path, units: &HelperUnits) -> Result<()> {
    for (path, text) in scripts(units) {
        let path = out.join(path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
        fs::write(&path, text).with_context(|| format!("write {}", path.display()))?;
        set_executable(&path)?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("make {} executable", path.display()))
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> Result<()> {
    Ok(())
}

/// Every script, by its path under the scripts directory.
fn scripts(units: &HelperUnits) -> Vec<(PathBuf, String)> {
    let mut scripts = Vec::new();
    for package in Package::ALL {
        let system = (package == Package::Headless).then_some(units);
        let deb = PathBuf::from("deb").join(package.directory());
        scripts.push((deb.join("postinst"), deb_postinst(package)));
        scripts.push((deb.join("prerm"), deb_prerm(package)));
        scripts.push((deb.join("postrm"), deb_postrm(package)));
        let rpm = PathBuf::from("rpm").join(package.directory());
        scripts.push((rpm.join("post"), rpm_post(package, system)));
        scripts.push((rpm.join("preun"), rpm_preun(package, system)));
        scripts.push((rpm.join("posttrans"), rpm_posttrans(package, system)));
    }
    scripts
}

/// `units` each quoted, as `dh_installsystemduser` quotes them.
fn quoted(units: &[String]) -> String {
    units
        .iter()
        .map(|unit| format!("'{unit}'"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn plain(units: &[String]) -> String {
    units.join(" ")
}

/// The deb `postinst`, in three steps.
///
/// 1. Each user unit is enabled unless the administrator disabled it, and
///    its state is kept for purge: `postinst-systemd-user-enable`.
/// 2. The system units' fragments run at `#DEBHELPER#`: the storage
///    helper's socket and service are enabled and started, or restarted
///    after an upgrade.
/// 3. Every user manager is reloaded and the user units are restarted, a
///    stopped unit started only where it is enabled:
///    `postinst-systemd-user-restart`, through `deb-systemd-invoke`.
///
/// The helper's units come before the user units' restart because a
/// daemon's start asks the helper to run it. `dh_installsystemduser` and
/// `dh_installsystemd` are separate programs and order nothing between
/// them, so the order is stated here.
fn deb_postinst(package: Package) -> String {
    let units = package.user_units();
    let mut script = format!("#!/bin/sh\n{PREAMBLE}set -e\n\n");
    for unit in &units {
        let unit = format!("'{unit}'");
        let _ = write!(
            script,
            "{DEB_CONFIGURE}\n\
             \t# The following line should be removed in trixie or trixie+1\n\
             \tdeb-systemd-helper --user unmask {unit} >/dev/null || true\n\
             \n\
             \t# was-enabled defaults to true, so new installations run enable.\n\
             \tif deb-systemd-helper --quiet --user was-enabled {unit} ; then\n\
             \t\t# Enables the unit on first installation, creates new\n\
             \t\t# symlinks on upgrades if the unit file has changed.\n\
             \t\tdeb-systemd-helper --user enable {unit} >/dev/null || true\n\
             \telse\n\
             \t\t# Update the statefile to add new symlinks (if any), which need to be\n\
             \t\t# cleaned up on purge. Also remove old symlinks.\n\
             \t\tdeb-systemd-helper --user update-state {unit} >/dev/null || true\n\
             \tfi\n\
             fi\n\n"
        );
    }
    let _ = write!(
        script,
        "#DEBHELPER#\n\n\
         {DEB_CONFIGURE}\n\
         \tif [ -z \"$DPKG_ROOT\" ] && [ -d /run/systemd/system ]; then\n\
         \t\tdeb-systemd-invoke --user daemon-reload >/dev/null || true\n\
         \t\tdeb-systemd-invoke --user restart {} >/dev/null || true\n\
         \tfi\n\
         fi\n\n",
        quoted(&units)
    );
    if package == Package::Headless {
        let _ = write!(
            script,
            "if [ \"$1\" = \"configure\" ]; then\n\
             \tif [ -z \"$2\" ]; then\n\
             \t\techo \"{FIRST_INSTALL}\"\n\
             \telse\n\
             \t\techo \"{UPGRADED}\"\n\
             \tfi\n\
             fi\n\n"
        );
    }
    script.push_str("exit 0\n");
    script
}

/// The deb `prerm`: the user units stopped on removal alone
/// (`prerm-systemd-user-stop`), then the system units' fragments.
fn deb_prerm(package: Package) -> String {
    format!(
        "#!/bin/sh\n{PREAMBLE}set -e\n\n\
         if [ -z \"$DPKG_ROOT\" ] && [ \"$1\" = remove ] && [ -d /run/systemd/system ] ; then\n\
         \tdeb-systemd-invoke --user stop {} >/dev/null || true\n\
         fi\n\n\
         #DEBHELPER#\n\n\
         exit 0\n",
        quoted(&package.user_units())
    )
}

/// The deb `postrm`: every user manager reloaded on removal
/// (`postrm-systemd-user-reload-only`), the units' enablement state
/// removed on purge (`postrm-systemd-user`), then the system units'
/// fragments.
fn deb_postrm(package: Package) -> String {
    let units = quoted(&package.user_units());
    format!(
        "#!/bin/sh\n{PREAMBLE}set -e\n\n\
         if [ -z \"$DPKG_ROOT\" ] && [ \"$1\" = remove ] && [ -d /run/systemd/system ] ; then\n\
         \t# We reload user instances asynchronously here, as it's after a removal so\n\
         \t# it doesn't need to block until it completes, and we cannot rely on D-Bus\n\
         \t# being available as dbus-user-session is not a mandatory dependency\n\
         \tdeb-systemd-invoke --user --no-dbus daemon-reload >/dev/null || true\n\
         fi\n\n\
         if [ \"$1\" = \"purge\" ]; then\n\
         \tdeb-systemd-helper --user purge {units} >/dev/null || true\n\
         fi\n\n\
         #DEBHELPER#\n\n\
         exit 0\n"
    )
}

/// The rpm `%post`: on first installation the user units' preset applied
/// globally (`%systemd_user_post`); for the helper, its tmpfiles created
/// (`%tmpfiles_create`) and its socket's preset applied (`%systemd_post`).
fn rpm_post(package: Package, system: Option<&HelperUnits>) -> String {
    let mut script = format!(
        "#!/bin/sh\n{PREAMBLE}\n\
         if [ \"$1\" -eq 1 ] && [ -x \"{UPDATE_HELPER}\" ]; then\n\
         \t# Initial installation\n\
         \t{UPDATE_HELPER} install-user-units {} || :\n\
         fi\n",
        plain(&package.user_units())
    );
    if let Some(units) = system {
        let _ = write!(
            script,
            "\nif command -v systemd-tmpfiles >/dev/null; then\n\
             \tsystemd-tmpfiles --create {TMPFILES_DIR}/{} || :\n\
             fi\n\
             \n\
             if [ \"$1\" -eq 1 ] && [ -x \"{UPDATE_HELPER}\" ]; then\n\
             \t# Initial installation\n\
             \t{UPDATE_HELPER} install-system-units {} || :\n\
             fi\n\
             \n\
             if [ \"$1\" -eq 1 ]; then\n\
             \techo \"{FIRST_INSTALL}\"\n\
             else\n\
             \techo \"{UPGRADED}\"\n\
             fi\n",
            units.tmpfiles, units.socket
        );
    }
    script
}

/// The rpm `%preun`: on removal the user units disabled globally and in
/// every user manager (`%systemd_user_preun`); for the helper, its socket
/// and service disabled and stopped (`%systemd_preun`).
fn rpm_preun(package: Package, system: Option<&HelperUnits>) -> String {
    let mut script = format!(
        "#!/bin/sh\n{PREAMBLE}\n\
         if [ \"$1\" -eq 0 ] && [ -x \"{UPDATE_HELPER}\" ]; then\n\
         \t# Package removal, not upgrade\n\
         \t{UPDATE_HELPER} remove-user-units {} || :\n\
         fi\n",
        plain(&package.user_units())
    );
    if let Some(units) = system {
        let _ = write!(
            script,
            "\nif [ \"$1\" -eq 0 ] && [ -x \"{UPDATE_HELPER}\" ]; then\n\
             \t# Package removal, not upgrade\n\
             \t{UPDATE_HELPER} remove-system-units {} {} || :\n\
             fi\n",
            units.socket, units.service
        );
    }
    script
}

/// The rpm `%posttrans`: on an upgrade, its services marked for restart in
/// every running user manager (`%systemd_user_posttrans_with_restart`)
/// and, for the helper, its service in the system manager
/// (`%systemd_posttrans_with_restart`); the systemd package's file
/// triggers act on what is marked once the transaction ends.
fn rpm_posttrans(package: Package, system: Option<&HelperUnits>) -> String {
    let mut script = format!(
        "#!/bin/sh\n{PREAMBLE}\n\
         if [ \"$1\" -ge 2 ] && [ -x \"{UPDATE_HELPER}\" ]; then\n\
         \t# Package upgrade, not uninstall\n\
         \t{UPDATE_HELPER} mark-restart-user-units {} || :\n\
         fi\n",
        plain(&package.services())
    );
    if let Some(units) = system {
        let _ = write!(
            script,
            "\nif [ \"$1\" -ge 2 ] && [ -x \"{UPDATE_HELPER}\" ]; then\n\
             \t# Package upgrade, not install\n\
             \t{UPDATE_HELPER} mark-restart-system-units {} || :\n\
             fi\n",
            units.service
        );
    }
    script
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units() -> HelperUnits {
        HelperUnits {
            socket: "example.workspace-helper.socket".to_owned(),
            service: "example.workspace-helper.service".to_owned(),
            tmpfiles: "example.conf".to_owned(),
        }
    }

    fn script(path: &str) -> String {
        scripts(&units())
            .into_iter()
            .find(|(script, _)| script == Path::new(path))
            .unwrap_or_else(|| panic!("no script {path}"))
            .1
    }

    /// Every daemon's unit is acted on by its own package's scripts and by
    /// no other: each daemon once, with its target.
    #[test]
    fn each_package_acts_on_its_own_daemons_and_their_target() {
        for daemon in Daemon::ALL {
            let (own, other) = if daemon.desktop() {
                ("desktop", "headless")
            } else {
                ("headless", "desktop")
            };
            for format in ["deb/{}/postinst", "rpm/{}/post"] {
                let own_script = script(&format.replace("{}", own));
                let other_script = script(&format.replace("{}", other));
                assert!(own_script.contains(&daemon.unit()), "{daemon} in {own}");
                assert!(
                    !other_script.contains(&daemon.unit()),
                    "{daemon} not in {other}"
                );
                assert!(
                    own_script.contains(daemon.target()),
                    "{daemon}'s target in {own}"
                );
            }
        }
    }

    /// The deb postinst enables each unit unless its administrator
    /// disabled it, and never enables globally: a user who disabled a
    /// unit keeps it disabled, and no unit is started where it is not
    /// enabled (`deb-systemd-invoke` decides that per user manager).
    #[test]
    fn the_deb_postinst_respects_each_units_enablement() {
        let postinst = script("deb/headless/postinst");
        assert!(!postinst.contains("systemctl --global enable"));
        for unit in Package::Headless.user_units() {
            assert!(
                postinst.contains(&format!("was-enabled '{unit}'")),
                "{unit}"
            );
        }
        assert!(postinst.contains("deb-systemd-invoke --user restart"));
        assert!(postinst.contains("[ -z \"$DPKG_ROOT\" ]"));
        assert!(postinst.contains("#DEBHELPER#"));
    }

    /// The storage helper's system units are started or restarted before
    /// the user units are. A daemon's start asks the helper to run it, so
    /// on an upgrade a daemon restarted first reaches the helper of the
    /// version being replaced, its start job fails, and
    /// `deb-systemd-invoke` dies with `Could not execute systemctl`.
    #[test]
    fn the_deb_postinst_starts_the_helper_before_the_user_units() {
        for package in Package::ALL {
            let postinst = script(&format!("deb/{}/postinst", package.directory()));
            let system = postinst.find("#DEBHELPER#").unwrap();
            let user = postinst.find("deb-systemd-invoke --user restart").unwrap();
            let enable = postinst.find("deb-systemd-helper --user enable").unwrap();
            assert!(
                enable < system && system < user,
                "{}: enable at {enable}, system units at {system}, user restart at {user}",
                package.directory()
            );
        }
    }

    /// An upgrade of the headless package says where the setup a release
    /// needs is named, in every format, and names no release itself.
    #[test]
    fn an_upgrade_names_the_command_that_states_what_setup_is_needed() {
        let arch = super::super::workspace_root()
            .unwrap()
            .join("aur/open-sesame/open-sesame.install");
        for text in [
            script("deb/headless/postinst"),
            script("rpm/headless/post"),
            fs::read_to_string(arch).unwrap(),
        ] {
            assert!(text.contains(UPGRADED), "{text}");
        }
        for path in ["deb/desktop/postinst", "rpm/desktop/post"] {
            assert!(!script(path).contains(UPGRADED), "{path}");
        }
    }

    /// Units are stopped on removal alone, never on an upgrade.
    #[test]
    fn the_deb_prerm_stops_on_removal_alone() {
        let prerm = script("deb/desktop/prerm");
        assert!(prerm.contains("[ \"$1\" = remove ]"));
        assert!(!prerm.contains("upgrade"));
    }

    /// The helper's system units are named in the rpm scripts of the
    /// package that ships it, and only there.
    #[test]
    fn the_helpers_units_are_the_headless_packages() {
        let units = units();
        for name in ["post", "preun"] {
            assert!(
                script(&format!("rpm/headless/{name}")).contains(&units.socket),
                "{name}"
            );
            assert!(
                !script(&format!("rpm/desktop/{name}")).contains(&units.socket),
                "{name}"
            );
        }
        assert!(
            script("rpm/headless/post").contains(&format!("{TMPFILES_DIR}/{}", units.tmpfiles))
        );
        assert!(script("rpm/headless/posttrans").contains(&units.service));
    }

    /// The rpm scripts apply the preset policy, never enable outright.
    #[test]
    fn the_rpm_scripts_apply_the_preset() {
        let post = script("rpm/headless/post");
        assert!(post.contains("install-user-units"));
        assert!(post.contains("install-system-units"));
        assert!(!post.contains("enable"));
    }

    /// Every script starts with its interpreter and states its source.
    #[test]
    fn every_script_names_its_interpreter_and_its_source() {
        for (path, text) in scripts(&units()) {
            assert!(
                text.starts_with("#!/bin/sh\n# Rendered by"),
                "{}",
                path.display()
            );
        }
    }

    /// Every script passes shellcheck as the POSIX shell that runs it: the
    /// scripts run as root on every installation. shellcheck is the
    /// devshell's; without it the test fails rather than passes unchecked.
    #[test]
    fn every_script_passes_shellcheck() {
        let scratch = tempfile::tempdir().unwrap();
        write_scripts(scratch.path(), &units()).unwrap();
        for (path, _) in scripts(&units()) {
            let script = scratch.path().join(&path);
            let output = match process::Command::new("shellcheck")
                .args(["--shell=sh", "--severity=style"])
                .arg(&script)
                .output()
            {
                Ok(output) => output,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    panic!("shellcheck is not on PATH; the devshell provides it (`nix develop`)")
                }
                Err(error) => panic!("run shellcheck: {error}"),
            };
            assert!(
                output.status.success(),
                "{}:\n{}",
                path.display(),
                String::from_utf8_lossy(&output.stdout)
            );
        }
    }

    /// The helper's units are found by suffix, one of each, or the render
    /// directory is refused.
    #[test]
    fn the_helpers_units_are_one_of_each() {
        let scratch = tempfile::tempdir().unwrap();
        for name in ["a.socket", "a.service", "a.conf", "a.policy"] {
            fs::write(scratch.path().join(name), "").unwrap();
        }
        let found = HelperUnits::found_in(scratch.path()).unwrap();
        assert_eq!(found.socket, "a.socket");
        fs::write(scratch.path().join("b.socket"), "").unwrap();
        assert!(HelperUnits::found_in(scratch.path()).is_err());
    }

    /// The manifest of the crate whose package is `package`.
    fn manifest(package: Package) -> toml::Value {
        let crate_dir = match package {
            Package::Headless => "sesame-cli",
            Package::Desktop => "sesame-daemon-wm",
        };
        let path = super::super::workspace_root()
            .unwrap()
            .join("crates")
            .join(crate_dir)
            .join("Cargo.toml");
        toml::from_str(&fs::read_to_string(path).unwrap()).unwrap()
    }

    fn metadata<'a>(manifest: &'a toml::Value, format: &str) -> &'a toml::Value {
        &manifest["package"]["metadata"][format]
    }

    /// Each package's deb and rpm ship its daemons' executables and units,
    /// its target and preset, and run the scripts rendered for it: a
    /// daemon added to or moved between the packages is a manifest that
    /// fails here, not a package that installs without it.
    #[test]
    fn each_package_ships_its_daemons_and_runs_its_scripts() {
        for package in Package::ALL {
            let manifest = manifest(package);
            let deb = metadata(&manifest, "deb");
            let rpm = metadata(&manifest, "generate-rpm");
            let deb_destinations: Vec<&str> = deb["assets"]
                .as_array()
                .unwrap()
                .iter()
                .map(|asset| asset[1].as_str().unwrap())
                .collect();
            let rpm_destinations: Vec<&str> = rpm["assets"]
                .as_array()
                .unwrap()
                .iter()
                .map(|asset| asset["dest"].as_str().unwrap())
                .collect();
            let preset = format!(
                "/usr/lib/systemd/user-preset/90-open-sesame{}.preset",
                if package.desktop() { "-desktop" } else { "" }
            );
            for destinations in [&deb_destinations, &rpm_destinations] {
                for daemon in Daemon::ALL
                    .into_iter()
                    .filter(|d| d.desktop() == package.desktop())
                {
                    let executable = format!("/usr/bin/{}", daemon.name());
                    let unit = format!("/usr/lib/systemd/user/{}", daemon.unit());
                    assert!(destinations.contains(&executable.as_str()), "{executable}");
                    assert!(destinations.contains(&unit.as_str()), "{unit}");
                }
                let target = format!(
                    "/usr/lib/systemd/user/{}",
                    Daemon::target_of(package.desktop())
                );
                assert!(destinations.contains(&target.as_str()), "{target}");
                assert!(destinations.contains(&preset.as_str()), "{preset}");
            }
            let directory = package.directory();
            assert_eq!(
                deb["maintainer-scripts"].as_str(),
                Some(format!("../../{SCRIPTS_DIR}/deb/{directory}/").as_str())
            );
            for (key, script) in [
                ("post_install_script", "post"),
                ("pre_uninstall_script", "preun"),
                ("post_trans_script", "posttrans"),
            ] {
                assert_eq!(
                    rpm[key].as_str(),
                    Some(format!("../../{SCRIPTS_DIR}/rpm/{directory}/{script}").as_str()),
                    "{key}"
                );
            }
        }
    }

    /// Each AUR package carries its own install scripts, and the source and
    /// binary packages' are one text: a change to one is made to both.
    #[test]
    fn the_arch_packages_install_scripts_are_one_text() {
        let aur = super::super::workspace_root().unwrap().join("aur");
        for (source, binary) in [
            (
                "open-sesame/open-sesame.install",
                "open-sesame-bin/open-sesame-bin.install",
            ),
            (
                "open-sesame/open-sesame-desktop.install",
                "open-sesame-bin/open-sesame-desktop-bin.install",
            ),
        ] {
            assert_eq!(
                fs::read_to_string(aur.join(source)).unwrap(),
                fs::read_to_string(aur.join(binary)).unwrap(),
                "{source} and {binary}"
            );
        }
    }

    /// What the scripts' fragments read of each unit, as
    /// `dh_installsystemduser` reads it: every shipped user unit has an
    /// `[Install]` section (it is enabled) and refuses no manual start or
    /// stop (it is restarted and stopped).
    #[test]
    fn the_shipped_units_are_ones_the_fragments_act_on() {
        let contrib = super::super::workspace_root()
            .unwrap()
            .join("contrib/systemd");
        for package in Package::ALL {
            for unit in package.user_units() {
                let text = fs::read_to_string(contrib.join(&unit)).unwrap();
                assert!(
                    text.lines().any(|line| line.trim() == "[Install]"),
                    "{unit}"
                );
                assert!(!text.contains("RefuseManualStart"), "{unit}");
                assert!(!text.contains("RefuseManualStop"), "{unit}");
            }
        }
    }
}
