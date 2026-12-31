//! `sesame init` — first-run setup and factory reset.

use crate::v1::style::Paint as _;
use anyhow::Context;
use sesame_auth::v1::FactorProgress;
use sesame_auth::v1::VaultAuthBackend as _;
use sesame_bus::v1::dialler::Dialler;
use sesame_bus::v1::transition;
use sesame_layout::v1::{Layout, VaultFile, file};
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::{
    AuditHash, AuthCombineMode, AuthFactorId, AuthorizationInteraction, Daemon,
    ProfileAvailability, TrustProfileName, VaultsObserved,
};

use crate::v1::cli::AuthPolicyArg;
use crate::v1::helpers::{account_units, journals};
use crate::v1::ipc::Bus;
use crate::v1::ssh::KeySource;

/// Whether the keybinding step applies: not skipped, and a desktop build
/// (the step reports a session without a keybinding backend).
fn keybinding_applicable(no_keybinding: bool) -> bool {
    cfg!(all(target_os = "linux", feature = "desktop")) && !no_keybinding
}

fn step_header(step: u32, total: u32, label: &str) {
    println!(
        "\n  {} {}",
        format!("[{step}/{total}]").bold(),
        label.bold(),
    );
}

fn step_done(msg: &str) {
    println!("        {msg} ... {}", "done".green());
}

fn step_skip(msg: &str) {
    println!("        {msg} ... {}", "(already done)".dimmed());
}

fn step_warn(msg: &str) {
    println!("        {msg} ... {}", "warning".yellow());
}

/// Run `program args`, returning its output. Failing to spawn is an error;
/// the exit status is the caller's to judge.
fn run_output(program: &str, args: &[&str]) -> anyhow::Result<std::process::Output> {
    std::process::Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("Failed to run {program} {}", args.join(" ")))
}

/// How `program args` ended without success, as one statement with no
/// final period: the command, its exit status or the signal that ended it,
/// and what it wrote to standard error on one line. ``Cause: `systemctl
/// --user start a.service` exited with status 1: Job for a.service
/// failed``.
fn failure(program: &str, args: &[&str], out: &std::process::Output) -> String {
    let ended = match out.status.code() {
        Some(code) => format!("exited with status {code}"),
        None => "was ended by a signal".to_owned(),
    };
    let stated = String::from_utf8_lossy(&out.stderr);
    let stated = stated.split_whitespace().collect::<Vec<_>>().join(" ");
    let stated = stated.trim_end_matches('.');
    let command = std::iter::once(program)
        .chain(args.iter().copied())
        .collect::<Vec<_>>()
        .join(" ");
    if stated.is_empty() {
        format!("Cause: `{command}` {ended}")
    } else {
        format!("Cause: `{command}` {ended}: {stated}")
    }
}

/// Run a command whose failure must stop `sesame init`.
///
/// # Errors
///
/// The command did not run, or ended without success, as [`failure`]
/// states it.
fn run_required(program: &str, args: &[&str]) -> anyhow::Result<()> {
    let out = run_output(program, args)?;
    anyhow::ensure!(out.status.success(), "{}", failure(program, args, &out));
    Ok(())
}

/// Run a command whose failure does not stop `sesame init` (cleanup steps
/// whose effect the next required step verifies). A non-zero exit is
/// printed with its stderr, never discarded.
fn run_reported(program: &str, args: &[&str]) -> anyhow::Result<()> {
    let out = run_output(program, args)?;
    if !out.status.success() {
        step_warn(&failure(program, args, &out));
    }
    Ok(())
}

/// The daemons of the desktop suite (`desktop`) or of the headless one.
fn suite(desktop: bool) -> Vec<Daemon> {
    Daemon::ALL
        .into_iter()
        .filter(|daemon| daemon.desktop() == desktop)
        .collect()
}

/// The installed suites, as [`suite`] takes them: the headless one, which
/// ships this command, and the desktop one where its package is.
fn installed_suites() -> anyhow::Result<Vec<bool>> {
    let listing = run_output(
        "systemctl",
        &[
            "--user",
            "list-unit-files",
            Daemon::target_of(true),
            "--no-pager",
            "--no-legend",
        ],
    )?;
    let mut suites = vec![false];
    suites.extend((!listing.stdout.is_empty()).then_some(true));
    Ok(suites)
}

/// The vault factors `sesame init` enrolls.
struct VaultFactors {
    /// The new vault password, entered twice.
    password: Option<sesame_crypto::v1::SecureVec>,
    /// The agent key's fingerprint.
    ssh_fingerprint: Option<String>,
    /// The policy of a two-factor vault.
    policy: AuthCombineMode,
}

// ============================================================================
// sesame init
// ============================================================================

pub(crate) async fn cmd_init(
    bus: &mut Bus,
    no_keybinding: bool,
    org: Option<&str>,
    ssh_key: Option<KeySource<'_>>,
    password: bool,
    auth_policy: AuthPolicyArg,
    interaction: AuthorizationInteraction,
) -> anyhow::Result<()> {
    let layout = &bus.layout().clone();
    let do_keybinding = keybinding_applicable(no_keybinding);
    let total_steps: u32 = if do_keybinding { 6 } else { 5 };

    println!("\n  {}", "Open Sesame — First-Time Setup".bold());

    step_header(1, total_steps, "Configuration");
    layout.bootstrap()?;
    init_config(layout)?;
    let config = sesame_config::v1::load_config(layout)?;
    let crypto = config
        .crypto()
        .context("Failed to parse [crypto] configuration")?;

    step_header(2, total_steps, "Installation Identity");
    let (installation_id, unpublished) = init_installation(bus.owner(), layout, org).await?;

    step_header(3, total_steps, "Audit Log");
    init_audit(
        bus.owner(),
        layout,
        sesame_types::v1::InstallationUuid::from_uuid(installation_id),
        crypto.audit_hash,
        &config.global.audit.custody,
        interaction,
    )
    .await?;
    // The identity is published last of what it names. A profile daemon
    // already running opens the audit log when the installation file
    // appears, and ends when the trust that file's installation needs is
    // not there: the trust is recorded before the file exists.
    if let Some(installation) = unpublished {
        sesame_config::v1::write_installation(layout, &installation)?;
        step_done(&format!(
            "Created {}",
            layout.installation_file()?.display()
        ));
    }

    step_header(4, total_steps, "Services");
    init_services(layout)?;

    step_header(5, total_steps, "Vault");
    init_vault(bus, ssh_key, password, auth_policy, &crypto).await?;

    if do_keybinding {
        step_header(6, total_steps, "Keybinding");
        init_keybinding(layout).await?;
    }

    println!("\n  {}", "Setup complete.".green().bold());
    println!("  Try:");
    println!("    {}        — check system state", "sesame status".bold());
    println!("    {}       — list open windows", "sesame wm list".bold());
    println!(
        "    {}  — store a secret",
        "sesame secret set -p default my-api-key".bold()
    );
    println!();
    Ok(())
}

// ── Step 1: Config ──────────────────────────────────────────────────────────

/// Create the user configuration, when there is none, as the example
/// configuration: the compiled defaults with the default profile, written
/// out with their comments to edit in place.
fn init_config(layout: &Layout) -> anyhow::Result<()> {
    let config_path = layout.config_file()?;
    let mut transaction = sesame_config::v1::Transaction::for_update(layout)?;
    if transaction.read(&config_path)?.is_some() {
        transaction.commit()?;
        step_skip("Config exists");
        return Ok(());
    }

    transaction.write(&config_path, sesame_config::v1::EXAMPLE_CONFIG.as_bytes())?;
    transaction.commit()?;

    step_done(&format!("Creating {}", config_path.display()));
    println!("        Default profile: {}", "\"default\"".green());
    Ok(())
}

// ── Step 2: Installation Identity ──────────────────────────────────────────

/// The installation id an interrupted `sesame init` left: the one its
/// audit genesis names, made before the installation file was published.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn interrupted_identity(
    owner: &Governance,
    layout: &Layout,
) -> anyhow::Result<Option<uuid::Uuid>> {
    use sesame_profile::v1::audit::provisioned;
    let directory = std::sync::Arc::new(provisioned::directory(layout)?);
    Ok(super::audit::files(owner, &directory)
        .load_genesis()
        .await?
        .map(|genesis| genesis.installation_id.into()))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn interrupted_identity(
    _owner: &Governance,
    _layout: &Layout,
) -> std::future::Ready<anyhow::Result<Option<uuid::Uuid>>> {
    std::future::ready(Ok(None))
}

/// The installation's identity and its id: the recorded one, or one made
/// now and returned to be published once the audit trust it names is
/// recorded (`cmd_init`). An identity made by an `init` that was
/// interrupted before it published is made again under the same id, the
/// one its audit genesis names, so the run that completes it continues
/// that installation's history.
async fn init_installation(
    owner: &Governance,
    layout: &Layout,
    org: Option<&str>,
) -> anyhow::Result<(uuid::Uuid, Option<sesame_config::v1::InstallationConfig>)> {
    if let Some(installation) = sesame_config::v1::load_installation(layout)? {
        step_skip("Installation identity exists");
        return Ok((installation.id, None));
    }

    let machine_id = sesame_config::v1::read_machine_id(layout)?;
    let id = interrupted_identity(owner, layout)
        .await?
        .unwrap_or_else(uuid::Uuid::new_v4);
    let org = org
        .map(|domain| {
            sesame_types::v1::exact::identifier::ProductDomain::new(domain).map_err(|_| {
                anyhow::anyhow!(
                    "Organization domain '{domain}' is not a reverse DNS name. Remediation: \
                     give two or more labels of letters, digits and inner hyphens, such as \
                     com.example."
                )
            })
        })
        .transpose()?;
    let install =
        sesame_config::v1::InstallationConfig::new(id, org.clone(), machine_id.as_deref());
    let identity = sesame_types::v1::InstallationId::from(&install);

    println!("        Installation ID: {}", identity.id);
    println!("        Namespace:       {}", identity.namespace);
    if let Some(domain) = &org {
        println!("        Organization:    {domain}");
    }
    println!(
        "        Machine binding: {}",
        if identity.machine_binding.is_some() {
            "present"
        } else {
            "absent, the host has no machine ID"
        }
    );
    Ok((id, Some(install)))
}

// ── Step 3: Audit Log ───────────────────────────────────────────────────────

/// Provision the audit log's writer and record its trust: the signing
/// seed and the genesis made once (`provisioned::provision`), then the
/// history's checkpoints placed in custody, held to the configured
/// `floor`.
///
/// Where the storage helper is installed the history is enrolled in its
/// custody when it is not, under the audit enrollment right, which the
/// platform's authority decides and asks the user about only as
/// `interaction` allows. The history's owner is the account the helper
/// admits this process as. The trust is recorded as the helper's
/// own retained history states it, verified against this writer's key.
/// An installed helper that does not answer is an error.
///
/// An installation upgraded from an earlier schema keeps that history's
/// files, and the new genesis names its checkpoint journal by digest. One
/// whose checkpoints are not found stops here before anything is signed.
///
/// Where no helper is installed the account keeps the checkpoints itself,
/// under a second key, when the floor accepts that; the system journal
/// witnesses each one where it keeps persistent storage. Which of the two
/// holds the checkpoints is recorded in the trust and stated here. The
/// profile daemon opens no audit log without the trust.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn init_audit(
    owner: &std::sync::Arc<Governance>,
    layout: &Layout,
    installation_id: sesame_types::v1::InstallationUuid,
    hash: AuditHash,
    floor: &sesame_types::v1::Minimum<sesame_types::v1::AuditCustodyFloor>,
    interaction: AuthorizationInteraction,
) -> anyhow::Result<()> {
    use sesame_profile::v1::audit::installed::{JournalWitness, enroll_account};
    use sesame_profile::v1::audit::provisioned::{AuditIo as _, Steps as _};
    use sesame_profile::v1::audit::remote::helper_installed;
    use sesame_types::v1::{AuditCustody, CustodyHolder};

    use crate::v1::audit::{READ, files};
    let directory = READ.step().directory(layout).await?;
    let host = layout.clone();
    let witnessed = READ
        .step()
        .blocking(move || JournalWitness::available(&host))
        .await?;
    let installed = async || {
        let host = layout.clone();
        READ.step().blocking(move || helper_installed(&host)).await
    };
    // The custody by `holder` on this host, held to the floor and stated
    // where it leaves something undetected.
    let standing = |holder: CustodyHolder| -> anyhow::Result<AuditCustody> {
        let standing = AuditCustody { holder, witnessed };
        standing
            .hold(floor)
            .map_err(|below| anyhow::anyhow!(below))?;
        Ok(standing)
    };
    if let Some(trust) = files(owner, &directory).load_trust().await? {
        anyhow::ensure!(
            trust.installation_id == installation_id,
            "Audit trust is recorded for installation {}. This installation is {installation_id}.",
            trust.installation_id
        );
        let standing = standing(trust.custodian)?;
        step_skip("Audit trust recorded");
        audit_warning(standing);
        if trust.custodian == CustodyHolder::Account && installed().await? {
            println!(
                "        The storage helper is installed. Run `sesame audit adopt-helper` to \
                 move the checkpoints to it."
            );
        }
        return Ok(());
    }
    let account = (!installed().await?)
        .then(|| standing(CustodyHolder::Account))
        .transpose()?;
    let sealed =
        crate::v1::audit::earlier_history(owner, layout, &directory, installation_id, hash).await?;
    let enrollment = files(owner, &directory)
        .provision(hash, installation_id, sealed)
        .await?;
    step_done("Audit signing key and genesis provisioned");
    if sealed.is_some() {
        step_done("The new audit history names the earlier one, which is kept as it is");
    }
    if let Some(standing) = account {
        let trust = enroll_account(owner, &READ, &directory, &enrollment).await?;
        files(owner, &directory)
            .record_trust(&enrollment, trust)
            .await?;
        step_done("Audit trust recorded. The account holds the checkpoints");
        audit_warning(standing);
        return Ok(());
    }
    let trust = helper_trust(owner, layout, &enrollment, interaction).await?;
    files(owner, &directory)
        .record_trust(&enrollment, trust)
        .await?;
    step_done("Audit trust recorded. The storage helper holds the checkpoints");
    Ok(())
}

/// The trust in the storage helper's custody of the history `enrollment`
/// begins, which is enrolled there when the helper does not hold it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn helper_trust(
    owner: &std::sync::Arc<Governance>,
    layout: &Layout,
    enrollment: &sesame_profile::v1::audit::provisioned::AuditEnrollment,
    interaction: AuthorizationInteraction,
) -> anyhow::Result<sesame_profile::v1::audit::provisioned::InstallationTrust> {
    use sesame_profile::v1::audit::provisioned::{InstallationTrust, Steps as _};
    use sesame_profile::v1::audit::remote::RemoteCustody;

    use crate::v1::audit::READ;
    let genesis = &enrollment.genesis;
    let custody = RemoteCustody::enrolled_by(
        owner,
        &READ,
        layout,
        genesis.installation_id,
        *genesis.authority.as_array(),
        async || {
            crate::v1::audit::enroll_at_helper(
                owner,
                &READ.step(),
                layout,
                interaction,
                genesis,
                &enrollment.initial,
            )
            .await?;
            step_done("Audit history enrolled with the storage helper");
            Ok(())
        },
    )
    .await?;
    anyhow::ensure!(
        custody.genesis() == genesis,
        "Storage helper holds a different audit genesis for installation {}.",
        genesis.installation_id
    );
    Ok(InstallationTrust {
        log_id: genesis.log_id,
        installation_id: genesis.installation_id,
        custodian: sesame_types::v1::CustodyHolder::Helper,
        custody_authority: custody.authority().into(),
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn audit_warning(standing: sesame_types::v1::AuditCustody) {
    if let Some(undetected) = standing.undetected() {
        step_warn(&format!("{} {undetected}", standing.held()));
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn init_audit(
    _owner: &std::sync::Arc<Governance>,
    _layout: &Layout,
    _installation_id: sesame_types::v1::InstallationUuid,
    _hash: AuditHash,
    _floor: &sesame_types::v1::Minimum<sesame_types::v1::AuditCustodyFloor>,
    _interaction: AuthorizationInteraction,
) -> std::future::Ready<anyhow::Result<()>> {
    std::future::ready(Err(anyhow::anyhow!(
        "Audit custody requires Linux or macOS."
    )))
}

// ── Step 4: Services ────────────────────────────────────────────────────────

/// Start the daemons. `systemctl start` waits for each start job it is
/// given: the profile daemon's unit is `Type=notify-reload`, whose start
/// job completes when the daemon says `READY=1`, which it says only once
/// its bus socket is bound and its endpoint published, and with the
/// installation this command has written, once the audit log is opened.
/// Naming that unit in the start is the wait for the bus; nothing is
/// polled. The secrets daemon's unit is named beside it, since the vault
/// step asks it.
///
/// A target stays active while one of its daemons has failed, so a suite is
/// running when each of its daemons is. The start of one that is not starts
/// the daemons its target wants, those that run already left as they are.
///
/// # Errors
///
/// A start that fails, as three statements: what did not start, the cause
/// as [`failure`] states it, and the journals that state the failure, as
/// [`journals`] names them for `layout`.
fn init_services(layout: &Layout) -> anyhow::Result<()> {
    // `is-active` exits non-zero for an inactive unit.
    let active = |unit: &str| -> anyhow::Result<bool> {
        Ok(
            run_output("systemctl", &["--user", "is-active", "--quiet", unit])?
                .status
                .success(),
        )
    };
    // daemon-reload to pick up any new/changed unit files.
    run_required("systemctl", &["--user", "daemon-reload"])?;
    for desktop in installed_suites()? {
        let daemons = suite(desktop);
        let (named, needed) = if desktop {
            ("Desktop", Vec::new())
        } else {
            (
                "Headless",
                vec![Daemon::Profile.unit(), Daemon::Secrets.unit()],
            )
        };
        let target = Daemon::target_of(desktop).to_owned();
        let units: Vec<String> = std::iter::once(target.clone())
            .chain(daemons.iter().map(|daemon| daemon.unit()))
            .collect();
        let mut running = true;
        for unit in &units {
            running = running && active(unit)?;
        }
        if running {
            step_skip(&format!("{named} daemons running"));
            continue;
        }
        // The desktop target is bound to the graphical session: its start
        // from a session without one would start that session's target.
        if desktop
            && layout.environment().wayland_display.is_none()
            && !active("graphical-session.target")?
        {
            println!("        Desktop daemons start with the graphical session");
            continue;
        }
        // A unit that reached its start limit is not started again until
        // its failed state is reset. The start below verifies the outcome,
        // so a reset that fails is reported and is not fatal.
        for unit in &units {
            run_reported("systemctl", &["--user", "reset-failed", unit])?;
        }
        let arguments: Vec<&str> = ["--user", "start", &target]
            .into_iter()
            .chain(needed.iter().map(String::as_str))
            .collect();
        run_required("systemctl", &arguments).map_err(|cause| {
            anyhow::anyhow!(
                "The {} daemons did not start. {cause}. {}",
                named.to_lowercase(),
                journals(layout, &daemons)
            )
        })?;
        step_done(&format!("{named} daemons started"));
    }
    Ok(())
}

// ── Step 5: Vault ───────────────────────────────────────────────────────────

/// The factors to enroll: a password unless only an SSH key was asked
/// for, and the policy only when two factors are enrolled.
fn vault_factors(
    ssh_fingerprint: Option<String>,
    password: bool,
    auth_policy: AuthPolicyArg,
) -> anyhow::Result<VaultFactors> {
    let with_password = password || ssh_fingerprint.is_none();
    if with_password {
        if ssh_fingerprint.is_some() {
            println!("        Password is one of the enrolled factors.");
        } else {
            println!("        This password encrypts your secrets vault.");
            println!("        Choose something strong — you'll need it to unlock after reboot.");
        }
        println!();
    }
    let two_factor = with_password && ssh_fingerprint.is_some();
    Ok(VaultFactors {
        password: with_password
            .then(|| crate::v1::prompt::new_password("        Master password"))
            .transpose()?,
        ssh_fingerprint,
        policy: if two_factor {
            auth_policy.into()
        } else {
            AuthCombineMode::Any
        },
    })
}

/// Whether `profile`'s vault exists: its metadata is published, the last
/// file [`create_vault`] writes. A salt or an enrollment without it is a
/// creation that did not finish, and no vault.
///
/// # Errors
///
/// A database without metadata: a vault no factor opens, which nothing is
/// created over.
fn vault_exists(layout: &Layout, profile: &TrustProfileName) -> anyhow::Result<bool> {
    let metadata = layout.vault_file(profile, VaultFile::Metadata)?;
    if file::exists(&metadata)? {
        return Ok(true);
    }
    let database = layout.vault_file(profile, VaultFile::Database)?;
    anyhow::ensure!(
        !file::exists(&database)?,
        "Vault '{profile}' has a database, {}, and no metadata, so no factor opens it. Nothing is \
         created over it. Remediation: Restore {} from a backup, or destroy every vault: {}",
        database.display(),
        metadata.display(),
        sesame_auth::v1::RESET
    );
    Ok(false)
}

/// Remove the enrollments a creation of `profile`'s vault that did not
/// finish left: each wraps a master key that is gone. Its salt is replaced
/// by the one the next creation makes.
async fn discard_unfinished(layout: &Layout, profile: &TrustProfileName) -> anyhow::Result<()> {
    let password = sesame_auth::v1::PasswordBackend::new();
    let ssh = sesame_auth::v1::SshAgentBackend::new();
    for backend in [
        &password as &dyn sesame_auth::v1::VaultAuthBackend,
        &ssh as &dyn sesame_auth::v1::VaultAuthBackend,
    ] {
        backend.revoke(profile, layout).await.with_context(|| {
            format!(
                "Failed to remove the unfinished {} enrollment of vault '{profile}'",
                backend.name()
            )
        })?;
    }
    Ok(())
}

/// Create the default profile's vault: its metadata (the enrolled factors
/// and the `crypto` algorithms its keys derive under), a random master key
/// wrapped under every enrolled factor, and the factors submitted to
/// the secrets daemon, which creates the vault database under the key.
/// The metadata is published last of the files, so a creation that fails
/// before it is begun again by the next run ([`vault_exists`]).
async fn create_vault(
    owner: &sesame_types::v1::exact::driver::Governance,
    client: &Dialler,
    layout: &Layout,
    profile: &TrustProfileName,
    factors: VaultFactors,
    crypto: &sesame_types::v1::CryptoConfig,
) -> anyhow::Result<()> {
    let mut enrolled = Vec::new();
    if factors.password.is_some() {
        enrolled.push((AuthFactorId::Password, "master password".to_owned()));
    }
    if let Some(fingerprint) = &factors.ssh_fingerprint {
        enrolled.push((AuthFactorId::SshAgent, fingerprint.clone()));
    }
    let policy_label = match &factors.policy {
        AuthCombineMode::Any => "any",
        AuthCombineMode::All => "all",
        AuthCombineMode::Policy(_) => "policy",
    };
    let meta = sesame_auth::v1::VaultMetadata::new(enrolled, factors.policy, crypto)?;
    let publication = super::enrollment::prepare(owner, layout, profile, &meta).await?;
    discard_unfinished(layout, profile).await?;
    let keying = meta.keying(sesame_auth::v1::salt::create(layout, profile)?);

    let key_bytes = zeroize::Zeroizing::new(
        sesame_crypto::v1::random_bytes::<32>().context("Failed to generate master key")?,
    );
    let master_key = sesame_crypto::v1::SecureBytes::try_from_slice(&*key_bytes);
    drop(key_bytes);
    let master_key = master_key.context("Failed to allocate protected memory for master key")?;

    let password_backend = match factors.password {
        Some(password) => {
            let backend = sesame_auth::v1::PasswordBackend::new().with_password(password);
            backend
                .enroll(profile, &master_key, layout, &keying, None)
                .await
                .context("Failed to enroll password factor")?;
            step_done("Password factor enrolled");
            Some(backend)
        }
        None => None,
    };
    if let Some(fingerprint) = &factors.ssh_fingerprint {
        sesame_auth::v1::SshAgentBackend::new()
            .enroll(profile, &master_key, layout, &keying, Some(fingerprint))
            .await
            .context("Failed to enroll SSH agent factor")?;
        step_done(&format!("SSH factor enrolled, key {fingerprint}"));
    }
    drop(master_key);

    super::enrollment::publish(publication).await?;
    step_done(&format!(
        "Vault metadata written, auth policy {policy_label}"
    ));

    // Each factor unwraps its enrollment and is submitted exactly as an
    // unlock submits it: the enrollment round-trip is verified, and an
    // "all" vault is created under the combined key unlocks will derive.
    let mut progress = FactorProgress::MoreRequired;
    if let Some(backend) = password_backend {
        let outcome = backend.unlock(profile, layout, &keying).await?;
        progress = crate::v1::unlock::submit_factor(client, outcome, profile).await?;
    }
    if progress == FactorProgress::MoreRequired && factors.ssh_fingerprint.is_some() {
        let outcome = sesame_auth::v1::SshAgentBackend::new()
            .unlock(profile, layout, &keying)
            .await?;
        progress = crate::v1::unlock::submit_factor(client, outcome, profile).await?;
    }
    anyhow::ensure!(
        progress.is_unlocked(),
        "The new vault did not unlock with its enrolled factors. {}",
        journals(layout, &[Daemon::Secrets])
    );
    Ok(())
}

/// What a run that finds a vault says of the factors it was asked for,
/// which are a new vault's: nothing where none was asked for.
fn factors_kept(ssh_key: bool, password: bool) -> Option<String> {
    let asked = [(ssh_key, "--ssh-key"), (password, "--password")]
        .into_iter()
        .filter_map(|(asked, flag)| asked.then_some(flag))
        .collect::<Vec<_>>();
    (!asked.is_empty()).then(|| {
        format!(
            "The vault keeps its factors: {} selects those of a new vault. `sesame ssh enroll` \
             adds an SSH key to this one.",
            asked.join(" with ")
        )
    })
}

async fn init_vault(
    bus: &mut Bus,
    ssh_key: Option<KeySource<'_>>,
    password: bool,
    auth_policy: AuthPolicyArg,
    crypto: &sesame_types::v1::CryptoConfig,
) -> anyhow::Result<()> {
    let layout = &bus.layout().clone();
    let profile = TrustProfileName::try_from(sesame_types::v1::DEFAULT_PROFILE_NAME)?;
    let owner = std::sync::Arc::clone(bus.owner());

    // Only an account that says the vault is unlocked skips it; an unknown
    // account or an unreadable inventory is not an unlocked vault, and the
    // vault's files decide between unlocking and creating.
    let unlocked = matches!(
        &crate::v1::status::hub_status(bus).await?.vaults,
        VaultsObserved::Observed {
            lock_state: sesame_types::v1::VaultInventory::Known(state),
            ..
        } if state.get::<str>(&profile) == Some(&false)
    );
    let client = bus.joined().await?;
    if unlocked || vault_exists(layout, &profile)? {
        // An initialized vault keeps its key: it is unlocked, never
        // re-created.
        step_skip("Vault exists");
        if let Some(kept) = factors_kept(ssh_key.is_some(), password) {
            println!("        {kept}");
        }
        if unlocked {
            step_skip("Secrets vault unlocked");
        } else {
            crate::v1::unlock::unlock_profile(&owner, client, layout, &profile).await?;
            step_done("Secrets vault unlocked");
        }
    } else {
        // Before a password is asked for or a file is written.
        let ssh_fingerprint = match ssh_key {
            Some(source) => {
                let fingerprint = crate::v1::ssh::resolve_ssh_key(layout, source).await?;
                sesame_auth::v1::require_agent_key(layout, &fingerprint)
                    .await
                    .context("The vault is not created")?;
                Some(fingerprint)
            }
            None => None,
        };
        let factors = vault_factors(ssh_fingerprint, password, auth_policy)?;
        create_vault(&owner, client, layout, &profile, factors, crypto).await?;
        step_done("Secrets vault created and unlocked");
    }

    let intent = transition::intent(client, profile.clone(), ProfileAvailability::Active).await?;
    if let Err(error) = transition::execute(client, &intent).await {
        let outcome = if error.is_unconfirmed() {
            "was not confirmed"
        } else {
            "failed"
        };
        let logs = journals(layout, &[Daemon::Profile, Daemon::Secrets]);
        return Err(error).context(format!(
            "Activation of profile '{profile}' {outcome}. {logs}"
        ));
    }
    step_done("Default profile activated");
    Ok(())
}

// ── Step 6: Keybinding ─────────────────────────────────────────────────────

#[cfg(all(target_os = "linux", feature = "desktop"))]
async fn init_keybinding(layout: &Layout) -> anyhow::Result<()> {
    step_done(&crate::v1::keybinding::init_step(layout).await?);
    Ok(())
}

#[cfg(not(all(target_os = "linux", feature = "desktop")))]
async fn init_keybinding(_layout: &Layout) -> anyhow::Result<()> {
    anyhow::bail!("Keybinding setup requires a Linux desktop build.")
}

// ============================================================================
// sesame init --wipe-reset-destroy-all-data
// ============================================================================

/// Every regular file directly in `dir`; an absent directory has none.
fn files_in(dir: &std::path::Path) -> anyhow::Result<Vec<std::path::PathBuf>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("failed to list {}", dir.display())),
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("failed to list {}", dir.display()))?;
        if entry
            .file_type()
            .with_context(|| format!("failed to inspect {}", entry.path().display()))?
            .is_file()
        {
            files.push(entry.path());
        }
    }
    Ok(files)
}

/// Where the storage helper keeps the audit history of this installation,
/// which a wipe of the account's files does not reach: `Some` where the
/// installation's recorded trust names the helper as the custodian.
///
/// # Errors
///
/// The recorded trust is not read.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn helper_held_history(
    owner: &Governance,
    layout: &Layout,
) -> anyhow::Result<Option<std::path::PathBuf>> {
    use sesame_profile::v1::audit::provisioned;
    use sesame_types::v1::CustodyHolder;
    #[cfg(target_os = "linux")]
    let state = sesame_types::v1::LINUX_HELPER_STATE_DIR;
    #[cfg(target_os = "macos")]
    let state = sesame_types::v1::MACOS_HELPER_STATE_DIR;
    let directory = std::sync::Arc::new(provisioned::directory(layout)?);
    Ok(super::audit::files(owner, &directory)
        .load_trust()
        .await?
        .filter(|trust| trust.custodian == CustodyHolder::Helper)
        .map(|trust| {
            sesame_types::v1::helper_audit_history(
                std::path::Path::new(state),
                sesame_platform_unix::v1::process::effective_uid(),
                trust.installation_id.into(),
            )
        }))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn helper_held_history(
    _owner: &Governance,
    _layout: &Layout,
) -> std::future::Ready<anyhow::Result<Option<std::path::PathBuf>>> {
    std::future::ready(Ok(None))
}

/// How long the daemons have to end once they are asked to: longer than the
/// longest `TimeoutStopSec` of a unit (`Daemon::service`), after which its
/// manager kills it.
const STOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// Stop every installed daemon and wait until each has ended, so none
/// writes a file while it is destroyed or after. Each unit is named: a
/// target's stop is complete before the stops of its daemons are. Where the
/// storage helper runs the daemons, the user's units end first and the
/// helper then stops the services.
///
/// # Errors
///
/// A manager cannot be asked, or a daemon has not ended in time.
async fn stop_daemons(layout: &Layout) -> anyhow::Result<()> {
    let suites = installed_suites()?;
    let daemons: Vec<Daemon> = suites.iter().flat_map(|desktop| suite(*desktop)).collect();
    let units: Vec<String> = daemons.iter().map(|daemon| daemon.unit()).collect();
    let arguments: Vec<&str> = ["--user", "stop"]
        .into_iter()
        .chain(suites.iter().map(|desktop| Daemon::target_of(*desktop)))
        .chain(units.iter().map(String::as_str))
        .collect();
    // Stopping a unit that is not loaded exits non-zero: what runs below
    // decides.
    run_reported("systemctl", &arguments)?;

    let served = account_units(layout, &daemons);
    let ended = |manager: &[&str], unit: &str| -> anyhow::Result<bool> {
        let arguments: Vec<&str> = manager
            .iter()
            .copied()
            .chain(["show", unit, "--property=ActiveState", "--value"])
            .collect();
        let out = run_output("systemctl", &arguments)?;
        anyhow::ensure!(
            out.status.success(),
            "Nothing is destroyed. {}",
            failure("systemctl", &arguments, &out)
        );
        let state = String::from_utf8_lossy(&out.stdout);
        Ok(matches!(state.trim(), "inactive" | "failed"))
    };
    let deadline = tokio::time::Instant::now() + STOP_TIMEOUT;
    loop {
        let mut running = Vec::new();
        for (manager, units) in [(&["--user"][..], &units), (&[], &served)] {
            for unit in units {
                if !ended(manager, unit)? {
                    running.push(unit.as_str());
                }
            }
        }
        if running.is_empty() {
            return Ok(());
        }
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "Nothing is destroyed. Cause: {} still run {} s after they were asked to stop. {}",
            running.join(", "),
            STOP_TIMEOUT.as_secs(),
            journals(layout, &daemons)
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// The profiles whose vaults, among the files `vaults`, have a KEK in the
/// platform keyring.
fn keyring_enrolled(vaults: &[std::path::PathBuf]) -> Vec<TrustProfileName> {
    let kind = VaultFile::KeyringEnrollment.extension();
    vaults
        .iter()
        .filter(|path| path.extension().is_some_and(|found| found == kind))
        .filter_map(|path| path.file_stem()?.to_str())
        .filter_map(|name| TrustProfileName::try_from(name).ok())
        .collect()
}

/// Delete the KEK of each of `profiles` from the platform keyring. One that
/// stays is stated: the enrollment it opens is destroyed with the vaults,
/// so it opens nothing.
async fn delete_keyring_keys(profiles: &[TrustProfileName]) {
    if profiles.is_empty() {
        return;
    }
    let store = sesame_daemon::v1::credential_store().await;
    for profile in profiles {
        let id = sesame_auth::v1::keyring_credential(profile);
        let cause = match &store {
            Some(store) => match store.delete(&id).await {
                Ok(_) => {
                    println!("  Deleting keyring credential {id} ... {}", "done".green());
                    continue;
                }
                Err(error) => error.to_string(),
            },
            None => "the session reaches no credential store".to_owned(),
        };
        println!(
            "  Retained: keyring credential {id}. Cause: {cause}. Impact: none, the enrollment \
             it opens is destroyed. Remediation: delete it in the keyring."
        );
    }
}

pub(crate) async fn cmd_wipe(owner: &Governance, layout: &Layout) -> anyhow::Result<()> {
    let config_dir = layout.config_dir()?;
    let cache_dir = layout.cache_dir()?;
    // Read before the trust that names it is removed.
    let helper_held = helper_held_history(owner, layout).await;
    let audit_path = layout.audit_file(sesame_layout::v1::AuditFile::Log)?;
    let vaults_dir = layout.vaults_dir()?;
    // No session runtime directory means no runtime state to wipe.
    let runtime_dir = layout.runtime_dir();

    println!();
    println!(
        "  {}: This will permanently destroy ALL Open Sesame data:",
        "WARNING".red().bold()
    );
    println!("    - Configuration:  {}/", config_dir.display());
    println!("    - Secrets vaults: {}/", vaults_dir.display());
    println!("    - Audit log:      {}", audit_path.display());
    println!("    - Clipboard, MRU: {}/", cache_dir.display());
    match &runtime_dir {
        Ok(rt) => println!("    - Runtime state:  {}/", rt.display()),
        Err(e) => println!("    - Runtime state:  none, {e}"),
    }
    println!();

    // A script that pipes another answer is told that nothing happened.
    anyhow::ensure!(
        crate::v1::prompt::text("  Type \"destroy all data\" to confirm")?.trim()
            == "destroy all data",
        "Nothing is destroyed: the confirmation is not \"destroy all data\"."
    );
    println!();

    stop_daemons(layout).await?;
    println!("  Stopping daemons ... {}", "done".green());

    // Overwrite vault files, the audit log and the clipboard history with
    // zeros before unlinking, so key material and secrets don't linger on
    // disk. Every file is attempted; any failure aborts before removal so
    // the wipe can be retried.
    let mut targets = files_in(&vaults_dir)?;
    let keyring = keyring_enrolled(&targets);
    targets.extend(files_in(&cache_dir)?);
    // The audit log, the writer's signing seed and the seed of a custody
    // the account keeps are zeroed; the genesis, the trust and the
    // checkpoints hold no secret and go with the configuration.
    for path in [
        audit_path,
        layout.audit_file(sesame_layout::v1::AuditFile::Seed)?,
        layout.audit_file(sesame_layout::v1::AuditFile::CustodySeed)?,
    ] {
        if file::exists(&path)? {
            targets.push(path);
        }
    }
    let failures: Vec<String> = targets
        .iter()
        .filter_map(|path| {
            sesame_layout::v1::file::zero_fill(path)
                .err()
                .map(|e| e.to_string())
        })
        .collect();
    anyhow::ensure!(
        failures.is_empty(),
        "Failed to zero-fill. Every file is kept. Run the command again.\n  {}",
        failures.join("\n  ")
    );
    println!("  Zeroizing sensitive files ... {}", "done".green());

    delete_keyring_keys(&keyring).await;

    for dir in [config_dir, cache_dir].into_iter().chain(runtime_dir) {
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => println!("  Removing {} ... {}", dir.display(), "done".green()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("failed to remove {}", dir.display())),
        }
    }

    println!();
    println!("  {}", "All data destroyed.".green().bold());
    println!("  Next: `sesame init`.");
    match helper_held {
        Ok(Some(history)) => {
            println!(
                "  Retained: the storage helper holds the audit checkpoints of the destroyed \
                 installation at {}, readable by root alone.",
                history.display()
            );
            println!("  Impact: none on a new installation, which enrolls under its own identity.");
            println!(
                "  Remediation: `sudo rm -r {}` once no audit of the destroyed installation is \
                 needed.",
                history.display()
            );
        }
        Ok(None) => {}
        Err(error) => println!(
            "  Retained: unknown. Cause: the audit trust was not read before the wipe: \
             {error:#}."
        ),
    }
    println!();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The configuration `init` creates is the example, byte for byte, and
    /// loads with its default profile; an existing configuration is kept.
    #[test]
    fn init_writes_the_example_configuration_once() {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        init_config(&layout).unwrap();
        let path = layout.config_file().unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            sesame_config::v1::EXAMPLE_CONFIG
        );
        assert!(
            sesame_config::v1::load_config(&layout)
                .unwrap()
                .default_profile_config()
                .is_some()
        );
        let edited = "config_version = 3\n";
        std::fs::write(&path, edited).unwrap();
        init_config(&layout).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
    }

    /// A vault that exists keeps its factors, and a run asked for others
    /// says so. The profiles with a key in the keyring are the ones whose
    /// enrollment file says it, by name.
    #[test]
    fn a_run_states_what_it_leaves_and_finds_every_keyring_key() {
        assert_eq!(factors_kept(false, false), None);
        let kept = factors_kept(true, true).unwrap();
        assert!(kept.contains("--ssh-key with --password"), "{kept}");
        assert!(!factors_kept(true, false).unwrap().contains("--password"));

        let files = ["work.keyring-enrollment", "work.db", "home.ssh-enrollment"];
        let files: Vec<_> = files.iter().map(std::path::PathBuf::from).collect();
        let found = keyring_enrolled(&files);
        assert_eq!(found, [TrustProfileName::try_from("work").unwrap()]);
    }

    /// Every daemon is in the one suite its target is of, and a stop is
    /// waited for longer than any unit is given to stop.
    #[test]
    fn the_suites_hold_every_daemon_and_outwait_every_stop() {
        let mut all = [suite(false), suite(true)].concat();
        all.sort_unstable();
        assert_eq!(all, Daemon::ALL);
        for daemon in Daemon::ALL {
            assert!(daemon.service().stop_within < STOP_TIMEOUT, "{daemon}");
        }
    }

    /// A creation that stopped after its salt and an enrollment is no vault:
    /// it is begun again with nothing of it left. One whose metadata is
    /// published is a vault, and a database without metadata is an error,
    /// so neither is created over.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_vault_exists_by_its_published_metadata_and_an_unfinished_one_is_begun_again() {
        use sesame_auth::v1::{PasswordBackend, VaultMetadata, salt};

        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let layout = Layout::under(root.path());
        layout.bootstrap().unwrap();
        let profile = TrustProfileName::try_from("default").unwrap();
        assert!(!vault_exists(&layout, &profile).unwrap());

        let metadata = VaultMetadata::new(
            vec![(AuthFactorId::Password, "master password".to_owned())],
            AuthCombineMode::Any,
            &sesame_types::v1::CryptoConfig::default(),
        )
        .unwrap();
        let keying = metadata.keying(salt::create(&layout, &profile).unwrap());
        let mut password = sesame_crypto::v1::SecureVec::try_for_password().unwrap();
        password.push_char('x').unwrap();
        let backend = PasswordBackend::new().with_password(password);
        let master = sesame_crypto::v1::SecureBytes::try_from_slice(&[7; 32]).unwrap();
        backend
            .enroll(&profile, &master, &layout, &keying, None)
            .await
            .unwrap();
        assert!(!vault_exists(&layout, &profile).unwrap());
        discard_unfinished(&layout, &profile).await.unwrap();
        assert!(!backend.is_enrolled(&profile, &layout).unwrap());
        discard_unfinished(&layout, &profile).await.unwrap();

        let database = layout.vault_file(&profile, VaultFile::Database).unwrap();
        std::fs::write(&database, b"").unwrap();
        let refused = vault_exists(&layout, &profile).unwrap_err().to_string();
        assert!(refused.contains("Nothing is created over it."), "{refused}");

        let owner = Governance::start();
        let publication = super::super::enrollment::prepare(&owner, &layout, &profile, &metadata)
            .await
            .unwrap();
        super::super::enrollment::publish(publication)
            .await
            .unwrap();
        assert!(vault_exists(&layout, &profile).unwrap());
    }

    /// The identity step publishes nothing: the installation file appears
    /// after the audit trust it names. An identity whose `init` stopped
    /// after its audit genesis was made is made again under that genesis's
    /// id, and a recorded identity is returned as it is.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_identity_is_made_unpublished_and_an_interrupted_one_keeps_its_id() {
        use sesame_profile::v1::audit::provisioned;

        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let layout = Layout::under(root.path());
        layout.bootstrap().unwrap();

        let owner = Governance::start();
        let (first, unpublished) = init_installation(&owner, &layout, None).await.unwrap();
        let unpublished = unpublished.expect("a new identity is returned to be published");
        assert_eq!(unpublished.id, first);
        assert!(!layout.installation_file().unwrap().exists());

        let interrupted = uuid::Uuid::new_v4();
        let directory = std::sync::Arc::new(provisioned::directory(&layout).unwrap());
        crate::v1::audit::files(&owner, &directory)
            .provision(
                AuditHash::Blake3,
                sesame_types::v1::InstallationUuid::from_uuid(interrupted),
                None,
            )
            .await
            .unwrap();
        let (again, unpublished) = init_installation(&owner, &layout, None).await.unwrap();
        assert_eq!(owner.active(), 0);
        assert_eq!(again, interrupted);
        assert!(!layout.installation_file().unwrap().exists());

        sesame_config::v1::write_installation(&layout, &unpublished.unwrap()).unwrap();
        let (recorded, unpublished) = init_installation(&owner, &layout, None).await.unwrap();
        assert_eq!(recorded, interrupted);
        assert!(unpublished.is_none());
    }
}
