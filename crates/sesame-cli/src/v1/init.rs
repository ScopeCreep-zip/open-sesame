//! `sesame init` — first-run setup and factory reset.

use anyhow::Context;
use owo_colors::OwoColorize;
use sesame_auth::v1::FactorProgress;
use sesame_auth::v1::VaultAuthBackend as _;
use sesame_bus::v1::dialler::Dialler;
use sesame_bus::v1::transition;
use sesame_layout::v1::Layout;
use sesame_types::v1::{
    AuditHash, AuthCombineMode, AuthFactorId, AuthorizationInteraction, HubRequest,
    ProfileAvailability, Reply, SecurityLevel, TrustProfileName, VaultsObserved,
};

use crate::v1::cli::AuthPolicyArg;
use crate::v1::helpers::unexpected;
use crate::v1::ipc::{Bus, rpc};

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

/// Run a command whose failure must stop `sesame init`.
fn run_required(program: &str, args: &[&str]) -> anyhow::Result<()> {
    let out = run_output(program, args)?;
    anyhow::ensure!(
        out.status.success(),
        "{program} {} exited {}: {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

/// Run a command whose failure does not stop `sesame init` (cleanup steps
/// whose effect the next required step verifies). A non-zero exit is
/// printed with its stderr, never discarded.
fn run_reported(program: &str, args: &[&str]) -> anyhow::Result<()> {
    let out = run_output(program, args)?;
    if !out.status.success() {
        step_warn(&format!(
            "{program} {} exited {}: {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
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
    ssh_key: Option<crate::v1::ssh::KeySource<'_>>,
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
    let (installation_id, unpublished) = init_installation(layout, org)?;

    step_header(3, total_steps, "Audit Log");
    init_audit(
        layout,
        installation_id,
        crypto.audit_hash,
        &config.global.audit.custody,
        interaction,
    )?;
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
    init_services()?;

    step_header(5, total_steps, "Vault");
    let ssh_fingerprint = match ssh_key {
        Some(source) => Some(crate::v1::ssh::resolve_ssh_key(layout, source).await?),
        None => None,
    };
    init_vault(bus, ssh_fingerprint, password, auth_policy, &crypto).await?;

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
fn interrupted_identity(layout: &Layout) -> anyhow::Result<Option<uuid::Uuid>> {
    use sesame_profile::v1::audit::provisioned;
    let directory = provisioned::directory(layout)?;
    Ok(provisioned::genesis(&directory)?.map(|genesis| genesis.installation_id))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn interrupted_identity(_layout: &Layout) -> anyhow::Result<Option<uuid::Uuid>> {
    Ok(None)
}

/// The installation's identity and its id: the recorded one, or one made
/// now and returned to be published once the audit trust it names is
/// recorded (`cmd_init`). An identity made by an `init` that was
/// interrupted before it published is made again under the same id, the
/// one its audit genesis names, so the run that completes it continues
/// that installation's history.
fn init_installation(
    layout: &Layout,
    org: Option<&str>,
) -> anyhow::Result<(uuid::Uuid, Option<sesame_config::v1::InstallationConfig>)> {
    if let Some(installation) = sesame_config::v1::load_installation(layout)? {
        step_skip("Installation identity exists");
        return Ok((installation.id, None));
    }

    let machine_id = sesame_config::v1::read_machine_id(layout)?;
    let id = interrupted_identity(layout)?.unwrap_or_else(uuid::Uuid::new_v4);
    let install = sesame_config::v1::InstallationConfig::new(id, org, machine_id.as_deref());
    let identity = install.identity()?;

    println!("        Installation ID: {}", identity.id);
    println!("        Namespace:       {}", identity.namespace);
    if let Some(domain) = org {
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
    Ok((identity.id, Some(install)))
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
/// Where no helper is installed the account keeps the checkpoints itself,
/// under a second key, when the floor accepts that; the system journal
/// witnesses each one where it keeps persistent storage. Which of the two
/// holds the checkpoints is recorded in the trust and stated here. The
/// profile daemon opens no audit log without the trust.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn init_audit(
    layout: &Layout,
    installation_id: uuid::Uuid,
    hash: AuditHash,
    floor: &sesame_types::v1::Minimum<sesame_types::v1::AuditCustodyFloor>,
    interaction: AuthorizationInteraction,
) -> anyhow::Result<()> {
    use sesame_profile::v1::audit::installed::{JournalWitness, enroll_account};
    use sesame_profile::v1::audit::provisioned::{self, InstallationTrust};
    use sesame_profile::v1::audit::remote::{RemoteCustody, helper_installed};
    use sesame_types::v1::{AuditCustody, CustodyHolder};

    let directory = provisioned::directory(layout)?;
    let witnessed = JournalWitness::available(layout)?;
    // The custody by `holder` on this host, held to the floor and stated
    // where it leaves something undetected.
    let standing = |holder: CustodyHolder| -> anyhow::Result<AuditCustody> {
        let standing = AuditCustody { holder, witnessed };
        standing
            .hold(floor)
            .map_err(|below| anyhow::anyhow!(below))?;
        Ok(standing)
    };
    let state = |standing: AuditCustody| {
        if let Some(undetected) = standing.undetected() {
            step_warn(&format!("{} {undetected}", standing.held()));
        }
    };
    if let Some(trust) = provisioned::trust(&directory)? {
        anyhow::ensure!(
            trust.installation_id == installation_id,
            "Audit trust is recorded for installation {}. This installation is {installation_id}.",
            trust.installation_id
        );
        let standing = standing(trust.custodian)?;
        step_skip("Audit trust recorded");
        state(standing);
        if trust.custodian == CustodyHolder::Account && helper_installed(layout)? {
            println!(
                "        The storage helper is installed. Run `sesame audit adopt-helper` to \
                 move the checkpoints to it."
            );
        }
        return Ok(());
    }
    if !helper_installed(layout)? {
        let standing = standing(CustodyHolder::Account)?;
        let enrollment = provisioned::provision(&directory, hash, installation_id)?;
        step_done("Audit signing key and genesis provisioned");
        let trust = enroll_account(&directory, &enrollment)?;
        provisioned::record_trust(&directory, &enrollment, trust)?;
        step_done("Audit trust recorded. The account holds the checkpoints");
        state(standing);
        return Ok(());
    }
    let enrollment = provisioned::provision(&directory, hash, installation_id)?;
    step_done("Audit signing key and genesis provisioned");
    let custody = RemoteCustody::enrolled_by(
        layout,
        installation_id,
        enrollment.genesis.authority,
        || {
            crate::v1::audit::enroll_at_helper(
                layout,
                interaction,
                &enrollment.genesis,
                &enrollment.initial,
            )?;
            step_done("Audit history enrolled with the storage helper");
            Ok(())
        },
    )?;
    anyhow::ensure!(
        *custody.genesis() == enrollment.genesis,
        "Storage helper holds a different audit genesis for installation {installation_id}."
    );
    provisioned::record_trust(
        &directory,
        &enrollment,
        InstallationTrust {
            log_id: enrollment.genesis.log_id,
            installation_id,
            custodian: CustodyHolder::Helper,
            custody_authority: custody.authority(),
        },
    )?;
    step_done("Audit trust recorded. The storage helper holds the checkpoints");
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn init_audit(
    _layout: &Layout,
    _installation_id: uuid::Uuid,
    _hash: AuditHash,
    _floor: &sesame_types::v1::Minimum<sesame_types::v1::AuditCustodyFloor>,
    _interaction: AuthorizationInteraction,
) -> anyhow::Result<()> {
    anyhow::bail!("Audit custody requires Linux or macOS.")
}

// ── Step 4: Services ────────────────────────────────────────────────────────

/// Start the daemons. `systemctl start` waits for each start job it is
/// given: the profile daemon's unit is `Type=notify-reload`, whose start
/// job completes when the daemon says `READY=1`, which it says only once
/// its bus socket is bound and its endpoint published, and with the
/// installation this command has written, once the audit log is opened.
/// Naming that unit in the start is the wait for the bus; nothing is
/// polled.
fn init_services() -> anyhow::Result<()> {
    // `is-active` exits non-zero for an inactive unit.
    let active = |unit: &str| -> anyhow::Result<bool> {
        Ok(
            run_output("systemctl", &["--user", "is-active", "--quiet", unit])?
                .status
                .success(),
        )
    };
    if active("open-sesame-headless.target")? && active("open-sesame-profile.service")? {
        step_skip("Daemons running");
        return Ok(());
    }

    // daemon-reload to pick up any new/changed unit files.
    run_required("systemctl", &["--user", "daemon-reload"])?;

    // Whether desktop units are installed decides what is reset and started.
    let listing = run_output(
        "systemctl",
        &[
            "--user",
            "list-unit-files",
            "open-sesame-desktop.target",
            "--no-pager",
            "--no-legend",
        ],
    )?;
    let desktop_installed = !listing.stdout.is_empty();

    // Reset any failed units from prior crash-loops. The start below
    // verifies the outcome, so a reset failure is reported, not fatal.
    let mut reset_units = vec![
        "open-sesame-headless.target",
        "open-sesame-profile",
        "open-sesame-secrets",
        "open-sesame-launcher",
        "open-sesame-snippets",
    ];
    if desktop_installed {
        reset_units.extend([
            "open-sesame-desktop.target",
            "open-sesame-wm",
            "open-sesame-clipboard",
            "open-sesame-input",
        ]);
    }
    for unit in reset_units {
        run_reported("systemctl", &["--user", "reset-failed", unit])?;
    }

    run_required(
        "systemctl",
        &[
            "--user",
            "start",
            "open-sesame-headless.target",
            "open-sesame-profile.service",
        ],
    )
    .context(
        "Failed to start headless daemons. Run `journalctl --user -u open-sesame-profile` for \
         the cause.",
    )?;
    step_done("Headless daemons started");

    if desktop_installed {
        run_required(
            "systemctl",
            &["--user", "start", "open-sesame-desktop.target"],
        )
        .context(
            "Failed to start desktop daemons. Run `journalctl --user -u open-sesame-wm` for the \
             cause.",
        )?;
        step_done("Desktop daemons started");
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

/// Create the default profile's vault: its metadata (the enrolled factors
/// and the `crypto` algorithms its keys derive under), a random master key
/// wrapped under every enrolled factor, and the factors submitted to
/// the secrets daemon, which creates the vault database under the key.
async fn create_vault(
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

    meta.save(layout, profile)?;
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
        "Failed to unlock the new vault with its enrolled factors. Run `journalctl --user -u \
         open-sesame-secrets` for the cause."
    );
    Ok(())
}

async fn init_vault(
    bus: &mut Bus,
    ssh_fingerprint: Option<String>,
    password: bool,
    auth_policy: AuthPolicyArg,
    crypto: &sesame_types::v1::CryptoConfig,
) -> anyhow::Result<()> {
    let layout = &bus.layout().clone();
    let profile = TrustProfileName::try_from(sesame_types::v1::DEFAULT_PROFILE_NAME)?;
    let client = bus.joined().await?;

    let response = rpc(client, HubRequest::Status, SecurityLevel::Internal).await?;
    let Reply::Status { vaults, .. } = response else {
        return Err(unexpected(&response));
    };
    // Only an account that says the vault is unlocked skips it; an unknown
    // account or an unreadable inventory is not an unlocked vault, and the
    // salt decides between unlocking and creating.
    let unlocked = matches!(
        &vaults,
        VaultsObserved::Observed { lock_state: Ok(state), .. } if state.get(&profile) == Some(&false)
    );
    if unlocked {
        step_skip("Vault already unlocked");
    } else if sesame_auth::v1::salt::load(layout, &profile)?.is_some() {
        // An initialized vault keeps its key: it is unlocked, never
        // re-created.
        step_skip("Vault exists");
        crate::v1::unlock::unlock_profile(client, layout, &profile).await?;
        step_done("Secrets vault unlocked");
    } else {
        let factors = vault_factors(ssh_fingerprint, password, auth_policy)?;
        create_vault(client, layout, &profile, factors, crypto).await?;
        step_done("Secrets vault created and unlocked");
    }

    let intent = transition::intent(client, profile.clone(), ProfileAvailability::Active).await?;
    transition::execute(client, &intent)
        .await
        .with_context(|| {
            format!(
                "Failed to activate profile '{profile}'. Run `journalctl --user -u \
                 open-sesame-profile -u open-sesame-secrets` for the cause."
            )
        })?;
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

pub(crate) fn cmd_wipe(layout: &Layout) -> anyhow::Result<()> {
    let config_dir = layout.config_dir()?;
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
    match &runtime_dir {
        Ok(rt) => println!("    - Runtime state:  {}/", rt.display()),
        Err(e) => println!("    - Runtime state:  none, {e}"),
    }
    println!();

    if crate::v1::prompt::text("  Type \"destroy all data\" to confirm")?.trim()
        != "destroy all data"
    {
        println!("  Cancelled.");
        return Ok(());
    }
    println!();

    // Stop daemons — desktop first, then headless. Stopping an absent
    // target exits non-zero; that is reported, and the wipe proceeds.
    run_reported(
        "systemctl",
        &["--user", "stop", "open-sesame-desktop.target"],
    )?;
    run_reported(
        "systemctl",
        &["--user", "stop", "open-sesame-headless.target"],
    )?;
    println!("  Stopping daemons ... {}", "done".green());

    // Overwrite vault files and the audit log with zeros before unlinking,
    // so key material and vault data don't linger on disk. Every file is
    // attempted; any failure aborts before removal so the wipe can be
    // retried.
    let mut targets = files_in(&vaults_dir)?;
    // The audit log, the writer's signing seed and the seed of a custody
    // the account keeps are zeroed; the genesis, the trust and the
    // checkpoints hold no secret and go with the configuration.
    for path in [
        audit_path,
        layout.audit_file(sesame_layout::v1::AuditFile::Seed)?,
        layout.audit_file(sesame_layout::v1::AuditFile::CustodySeed)?,
    ] {
        if path
            .try_exists()
            .with_context(|| format!("failed to check {}", path.display()))?
        {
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

    for dir in std::iter::once(config_dir).chain(runtime_dir) {
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => println!("  Removing {} ... {}", dir.display(), "done".green()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("failed to remove {}", dir.display())),
        }
    }

    println!();
    println!("  {}", "All data destroyed.".green().bold());
    println!("  Run `sesame init` to start fresh.");
    println!(
        "  The storage helper keeps the audit checkpoints of the destroyed installation under\n  \
         root. A new installation is enrolled under its own identity."
    );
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

    /// The identity step publishes nothing: the installation file appears
    /// after the audit trust it names. An identity whose `init` stopped
    /// after its audit genesis was made is made again under that genesis's
    /// id, and a recorded identity is returned as it is.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_identity_is_made_unpublished_and_an_interrupted_one_keeps_its_id() {
        use sesame_profile::v1::audit::provisioned;

        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let layout = Layout::under(root.path());
        layout.bootstrap().unwrap();

        let (first, unpublished) = init_installation(&layout, None).unwrap();
        let unpublished = unpublished.expect("a new identity is returned to be published");
        assert_eq!(unpublished.id, first);
        assert!(!layout.installation_file().unwrap().exists());

        let interrupted = uuid::Uuid::new_v4();
        let directory = provisioned::directory(&layout).unwrap();
        provisioned::provision(&directory, AuditHash::Blake3, interrupted).unwrap();
        let (again, unpublished) = init_installation(&layout, None).unwrap();
        assert_eq!(again, interrupted);
        assert!(!layout.installation_file().unwrap().exists());

        sesame_config::v1::write_installation(&layout, &unpublished.unwrap()).unwrap();
        let (recorded, unpublished) = init_installation(&layout, None).unwrap();
        assert_eq!(recorded, interrupted);
        assert!(unpublished.is_none());
    }
}
