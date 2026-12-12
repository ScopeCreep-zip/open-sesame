//! A launch, end to end. One plan, whatever then carries it out, decided
//! within `sesame_types::v1::LAUNCH_DEADLINE` of its beginning:
//!
//! 1. The target resolves in the catalog (`Catalog::resolve`) and its
//!    desktop action, when one is named, is one the entry declares.
//! 2. The launch profiles its tags name compose, and the working
//!    directory is the launch profile's, else the entry's `Path`. The
//!    entry is decided launchable now: shown on this desktop, its
//!    `TryExec` installed in the search path its program resolves in (the
//!    launch profile's `PATH`, else the service manager's).
//! 3. A `DBusActivatable=true` entry is activated on its bus name
//!    (`org.freedesktop.Application`) when the launch composes nothing an
//!    activation cannot carry: no launch profile and no launch arguments.
//!    An activation carries no environment. Any other launch builds its
//!    command lines now (`crate::v1::exec`: one per file for an entry taking
//!    one at a time) and, for `Terminal=true`, chooses its terminal
//!    (`crate::v1::terminal`): what is wrong with either is a denial before
//!    any secret is asked for.
//! 4. The launch profiles' secrets are fetched.
//! 5. The activation is made. One the bus could start no process for runs
//!    the entry's `Exec` instead; one of unknown completion is
//!    `LaunchFailure::Unconfirmed`, never repeated another way.
//! 6. Each command line starts as a process (`crate::v1::spawn`), in order,
//!    with the environment the launch decides (`crate::v1::environment`). A
//!    launch profile's devshell and the terminal are a wrapper the
//!    application runs inside. The first start that does not produce its
//!    process ends the launch: the ones before it run
//!    (`LaunchOutcome::PartiallyLaunched`), the ones after it are not
//!    attempted.
//!
//! A launch owns what it reads (the catalog it resolved in, its request),
//! so it runs as a task of its own while the daemon serves other requests.

use crate::v1::catalog::{Catalog, Entry};
use crate::v1::default_apps;
use crate::v1::{environment, exec, gpu, spawn, terminal};
use anyhow::Context;
use sesame_bus::v1::dialler::Dialler;
use sesame_layout::v1::Layout;
use sesame_platform_linux::v1::application::{self, Activation, ActivationError};
use sesame_types::v1::{
    AppRole, LAUNCH_DEADLINE, LaunchDenial, LaunchExecuteRequest, LaunchFailure, LaunchOutcome,
    LaunchTarget, LaunchedProcess, REPLY_TIMEOUT, Reply, SecretDenialReason, SecretsRequest,
    SecurityLevel, TrustProfileName,
};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use zeroize::Zeroizing;

/// How long switcheroo-control may take to list the GPUs; past it the
/// default GPU is used.
const GPU_DEADLINE: Duration = Duration::from_secs(2);

/// A launched process's composed environment. Every value zeroizes on
/// drop, on every path: secret values live among the static ones.
type Env = BTreeMap<String, Zeroizing<String>>;

/// Why a launch did not happen: a [`LaunchFailure`] whose `Failed` still
/// holds its error and context, so `?` carries any step's error; it
/// becomes the `LaunchFailure` when the launch ends.
enum LaunchError {
    /// A structured denial the requester can act on (prompt for a vault
    /// unlock, name the missing program): nothing started.
    Denial(LaunchDenial),
    /// Whether anything started is unknown.
    Unconfirmed(String),
    /// Any other failure: nothing started.
    Other(anyhow::Error),
}

impl From<anyhow::Error> for LaunchError {
    fn from(e: anyhow::Error) -> Self {
        LaunchError::Other(e)
    }
}

impl From<LaunchDenial> for LaunchError {
    fn from(denial: LaunchDenial) -> Self {
        LaunchError::Denial(denial)
    }
}

impl From<LaunchFailure> for LaunchError {
    fn from(failure: LaunchFailure) -> Self {
        match failure {
            LaunchFailure::Denied(denial) => LaunchError::Denial(denial),
            LaunchFailure::Failed(reason) => LaunchError::Other(anyhow::anyhow!(reason)),
            LaunchFailure::Unconfirmed(reason) => LaunchError::Unconfirmed(reason),
        }
    }
}

impl From<LaunchError> for LaunchFailure {
    fn from(error: LaunchError) -> Self {
        match error {
            LaunchError::Denial(denial) => Self::Denied(denial),
            LaunchError::Unconfirmed(reason) => Self::Unconfirmed(reason),
            LaunchError::Other(e) => Self::Failed(format!("{e:#}")),
        }
    }
}

/// What every launch draws on for the daemon's lifetime.
pub struct Launcher {
    pub layout: Layout,
    pub config_state: sesame_daemon::v1::ConfigApplicationState,
    /// The bus endpoint applications reach through `SESAME_SOCKET`.
    pub bus_socket: String,
    /// The session bus: D-Bus activation and the user's service manager.
    /// `None` without one.
    pub session: Option<zbus::Connection>,
    /// The system bus: switcheroo-control's GPUs. `None` without one.
    pub system: Option<zbus::Connection>,
    /// The helper each application process starts as: this binary
    /// (`spawn::helper_path`).
    pub helper: String,
    /// The service manager, connected by the first launch that needs it
    /// and by each one after a failed connection.
    starter: tokio::sync::OnceCell<spawn::Starter>,
}

impl std::fmt::Debug for Launcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Launcher")
            .field("bus_socket", &self.bus_socket)
            .field("session", &self.session.is_some())
            .field("system", &self.system.is_some())
            .field("helper", &self.helper)
            .field("starter", &self.starter.get())
            .finish_non_exhaustive()
    }
}

impl Launcher {
    /// A launcher whose service manager is connected by its first launch.
    #[must_use]
    pub fn new(
        layout: Layout,
        config_state: sesame_daemon::v1::ConfigApplicationState,
        bus_socket: String,
        session: Option<zbus::Connection>,
        system: Option<zbus::Connection>,
        helper: String,
    ) -> Self {
        Self {
            layout,
            config_state,
            bus_socket,
            session,
            system,
            helper,
            starter: tokio::sync::OnceCell::new(),
        }
    }

    /// The session's service manager.
    async fn starter(&self) -> Result<&spawn::Starter, LaunchDenial> {
        let unavailable = |reason: String| LaunchDenial::ServiceManagerUnavailable { reason };
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| unavailable("no session bus".to_owned()))?;
        let proc_root = self
            .layout
            .proc_root()
            .ok_or_else(|| unavailable("no process information filesystem".to_owned()))?;
        self.starter
            .get_or_try_init(|| {
                spawn::Starter::connect(session, self.helper.clone(), proc_root.to_path_buf())
            })
            .await
            .map_err(unavailable)
    }

    /// The search path a launched program resolves in when the launch
    /// sets no `PATH`: the service manager's now (its services start with
    /// it), else, without a manager to ask, this daemon's own.
    async fn search_path(&self) -> Option<OsString> {
        let managers = match self.starter().await {
            Ok(starter) => starter.search_path().await,
            Err(_) => None,
        };
        managers.or_else(|| self.layout.executable_search_path().map(ToOwned::to_owned))
    }

    /// Stop every application unit whose start is not confirmed: the
    /// starts abandoned when the daemon stops.
    pub async fn stop_unconfirmed(&self) {
        if let Some(starter) = self.starter.get() {
            starter.stop_unconfirmed().await;
        }
    }
}

/// A launch carried out.
#[derive(Debug)]
pub struct Completed {
    pub outcome: LaunchOutcome,
    /// What the launch started or activated, in whole or in part. `None`
    /// when nothing was, or when whether anything was is unknown.
    pub used: Option<Used>,
}

/// A use of an application, as frecency records it.
#[derive(Debug, PartialEq, Eq)]
pub struct Used {
    pub entry_id: String,
    /// The trust profile the launch ran under.
    pub profile: TrustProfileName,
    /// The search query the entry was chosen from
    /// (`LaunchExecuteRequest::query`).
    pub query: Option<String>,
}

/// What a launch's tags compose. For every key the last tag naming it
/// wins: environment variables, secrets (by the variable they set),
/// devshell, cwd.
#[derive(Default)]
struct Composition {
    env: Env,
    /// Secret name and owning trust profile, by environment variable.
    secrets: BTreeMap<String, (String, TrustProfileName)>,
    devshell: Option<String>,
    cwd: Option<String>,
}

impl Composition {
    /// Whether the composition adds anything to a launch.
    fn is_empty(&self) -> bool {
        self.env.is_empty()
            && self.secrets.is_empty()
            && self.devshell.is_none()
            && self.cwd.is_none()
    }
}

/// Compose the launch profiles `tags` name. A tag is `name` (in
/// `default_profile`) or `profile:name`.
fn compose(
    config: &sesame_config::v1::Config,
    tags: &[String],
    default_profile: &str,
) -> Result<Composition, LaunchError> {
    let mut composition = Composition::default();
    for tag in tags {
        let (tp_name, lp_name) = parse_tag(tag, default_profile);
        let tp = config
            .profiles
            .get(tp_name)
            .ok_or_else(|| LaunchDenial::ProfileNotFound {
                profile: tp_name.to_owned(),
            })?;
        let lp =
            tp.launch_profiles
                .get(lp_name)
                .ok_or_else(|| LaunchDenial::LaunchProfileNotFound {
                    profile: tp_name.to_owned(),
                    launch_profile: lp_name.to_owned(),
                })?;
        let owner = TrustProfileName::try_from(tp_name)
            .with_context(|| format!("launch profile tag '{tag}'"))?;

        composition.env.extend(
            lp.env
                .iter()
                .map(|(k, v)| (k.clone(), Zeroizing::new(v.clone()))),
        );
        for secret in &lp.secrets {
            composition
                .secrets
                .insert(secret_env_var(secret)?, (secret.clone(), owner.clone()));
        }
        if lp.devshell.is_some() {
            composition.devshell.clone_from(&lp.devshell);
        }
        if lp.cwd.is_some() {
            composition.cwd.clone_from(&lp.cwd);
        }
    }
    Ok(composition)
}

/// Fetch every secret of `secrets` into `env`, each asked of the secrets
/// daemon on `client`'s session and answered, refused or ended with the
/// session within [`REPLY_TIMEOUT`]. Every denial is collected before any is
/// returned, so the window manager can prompt for every locked vault at
/// once; locked vaults take precedence over missing secrets.
async fn fetch_secrets(
    client: &Dialler,
    secrets: &BTreeMap<String, (String, TrustProfileName)>,
    env: &mut Env,
) -> Result<(), LaunchError> {
    let mut locked_profiles: Vec<TrustProfileName> = Vec::new();
    let mut missing_count: u32 = 0;
    for (env_var, (secret_name, profile)) in secrets {
        let request = SecretsRequest::SecretGet {
            profile: profile.clone(),
            key: secret_name.clone(),
        };
        let reply = client
            .ask(&request.into(), SecurityLevel::Internal, REPLY_TIMEOUT)
            .await
            .map_err(|error| {
                anyhow::anyhow!(
                    "secret '{secret_name}' of profile '{profile}' is not read: {error}"
                )
            })?;
        let Reply::SecretGet { value, denial, .. } = reply else {
            tracing::error!(reply = ?reply, secret = %secret_name, "the secrets daemon answered a secret read with another reply");
            return Err(anyhow::anyhow!(
                "secret '{secret_name}' of profile '{profile}' is not read: the secrets daemon answered with a reply that is not a secret's"
            )
            .into());
        };
        match denial {
            None => {
                let value = std::str::from_utf8(value.as_bytes())
                    .with_context(|| format!("secret '{secret_name}' is not valid UTF-8"))?;
                env.insert(env_var.clone(), Zeroizing::new(value.to_owned()));
            }
            Some(SecretDenialReason::ProfileNotActive | SecretDenialReason::Locked) => {
                tracing::error!(secret = %secret_name, %profile, "secret's vault is locked");
                if !locked_profiles.contains(profile) {
                    locked_profiles.push(profile.clone());
                }
            }
            Some(SecretDenialReason::NotFound) => {
                tracing::error!(secret = %secret_name, %profile, "secret not found");
                missing_count += 1;
            }
            Some(SecretDenialReason::RateLimited) => {
                return Err(LaunchDenial::RateLimited.into());
            }
            Some(SecretDenialReason::AccessDenied) => {
                return Err(anyhow::anyhow!("secret access denied by policy").into());
            }
            Some(SecretDenialReason::PolicyUnavailable(reason)) => {
                return Err(anyhow::anyhow!("authorization policy unavailable: {reason}").into());
            }
            Some(SecretDenialReason::VaultError(reason)) => {
                return Err(anyhow::anyhow!("vault error: {reason}").into());
            }
        }
    }
    if !locked_profiles.is_empty() {
        return Err(LaunchDenial::VaultsLocked { locked_profiles }.into());
    }
    if missing_count > 0 {
        return Err(LaunchDenial::SecretNotFound { missing_count }.into());
    }
    Ok(())
}

/// The command line a command runs after to run inside `devshell`:
/// `nix develop <devshell> -c`. `nix` is resolved by the process that
/// starts (`crate::v1::spawn`).
fn devshell_prefix(devshell: &str) -> Vec<String> {
    ["nix", "develop", devshell, "-c"]
        .map(str::to_owned)
        .to_vec()
}

/// A launch profile cwd must name an existing absolute directory.
fn validate_cwd(cwd: Option<&str>) -> anyhow::Result<()> {
    let Some(dir) = cwd else {
        return Ok(());
    };
    let path = Path::new(dir);
    anyhow::ensure!(
        path.is_absolute(),
        "cwd must be an absolute path, got: {dir}"
    );
    anyhow::ensure!(
        path.is_dir(),
        "cwd does not exist or is not a directory: {dir}"
    );
    Ok(())
}

/// A launch resolved and composed (steps 1 and 2 of the module
/// documentation): what the remaining steps act on.
struct Plan<'a> {
    entry: &'a Entry,
    /// The entry's file (`GIO_LAUNCHED_DESKTOP_FILE`, the unit's source).
    desktop_file: &'a str,
    /// The declared desktop action to run.
    action: Option<&'a str>,
    /// The trust profile the launch runs under (`SESAME_PROFILE`).
    profile: &'a str,
    composition: Composition,
    working_dir: Option<String>,
    /// The search path the launch's program resolves in.
    search_path: Option<OsString>,
    /// When the launch is decided.
    deadline: Instant,
}

/// The command lines of a launch (step 3).
struct Commands {
    invocations: Vec<exec::Invocation>,
    /// The command line the application runs after: the terminal's, then
    /// the devshell's. Empty without either.
    wrapper: Vec<String>,
    /// Whether the wrapper is a terminal: the process creating the window.
    in_terminal: bool,
}

/// The trust profile `request` runs under: the one it names, else the
/// default profile. It is the launch's `SESAME_PROFILE`, the profile its
/// unqualified tags are read in, and the profile its use is recorded
/// under.
fn profile_of(request: &LaunchExecuteRequest) -> anyhow::Result<TrustProfileName> {
    match &request.profile {
        Some(profile) => Ok(profile.clone()),
        None => TrustProfileName::try_from(sesame_types::v1::DEFAULT_PROFILE_NAME)
            .context("the default profile name is invalid"),
    }
}

/// Carry out `request` in `catalog` (see the module documentation), its
/// secrets asked on `client`, a handle of the daemon's session.
pub async fn launch(
    launcher: Arc<Launcher>,
    catalog: Arc<Catalog>,
    client: Dialler,
    request: LaunchExecuteRequest,
) -> Completed {
    let requested = request.target.entry_id();
    let outcome = match run(&launcher, &catalog, &client, &request).await {
        Ok((outcome, used)) => {
            return Completed {
                outcome,
                used: Some(used),
            };
        }
        Err(error) => {
            let failure = LaunchFailure::from(error);
            tracing::error!(entry_id = %requested, ?failure, "launch not carried out");
            LaunchOutcome::NotLaunched(failure)
        }
    };
    Completed {
        outcome,
        used: None,
    }
}

/// The outcome of a launch that started or activated something, and the
/// use to record. Every step is bounded by the launch's one deadline:
/// nothing has started while steps 1 to 4 run, so their deadline is a
/// failure; past it, an activation or a start is of unknown completion.
async fn run(
    launcher: &Launcher,
    catalog: &Catalog,
    client: &Dialler,
    request: &LaunchExecuteRequest,
) -> Result<(LaunchOutcome, Used), LaunchError> {
    let deadline = Instant::now() + LAUNCH_DEADLINE;
    let profile = profile_of(request)?;
    let (plan, commands) = tokio::time::timeout_at(
        deadline,
        planned(launcher, catalog, client, request, &profile, deadline),
    )
    .await
    .map_err(|_| anyhow::anyhow!("launch not prepared within its {LAUNCH_DEADLINE:?}"))??;
    let used = Used {
        entry_id: plan.entry.id().to_owned(),
        profile: profile.clone(),
        query: request.query.clone(),
    };
    let commands = match (commands, activation_of(launcher, request, &plan)) {
        (Some(commands), _) => commands,
        (None, Some((session, activation))) => {
            if let Some(outcome) = activate(session, activation, request, &plan).await? {
                return Ok((outcome, used));
            }
            command_lines(launcher, catalog, request, &plan)?
        }
        (None, None) => command_lines(launcher, catalog, request, &plan)?,
    };
    let outcome = start(launcher, catalog, request, &plan, commands).await?;
    Ok((outcome, used))
}

/// Steps 1 to 4: the plan, its secrets fetched, and its command lines
/// unless the launch is an activation.
async fn planned<'a>(
    launcher: &Launcher,
    catalog: &'a Catalog,
    client: &Dialler,
    request: &'a LaunchExecuteRequest,
    profile: &'a TrustProfileName,
    deadline: Instant,
) -> Result<(Plan<'a>, Option<Commands>), LaunchError> {
    let mut plan = prepare(launcher, catalog, request, profile, deadline).await?;
    let commands = match activation_of(launcher, request, &plan) {
        Some(_) => None,
        None => Some(command_lines(launcher, catalog, request, &plan)?),
    };
    fetch_secrets(client, &plan.composition.secrets, &mut plan.composition.env).await?;
    Ok((plan, commands))
}

/// Steps 1 and 2: the target resolved, its action validated, its launch
/// profiles composed, its working directory, and the entry decided
/// launchable in the search path its program resolves in.
async fn prepare<'a>(
    launcher: &Launcher,
    catalog: &'a Catalog,
    request: &'a LaunchExecuteRequest,
    profile: &'a TrustProfileName,
    deadline: Instant,
) -> Result<Plan<'a>, LaunchError> {
    let entry = catalog.resolve(request.target.entry_id())?;
    let action = match &request.target {
        LaunchTarget::Entry { .. } => None,
        LaunchTarget::Action { action, .. } => Some(action.as_str()),
    };
    if let Some(action) = action
        && !exec::declares_action(&entry.desktop, action)
    {
        return Err(LaunchDenial::ActionNotFound {
            action: action.to_owned(),
        }
        .into());
    }
    let desktop_file = entry
        .desktop
        .path
        .to_str()
        .ok_or_else(|| LaunchDenial::ExecInvalid {
            reason: "the entry's file path is not UTF-8".to_owned(),
        })?;
    tracing::info!(
        requested = request.target.entry_id(),
        entry = entry.id(),
        ?action,
        "entry resolved"
    );
    let profile: &str = profile.as_ref();
    let composition = {
        let config = launcher
            .config_state
            .snapshot()
            .map_err(|e| anyhow::anyhow!("config state lock poisoned: {e}"))?;
        compose(&config.config, &request.tags, profile)?
    };
    validate_cwd(composition.cwd.as_deref())?;
    let working_dir = composition.cwd.clone().or_else(|| entry.working_dir());
    let search_path = match composition.env.get("PATH") {
        Some(path) => Some(OsString::from(path.as_str())),
        None => launcher.search_path().await,
    };
    entry.launchable(&launcher.layout.current_desktops(), search_path.as_deref())?;
    Ok(Plan {
        entry,
        desktop_file,
        action,
        profile,
        composition,
        working_dir,
        search_path,
        deadline,
    })
}

/// The D-Bus activation that carries out `request`, and the bus it is
/// made on; `None` when the launch runs a command line (step 3).
fn activation_of<'a>(
    launcher: &'a Launcher,
    request: &'a LaunchExecuteRequest,
    plan: &Plan<'a>,
) -> Option<(&'a zbus::Connection, Activation<'a>)> {
    let session = launcher.session.as_ref()?;
    if !plan.entry.desktop.dbus_activatable()
        || !plan.composition.is_empty()
        || !request.launch_args.is_empty()
    {
        return None;
    }
    let activation = match (plan.action, request.uris.as_slice()) {
        (Some(action), _) => Activation::Action(action),
        (None, []) => Activation::Activate,
        (None, uris) => Activation::Open(uris),
    };
    Some((session, activation))
}

/// Step 5: the entry activated on its bus name; `None` when the bus
/// started no process for it and the entry has an `Exec` to run instead.
async fn activate(
    session: &zbus::Connection,
    activation: Activation<'_>,
    request: &LaunchExecuteRequest,
    plan: &Plan<'_>,
) -> Result<Option<LaunchOutcome>, LaunchError> {
    let entry = plan.entry;
    let activated = tokio::time::timeout_at(
        plan.deadline,
        application::activate(
            session,
            entry.id(),
            activation,
            request.activation_token.as_deref(),
        ),
    )
    .await;
    match activated {
        Ok(Ok(())) => {
            tracing::info!(entry = entry.id(), "activated over D-Bus");
            Ok(Some(LaunchOutcome::Activated {
                bus_name: entry.id().to_owned(),
            }))
        }
        Ok(Err(ActivationError::NotStarted(e))) if entry.desktop.exec().is_some() => {
            tracing::warn!(entry = entry.id(), error = %e, "D-Bus activation started nothing, running Exec");
            Ok(None)
        }
        Ok(Err(ActivationError::NotStarted(e))) => Err(anyhow::Error::new(e)
            .context("D-Bus activation started nothing, and the entry has no Exec")
            .into()),
        Ok(Err(ActivationError::Unknown(e))) => Err(LaunchError::Unconfirmed(format!(
            "D-Bus activation of {}: {e}",
            entry.id()
        ))),
        Err(_) => Err(LaunchError::Unconfirmed(format!(
            "D-Bus activation of {} unanswered within the launch's {LAUNCH_DEADLINE:?}",
            entry.id()
        ))),
    }
}

/// Step 3: the command lines, and the wrapper they run inside: for
/// `Terminal=true` a terminal's command line, then the launch profile's
/// devshell.
fn command_lines(
    launcher: &Launcher,
    catalog: &Catalog,
    request: &LaunchExecuteRequest,
    plan: &Plan<'_>,
) -> Result<Commands, LaunchError> {
    let entry = plan.entry;
    let invocations = exec::invocations(
        &entry.desktop,
        plan.action,
        &request.uris,
        &request.launch_args,
        catalog.locales(),
    )?;
    let in_terminal = entry.desktop.terminal();
    let mut wrapper = if in_terminal {
        let layout = &launcher.layout;
        let role = default_apps::role_entry(AppRole::Terminal, layout, catalog);
        let xdg_terminals =
            default_apps::read_present(&layout.xdg_terminals_lists(), str::to_owned);
        terminal::prefix(&terminal::Choice {
            catalog,
            role,
            xdg_terminals: &xdg_terminals,
            search_path: plan.search_path.as_deref(),
        })?
    } else {
        Vec::new()
    };
    if let Some(devshell) = &plan.composition.devshell {
        wrapper.extend(devshell_prefix(devshell));
    }
    Ok(Commands {
        invocations,
        wrapper,
        in_terminal,
    })
}

/// Step 6: each invocation started in order (`crate::v1::spawn`) with the
/// environment the launch decides (`crate::v1::environment`). The activation
/// token is the terminal's when the application runs in one.
async fn start(
    launcher: &Launcher,
    catalog: &Catalog,
    request: &LaunchExecuteRequest,
    plan: &Plan<'_>,
    commands: Commands,
) -> Result<LaunchOutcome, LaunchError> {
    let entry = plan.entry;
    // Nothing has started yet: past the deadline here is a failure.
    let starter = tokio::time::timeout_at(plan.deadline, launcher.starter())
        .await
        .map_err(|_| {
            anyhow::anyhow!("no service manager within the launch's {LAUNCH_DEADLINE:?}")
        })??;
    let gpu_env = non_default_gpu(launcher, entry).await;
    let token = request.activation_token.as_deref();
    let set = environment::set(&environment::Launch {
        activation_token: token.filter(|_| !commands.in_terminal),
        desktop_file: plan.desktop_file,
        gpu: &gpu_env,
        profile_env: &plan.composition.env,
        sesame_profile: plan.profile,
        sesame_app_id: entry.id(),
        sesame_socket: &launcher.bus_socket,
    });
    let wrapper_set = environment::activation(token.filter(|_| commands.in_terminal));
    let description = entry.name(catalog.locales());
    let mut processes = Vec::with_capacity(commands.invocations.len());
    for invocation in commands.invocations {
        let outcome = starter
            .start(
                &spawn::Start {
                    entry_id: entry.id(),
                    description: &description,
                    desktop_file: plan.desktop_file,
                    argv: &invocation.argv,
                    set: &set,
                    working_dir: plan.working_dir.as_deref(),
                    wrapper: (!commands.wrapper.is_empty()).then_some(spawn::Wrapper {
                        prefix: &commands.wrapper,
                        set: &wrapper_set,
                    }),
                },
                plan.deadline,
            )
            .await;
        match outcome {
            Ok(process) => {
                tracing::info!(
                    entry = entry.id(),
                    source = ?entry.source,
                    pid = process.pid,
                    unit = %process.unit,
                    state = ?process.state,
                    program = %invocation.argv[0],
                    wrapped = !commands.wrapper.is_empty(),
                    files = invocation.uris.len(),
                    tag_count = request.tags.len(),
                    secret_count = plan.composition.secrets.len(),
                    gpu = !gpu_env.is_empty(),
                    "launched"
                );
                processes.push(LaunchedProcess {
                    pid: process.pid,
                    unit: process.unit,
                    uris: invocation.uris,
                    state: process.state,
                });
            }
            Err(failure) if processes.is_empty() => return Err(failure.into()),
            Err(failure) => {
                tracing::error!(
                    entry = entry.id(),
                    started = processes.len(),
                    %failure,
                    "launch ended after its first processes"
                );
                return Ok(LaunchOutcome::PartiallyLaunched { processes, failure });
            }
        }
    }
    Ok(LaunchOutcome::Launched { processes })
}

/// The variables selecting the GPU a `PrefersNonDefaultGPU=true` entry
/// runs on (`crate::v1::gpu`); none for any other entry, without
/// switcheroo-control, or when it does not answer within [`GPU_DEADLINE`].
async fn non_default_gpu(launcher: &Launcher, entry: &Entry) -> Vec<(String, String)> {
    let Some(system) = launcher
        .system
        .as_ref()
        .filter(|_| entry.desktop.prefers_non_default_gpu())
    else {
        return Vec::new();
    };
    match tokio::time::timeout(
        GPU_DEADLINE,
        sesame_platform_linux::v1::switcheroo::gpus(system),
    )
    .await
    {
        Ok(Ok(gpus)) => gpu::non_default_environment(&gpus),
        Ok(Err(e)) => {
            tracing::debug!(error = %e, "switcheroo-control unavailable: the default GPU");
            Vec::new()
        }
        Err(_) => {
            tracing::warn!(deadline = ?GPU_DEADLINE, "switcheroo-control did not answer: the default GPU");
            Vec::new()
        }
    }
}

/// Split a tag into its trust profile and launch profile names.
/// Unqualified: `"dev-rust"` → (`default_profile`, `"dev-rust"`).
/// Qualified: `"work:corp"` → (`"work"`, `"corp"`).
fn parse_tag<'a>(tag: &'a str, default_profile: &'a str) -> (&'a str, &'a str) {
    tag.split_once(':').unwrap_or((default_profile, tag))
}

/// The environment variable launch profile secret `name` sets
/// (`secret_env::env_var_name`). A protected variable refuses the launch:
/// the launch profile names the secret explicitly, so skipping it would
/// start the application without configuration it requires.
fn secret_env_var(name: &str) -> Result<String, LaunchDenial> {
    let variable = sesame_types::v1::secret_env::env_var_name(name, None);
    if sesame_types::v1::secret_env::is_protected_env_var(&variable) {
        return Err(LaunchDenial::ProtectedVariable { variable });
    }
    Ok(variable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn launch_profile(env: &[(&str, &str)], secrets: &[&str]) -> sesame_config::v1::LaunchProfile {
        sesame_config::v1::LaunchProfile {
            env: env
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            secrets: secrets.iter().map(|s| (*s).to_owned()).collect(),
            devshell: None,
            cwd: None,
        }
    }

    fn config(
        profiles: &[(&str, &str, sesame_config::v1::LaunchProfile)],
    ) -> sesame_config::v1::Config {
        let mut config = sesame_config::v1::Config::default();
        for (profile, name, launch_profile) in profiles {
            config
                .profiles
                .entry((*profile).to_owned())
                .or_default()
                .launch_profiles
                .insert((*name).to_owned(), launch_profile.clone());
        }
        config
    }

    #[test]
    fn the_last_tag_wins_for_environment_and_secrets() {
        let config = config(&[
            (
                "default",
                "base",
                launch_profile(&[("EDITOR", "vi"), ("PAGER", "less")], &["api-token"]),
            ),
            (
                "work",
                "corp",
                launch_profile(&[("EDITOR", "hx")], &["api-token"]),
            ),
        ]);
        let tags = ["base".to_owned(), "work:corp".to_owned()];
        let composition = compose(&config, &tags, "default").ok().unwrap();
        assert_eq!(composition.env["EDITOR"].as_str(), "hx");
        assert_eq!(composition.env["PAGER"].as_str(), "less");
        let (name, owner) = &composition.secrets["API_TOKEN"];
        assert_eq!(name, "api-token");
        assert_eq!(owner.as_ref(), "work");
        assert!(!composition.is_empty());
        assert!(compose(&config, &[], "default").ok().unwrap().is_empty());
    }

    #[test]
    fn unknown_profiles_and_launch_profiles_are_denied() {
        let config = config(&[("default", "base", launch_profile(&[], &[]))]);
        let denial = |tag: &str| match compose(&config, &[tag.to_owned()], "default") {
            Err(LaunchError::Denial(denial)) => denial,
            Err(LaunchError::Unconfirmed(reason)) => panic!("expected a denial, got {reason}"),
            Err(LaunchError::Other(e)) => panic!("expected a denial, got {e:#}"),
            Ok(_) => panic!("expected a denial for {tag}"),
        };
        assert_eq!(
            denial("absent:base"),
            LaunchDenial::ProfileNotFound {
                profile: "absent".into()
            }
        );
        assert_eq!(
            denial("missing"),
            LaunchDenial::LaunchProfileNotFound {
                profile: "default".into(),
                launch_profile: "missing".into(),
            }
        );
    }

    #[test]
    fn a_devshell_is_a_command_line_the_command_runs_after() {
        assert_eq!(
            devshell_prefix("/p#rust"),
            ["nix", "develop", "/p#rust", "-c"]
        );
    }

    /// What a start reports becomes the launch's outcome kind: only a
    /// start of unknown completion is unconfirmed.
    #[test]
    fn start_failures_keep_what_they_establish() {
        let denied = LaunchFailure::Denied(LaunchDenial::ProgramNotFound {
            program: "absent".into(),
        });
        assert!(matches!(
            LaunchError::from(denied),
            LaunchError::Denial(LaunchDenial::ProgramNotFound { .. })
        ));
        assert!(matches!(
            LaunchError::from(LaunchFailure::Failed("no such directory".into())),
            LaunchError::Other(_)
        ));
        assert!(matches!(
            LaunchError::from(LaunchFailure::Unconfirmed("no report".into())),
            LaunchError::Unconfirmed(_)
        ));
    }

    #[test]
    fn cwd_must_be_an_existing_absolute_directory() {
        assert!(validate_cwd(None).is_ok());
        assert!(validate_cwd(Some("/")).is_ok());
        assert!(validate_cwd(Some("relative")).is_err());
        assert!(validate_cwd(Some("/nonexistent-launch-dir")).is_err());
    }

    #[test]
    fn secret_variables_follow_the_shared_naming() {
        assert_eq!(secret_env_var("github-token").unwrap(), "GITHUB_TOKEN");
        assert_eq!(secret_env_var("db.host").unwrap(), "DB_HOST");
    }

    #[test]
    fn protected_secret_variables_refuse_the_launch() {
        for name in ["ld-preload", "sesame-socket", "path"] {
            let variable = secret_env_var(name);
            assert!(
                matches!(variable, Err(LaunchDenial::ProtectedVariable { .. })),
                "{name}: {variable:?}"
            );
        }
    }

    #[test]
    fn tags_split_into_profile_and_launch_profile() {
        assert_eq!(parse_tag("dev-rust", "default"), ("default", "dev-rust"));
        assert_eq!(parse_tag("work:corp", "default"), ("work", "corp"));
    }
}
