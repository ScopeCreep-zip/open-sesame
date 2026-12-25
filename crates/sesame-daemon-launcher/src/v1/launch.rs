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
use sesame_bus::v1::dialler::Dialler;
use sesame_layout::v1::Layout;
use sesame_platform_linux_bus::v1::application::{self, Activation, ActivationError};
use sesame_platform_linux_bus::v1::{dbus::Session, switcheroo::Provider};
use sesame_types::v1::exact::Ordered;
use sesame_types::v1::{
    AppRole, LAUNCH_DEADLINE, LaunchDenial, LaunchExecuteRequest, LaunchFailure, LaunchFault,
    LaunchOutcome, LaunchTarget, LaunchUnconfirmed, LaunchedProcess, PrivateCause, REPLY_TIMEOUT,
    Reply, SecretDenialReason, SecretsRequest, SecurityLevel, TrustProfileName, own_text,
};
use std::borrow::Cow;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use zeroize::Zeroizing;

/// How long switcheroo-control may take to list the GPUs; past it the
/// default GPU is used.
const GPU_DEADLINE: Duration = Duration::from_secs(2);

type Secrets = Ordered<String, (String, TrustProfileName)>;

fn storage(_: std::collections::TryReserveError) -> LaunchFault {
    LaunchFault::Storage
}

fn profile_failure(error: &sesame_types::v1::Error) -> LaunchFault {
    if error.is_memory_refusal() {
        LaunchFault::Storage
    } else {
        LaunchFault::Configuration
    }
}

/// What every launch draws on for the daemon's lifetime.
pub struct Launcher {
    governance: Arc<sesame_types::v1::exact::driver::Governance>,
    pub layout: Layout,
    pub config_state: sesame_daemon::v1::ConfigApplicationState,
    /// The bus endpoint applications reach through `SESAME_SOCKET`.
    pub bus_socket: String,
    /// The session bus: D-Bus activation and the user's service manager.
    /// `None` without one.
    pub session: Option<Session>,
    /// The system bus: switcheroo-control's GPUs. `None` without one.
    pub system: Option<Provider>,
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
        governance: Arc<sesame_types::v1::exact::driver::Governance>,
        layout: Layout,
        config_state: sesame_daemon::v1::ConfigApplicationState,
        bus_socket: String,
        session: Option<Session>,
        system: Option<Provider>,
        helper: String,
    ) -> Self {
        Self {
            governance,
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
    async fn starter(&self) -> Result<&spawn::Starter, LaunchFailure> {
        use sesame_types::v1::ManagerFailure;
        let unavailable = |reason| LaunchDenial::ServiceManagerUnavailable { reason };
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| unavailable(ManagerFailure::NoSession))?;
        let proc_root = self
            .layout
            .proc_root()
            .ok_or_else(|| unavailable(ManagerFailure::NoProcessInfo))?;
        self.starter
            .get_or_try_init(|| async {
                let helper = own_text(&self.helper).map_err(storage)?;
                let mut root = std::path::PathBuf::new();
                root.try_reserve_exact(proc_root.as_os_str().len())
                    .map_err(storage)?;
                root.push(proc_root);
                spawn::Starter::connect(session, helper, root, Arc::clone(&self.governance))
                    .await
                    .map_err(|reason| LaunchFailure::Denied(unavailable(reason)))
            })
            .await
    }

    /// The search path a launched program resolves in when the launch
    /// sets no `PATH`: the service manager's now (its services start with
    /// it), else, without a manager to ask, this daemon's own.
    async fn search_path(&self) -> Result<Option<Cow<'_, OsStr>>, LaunchFailure> {
        let managers = match self.starter().await {
            Ok(starter) => starter.search_path().await,
            Err(LaunchFailure::Denied(LaunchDenial::ServiceManagerUnavailable { .. })) => None,
            Err(failure) => return Err(failure),
        };
        Ok(managers
            .map(Cow::Owned)
            .or_else(|| self.layout.executable_search_path().map(Cow::Borrowed)))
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
}

/// What a launch's tags compose. For every key the last tag naming it
/// wins: environment variables, secrets (by the variable they set),
/// devshell, cwd.
#[derive(Default)]
struct Composition {
    env: environment::ProfileEnv,
    /// Secret name and owning trust profile, by environment variable.
    secrets: Secrets,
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
) -> Result<Composition, LaunchFailure> {
    let mut composition = Composition::default();
    for tag in tags {
        let (tp_name, lp_name) = parse_tag(tag, default_profile);
        let owner = TrustProfileName::try_from(tp_name).map_err(|error| profile_failure(&error))?;
        let Some(tp) = config.profiles.get(tp_name) else {
            return Err(LaunchDenial::ProfileNotFound { profile: owner }.into());
        };
        let Some(lp) = tp.launch_profiles.get(lp_name) else {
            return Err(LaunchDenial::LaunchProfileNotFound {
                profile: owner,
                launch_profile: own_text(lp_name).map_err(storage)?,
            }
            .into());
        };
        for (name, value) in &lp.env {
            composition
                .env
                .set(own_text(name).map_err(storage)?, guarded_value(value)?)
                .map_err(storage)?;
        }
        for secret in &lp.secrets {
            composition
                .secrets
                .set(
                    secret_env_var(secret)?,
                    (
                        own_text(secret).map_err(storage)?,
                        TrustProfileName::try_from(&owner).map_err(storage)?,
                    ),
                )
                .map_err(storage)?;
        }
        if let Some(shell) = &lp.devshell {
            composition.devshell = Some(own_text(shell).map_err(storage)?);
        }
        if let Some(cwd) = &lp.cwd {
            composition.cwd = Some(own_text(cwd).map_err(storage)?);
        }
    }
    Ok(composition)
}

fn guarded_value(value: &str) -> Result<Zeroizing<String>, LaunchFault> {
    let mut copy = Zeroizing::new(String::new());
    copy.try_reserve_exact(value.len()).map_err(storage)?;
    copy.push_str(value);
    Ok(copy)
}

enum SecretAnswer<'a> {
    Value(Zeroizing<String>),
    Denied(&'a SecretDenialReason),
}

fn secret_answer<'a>(reply: &'a Reply, expected: &str) -> Result<SecretAnswer<'a>, LaunchFault> {
    let Reply::SecretGet { key, value, denial } = reply else {
        return Err(LaunchFault::SecretRead);
    };
    if let Some(reason) = denial {
        if !key.is_empty() || !value.as_bytes().is_empty() {
            return Err(LaunchFault::SecretRead);
        }
        return Ok(SecretAnswer::Denied(reason));
    }
    if key != expected {
        return Err(LaunchFault::SecretRead);
    }
    let text = std::str::from_utf8(value.as_bytes()).map_err(|_| LaunchFault::SecretEncoding)?;
    guarded_value(text).map(SecretAnswer::Value)
}

/// Fetch every secret of `secrets` into `env`, each asked of the secrets
/// daemon on `client`'s session and answered, refused or ended with the
/// session within [`REPLY_TIMEOUT`]. Every denial is collected before any is
/// returned, so the window manager can prompt for every locked vault at
/// once; locked vaults take precedence over missing secrets.
async fn fetch_secrets(
    client: &Dialler,
    secrets: &Secrets,
    env: &mut environment::ProfileEnv,
) -> Result<(), LaunchFailure> {
    let mut locked_profiles: Vec<TrustProfileName> = Vec::new();
    let mut missing_count: u32 = 0;
    for (env_var, (secret_name, profile)) in secrets.iter() {
        let request = SecretsRequest::SecretGet {
            profile: TrustProfileName::try_from(profile).map_err(storage)?,
            key: own_text(secret_name).map_err(storage)?,
        };
        let reply = client
            .ask(&request.into(), SecurityLevel::Internal, REPLY_TIMEOUT)
            .await
            .map_err(|error| {
                tracing::error!(errno = PrivateCause::errno(&error), "secret read failed");
                LaunchFault::SecretRead
            })?;
        match secret_answer(&reply, secret_name)? {
            SecretAnswer::Value(value) => {
                env.set(own_text(env_var).map_err(storage)?, value)
                    .map_err(storage)?;
            }
            SecretAnswer::Denied(
                SecretDenialReason::ProfileNotActive | SecretDenialReason::Locked,
            ) => {
                if !locked_profiles.contains(profile) {
                    locked_profiles.try_reserve(1).map_err(storage)?;
                    locked_profiles.push(TrustProfileName::try_from(profile).map_err(storage)?);
                }
            }
            SecretAnswer::Denied(SecretDenialReason::NotFound) => {
                missing_count = missing_count.checked_add(1).ok_or(LaunchFault::Storage)?;
            }
            SecretAnswer::Denied(SecretDenialReason::RateLimited) => {
                return Err(LaunchDenial::RateLimited.into());
            }
            SecretAnswer::Denied(SecretDenialReason::AccessDenied) => {
                return Err(LaunchFault::Refused.into());
            }
            SecretAnswer::Denied(
                SecretDenialReason::PolicyUnavailable(reason)
                | SecretDenialReason::VaultError(reason),
            ) => {
                tracing::error!(class = reason.label(), "required secret unavailable");
                return Err(LaunchFault::SecretRead.into());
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
fn devshell_prefix(wrapper: &mut Vec<String>, devshell: &str) -> Result<(), LaunchFault> {
    let words = ["nix", "develop", devshell, "-c"];
    wrapper.try_reserve_exact(words.len()).map_err(storage)?;
    for word in words {
        wrapper.push(own_text(word).map_err(storage)?);
    }
    Ok(())
}

/// A launch profile cwd must name an existing absolute directory.
fn validate_cwd(cwd: Option<&str>) -> Result<(), LaunchFault> {
    let Some(dir) = cwd else {
        return Ok(());
    };
    let path = Path::new(dir);
    if !path.is_absolute()
        || !path
            .metadata()
            .map_err(|error| {
                tracing::error!(
                    errno = error.raw_os_error(),
                    "working directory unavailable"
                );
                LaunchFault::WorkingDirectory
            })?
            .is_dir()
    {
        return Err(LaunchFault::WorkingDirectory);
    }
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
    desktop_dir: Option<&'a str>,
    inherited_path: Option<Cow<'a, OsStr>>,
    /// When the launch is decided.
    deadline: Instant,
}

impl Plan<'_> {
    fn search_path(&self) -> Option<&OsStr> {
        self.composition
            .env
            .get("PATH")
            .map(|path| OsStr::new(path.as_str()))
            .or(self.inherited_path.as_deref())
    }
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

/// Carry out `request` in `catalog` (see the module documentation), its
/// secrets asked on `client`, a handle of the daemon's session.
pub async fn launch(
    launcher: Arc<Launcher>,
    catalog: Arc<Catalog>,
    client: Dialler,
    request: &LaunchExecuteRequest,
) -> Completed {
    let outcome = match run(&launcher, &catalog, &client, request).await {
        Ok((outcome, used)) => {
            return Completed {
                outcome,
                used: Some(used),
            };
        }
        Err(failure) => LaunchOutcome::NotLaunched(failure),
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
) -> Result<(LaunchOutcome, Used), LaunchFailure> {
    let deadline = Instant::now() + LAUNCH_DEADLINE;
    let profile = super::daemon::profile_or_default(request.profile.as_ref())
        .map_err(|error| profile_failure(&error))?;
    let (plan, commands) = tokio::time::timeout_at(
        deadline,
        planned(launcher, catalog, client, request, &profile, deadline),
    )
    .await
    .map_err(|_| LaunchFault::Deadline)??;
    let entry_id = own_text(plan.entry.id()).map_err(storage)?;
    let commands = match (commands, activation_of(launcher, request, &plan)) {
        (Some(commands), _) => commands,
        (None, Some((session, activation))) => {
            if let Some(outcome) = activate(session, activation, request, &plan).await? {
                return Ok((outcome, Used { entry_id, profile }));
            }
            command_lines(launcher, catalog, request, &plan)?
        }
        (None, None) => command_lines(launcher, catalog, request, &plan)?,
    };
    let outcome = start(launcher, request, &plan, commands).await?;
    Ok((outcome, Used { entry_id, profile }))
}

/// Steps 1 to 4: the plan, its secrets fetched, and its command lines
/// unless the launch is an activation.
async fn planned<'a>(
    launcher: &'a Launcher,
    catalog: &'a Catalog,
    client: &Dialler,
    request: &'a LaunchExecuteRequest,
    profile: &'a TrustProfileName,
    deadline: Instant,
) -> Result<(Plan<'a>, Option<Commands>), LaunchFailure> {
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
    launcher: &'a Launcher,
    catalog: &'a Catalog,
    request: &'a LaunchExecuteRequest,
    profile: &'a TrustProfileName,
    deadline: Instant,
) -> Result<Plan<'a>, LaunchFailure> {
    let entry = catalog.resolve(request.target.entry_id())?;
    let action = match &request.target {
        LaunchTarget::Entry { .. } => None,
        LaunchTarget::Action { action, .. } => Some(action.as_str()),
    };
    if let Some(action) = action
        && !exec::declares_action(&entry.desktop, action)
    {
        return Err(LaunchDenial::ActionNotFound {
            action: own_text(action).map_err(storage)?,
        }
        .into());
    }
    let desktop_file = entry
        .desktop
        .path
        .to_str()
        .ok_or(LaunchDenial::ExecInvalid {
            reason: sesame_types::v1::ExecError::PathEncoding,
            terminal: None,
        })?;
    tracing::info!(has_action = action.is_some(), "entry resolved");
    let profile: &str = profile.as_ref();
    let composition = {
        let config = launcher
            .config_state
            .snapshot()
            .map_err(|_| LaunchFault::Configuration)?;
        compose(&config.config, &request.tags, profile)?
    };
    validate_cwd(composition.cwd.as_deref())?;
    let desktop_dir = composition
        .cwd
        .is_none()
        .then(|| entry.working_dir())
        .flatten();
    let inherited_path = match composition.env.get("PATH") {
        Some(_) => None,
        None => launcher.search_path().await?,
    };
    let plan = Plan {
        entry,
        desktop_file,
        action,
        profile,
        composition,
        desktop_dir,
        inherited_path,
        deadline,
    };
    entry.launchable(&launcher.layout.current_desktops(), plan.search_path())?;
    Ok(plan)
}

/// The D-Bus activation that carries out `request`, and the bus it is
/// made on; `None` when the launch runs a command line (step 3).
fn activation_of<'a>(
    launcher: &'a Launcher,
    request: &'a LaunchExecuteRequest,
    plan: &Plan<'a>,
) -> Option<(&'a Session, Activation<'a>)> {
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
    session: &Session,
    activation: Activation<'_>,
    request: &LaunchExecuteRequest,
    plan: &Plan<'_>,
) -> Result<Option<LaunchOutcome>, LaunchFailure> {
    let entry = plan.entry;
    let bus_name = own_text(entry.id()).map_err(storage)?;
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
            Ok(Some(LaunchOutcome::Activated { bus_name }))
        }
        Ok(Err(ActivationError::NotStarted(cause))) => {
            tracing::warn!(
                errno = PrivateCause::errno(&cause),
                "D-Bus activation started nothing"
            );
            if entry.desktop.exec().is_some() {
                Ok(None)
            } else {
                Err(LaunchFault::Activation.into())
            }
        }
        Ok(Err(ActivationError::Unknown(cause))) => {
            tracing::warn!(
                errno = PrivateCause::errno(&cause),
                "D-Bus activation unconfirmed"
            );
            Err(LaunchFailure::Unconfirmed(LaunchUnconfirmed::Activation))
        }
        Err(_) => Err(LaunchFailure::Unconfirmed(
            LaunchUnconfirmed::ActivationTimeout,
        )),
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
) -> Result<Commands, LaunchFailure> {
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
            search_path: plan.search_path(),
        })?
    } else {
        Vec::new()
    };
    if let Some(devshell) = &plan.composition.devshell {
        devshell_prefix(&mut wrapper, devshell)?;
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
    request: &LaunchExecuteRequest,
    plan: &Plan<'_>,
    commands: Commands,
) -> Result<LaunchOutcome, LaunchFailure> {
    let entry = plan.entry;
    // Nothing has started yet: past the deadline here is a failure.
    let starter = tokio::time::timeout_at(plan.deadline, launcher.starter())
        .await
        .map_err(|_| LaunchFault::Deadline)??;
    let gpu_env = non_default_gpu(launcher, entry).await;
    let variables = environment::project(
        environment::Launch {
            activation_token: request.activation_token.as_deref(),
            desktop_file: plan.desktop_file,
            gpu: &gpu_env,
            profile_env: &plan.composition.env,
            sesame_profile: plan.profile,
            sesame_app_id: entry.id(),
            sesame_socket: &launcher.bus_socket,
        },
        commands.in_terminal,
    )
    .map_err(storage)?;
    let mut processes = Vec::new();
    processes
        .try_reserve_exact(commands.invocations.len())
        .map_err(storage)?;
    for invocation in commands.invocations {
        let outcome = starter
            .start(
                &spawn::Start {
                    entry_id: entry.id(),
                    description: entry.name(),
                    desktop_file: plan.desktop_file,
                    argv: &invocation.argv,
                    set: &variables.application,
                    working_dir: plan.composition.cwd.as_deref().or(plan.desktop_dir),
                    wrapper: (!commands.wrapper.is_empty()).then_some(spawn::Wrapper {
                        prefix: &commands.wrapper,
                        set: &variables.wrapper,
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
                    wrapped = !commands.wrapper.is_empty(),
                    files = invocation.uris.len(),
                    tag_count = request.tags.len(),
                    secret_count = plan.composition.secrets.iter().len(),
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
            Err(failure) if processes.is_empty() => return Err(failure),
            Err(failure) => {
                tracing::error!(
                    entry = entry.id(),
                    started = processes.len(),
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
        sesame_platform_linux_bus::v1::switcheroo::gpus(system),
    )
    .await
    {
        Ok(Ok(gpus)) => gpu::non_default_environment(&gpus),
        Ok(Err(e)) => {
            tracing::debug!(
                errno = PrivateCause::errno(&e),
                "switcheroo-control unavailable: the default GPU"
            );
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
fn secret_env_var(name: &str) -> Result<String, LaunchFailure> {
    let variable = sesame_types::v1::secret_env::env_var_name(name, None).map_err(storage)?;
    if sesame_types::v1::secret_env::is_protected_env_var(&variable) {
        return Err(LaunchDenial::ProtectedVariable { variable }.into());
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
        assert_eq!(composition.env.get("EDITOR").unwrap().as_str(), "hx");
        assert_eq!(composition.env.get("PAGER").unwrap().as_str(), "less");
        let (name, owner) = composition.secrets.get("API_TOKEN").unwrap();
        assert_eq!(name, "api-token");
        assert_eq!(owner.as_ref(), "work");
        assert!(!composition.is_empty());
        assert!(compose(&config, &[], "default").ok().unwrap().is_empty());
    }

    #[test]
    fn unknown_profiles_and_launch_profiles_are_denied() {
        let config = config(&[("default", "base", launch_profile(&[], &[]))]);
        assert_eq!(
            compose(&config, &["Bad Name:x".into()], "default").err(),
            Some(LaunchFailure::Failed(LaunchFault::Configuration))
        );
        let denial = |tag: &str| match compose(&config, &[tag.to_owned()], "default") {
            Err(LaunchFailure::Denied(denial)) => denial,
            Err(other) => panic!("expected a denial, got {other}"),
            Ok(_) => panic!("expected a denial for {tag}"),
        };
        assert_eq!(
            denial("absent:base"),
            LaunchDenial::ProfileNotFound {
                profile: TrustProfileName::try_from("absent").unwrap()
            }
        );
        assert_eq!(
            denial("missing"),
            LaunchDenial::LaunchProfileNotFound {
                profile: TrustProfileName::try_from("default").unwrap(),
                launch_profile: "missing".into(),
            }
        );
    }

    #[test]
    fn a_devshell_is_a_command_line_the_command_runs_after() {
        let mut wrapper = vec!["term".into(), "-e".into()];
        devshell_prefix(&mut wrapper, "/p#rust").unwrap();
        assert_eq!(wrapper, ["term", "-e", "nix", "develop", "/p#rust", "-c"]);
    }

    #[test]
    fn secret_answers_require_the_requested_key_and_empty_denials() {
        let answer = |key: &str, denial| Reply::SecretGet {
            key: key.into(),
            value: sesame_types::v1::SensitiveBytes::empty(),
            denial,
        };
        for reply in [
            answer("other", None),
            answer("private", Some(SecretDenialReason::Locked)),
            Reply::WmActivateOverlay,
        ] {
            assert_eq!(
                secret_answer(&reply, "private").err(),
                Some(LaunchFault::SecretRead)
            );
        }
        assert!(matches!(
            secret_answer(&answer("", Some(SecretDenialReason::Locked)), "private"),
            Ok(SecretAnswer::Denied(SecretDenialReason::Locked))
        ));
        assert!(matches!(
            secret_answer(&answer("private", None), "private"),
            Ok(SecretAnswer::Value(_))
        ));
        let reply = Reply::SecretGet {
            key: "private".into(),
            value: sesame_types::v1::SensitiveBytes::try_from_slice(b"hidden\xff").unwrap(),
            denial: None,
        };
        assert_eq!(
            secret_answer(&reply, "private").err(),
            Some(LaunchFault::SecretEncoding)
        );
        assert_eq!(
            secret_answer(&reply, "other").err(),
            Some(LaunchFault::SecretRead)
        );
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
        for (name, variable) in [
            ("ld-preload", "LD_PRELOAD"),
            ("sesame-socket", "SESAME_SOCKET"),
            ("path", "PATH"),
            ("xdg-activation-token", "XDG_ACTIVATION_TOKEN"),
            ("desktop.startup.id", "DESKTOP_STARTUP_ID"),
        ] {
            let config = config(&[("default", "base", launch_profile(&[], &[name]))]);
            assert_eq!(
                compose(&config, &["base".into()], "default").err(),
                Some(LaunchFailure::Denied(LaunchDenial::ProtectedVariable {
                    variable: variable.into(),
                }))
            );
        }
    }

    #[test]
    fn tags_split_into_profile_and_launch_profile() {
        assert_eq!(parse_tag("dev-rust", "default"), ("default", "dev-rust"));
        assert_eq!(parse_tag("work:corp", "default"), ("work", "corp"));
    }
}
