//! switcheroo-control (`net.hadess.SwitcherooControl` on the system bus):
//! the machine's GPUs and the environment that selects each.

use std::collections::HashMap;
use zbus::OwnedVariant;

/// A system bus connection used only for GPU selection.
pub struct Provider(zbus::Connection);

impl Provider {
    /// # Errors
    /// The system bus socket or handshake is unavailable.
    pub async fn connect(path: &std::path::Path) -> sesame_types::v1::Result<Self> {
        super::dbus::connect_system_bus(path).await.map(Self)
    }
}

#[zbus::proxy(
    interface = "net.hadess.SwitcherooControl",
    default_service = "net.hadess.SwitcherooControl",
    default_path = "/net/hadess/SwitcherooControl"
)]
trait SwitcherooControl {
    #[zbus(property, name = "HasDualGpu")]
    fn has_dual_gpu(&self) -> zbus::Result<bool>;

    #[zbus(property, name = "GPUs")]
    fn gpus(&self) -> zbus::Result<Vec<HashMap<String, OwnedVariant>>>;
}

/// One GPU as switcheroo-control describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gpu {
    pub name: String,
    /// The variables that select it, by name.
    pub environment: Vec<(String, String)>,
    /// The GPU applications use unless told otherwise.
    pub default: bool,
    /// A discrete (not integrated) GPU.
    pub discrete: bool,
}

/// The GPUs switcheroo-control reports on `system`; none when the machine
/// has a single GPU.
///
/// # Errors
///
/// The D-Bus error: switcheroo-control is not running, or its `GPUs` are
/// not dictionaries of the documented types.
pub async fn gpus(system: &Provider) -> zbus::Result<Vec<Gpu>> {
    let proxy = SwitcherooControlProxy::new(&system.0).await?;
    if !proxy.has_dual_gpu().await? {
        return Ok(Vec::new());
    }
    proxy.gpus().await?.into_iter().map(gpu).collect()
}

fn gpu(mut properties: HashMap<String, OwnedVariant>) -> zbus::Result<Gpu> {
    let flag = |properties: &HashMap<String, OwnedVariant>, key: &str| {
        properties.get(key).map_or(Ok(false), bool::try_from)
    };
    let name = properties
        .get("Name")
        .map(<&str>::try_from)
        .transpose()?
        .unwrap_or_default()
        .to_owned();
    let default = flag(&properties, "Default")?;
    let discrete = flag(&properties, "Discrete")?;
    let pairs: Vec<String> = properties
        .remove("Environment")
        .map(Vec::<String>::try_from)
        .transpose()?
        .unwrap_or_default();
    Ok(Gpu {
        name,
        environment: pairs
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[name, value]| (name.clone(), value.clone()))
            .collect(),
        default,
        discrete,
    })
}
