//! Memory protection checks — `memfd_secret`, kernel support, core limits,
//! swap exposure.

use std::io::Read;

use anyhow::Context;
use sesame_layout::v1::Layout;

use super::probe;
use super::{Check, Status};

const CATEGORY: &str = "memory";

/// A check over the running daemons.
type DaemonCheck = fn(&Layout, &[(&'static str, u32)]) -> anyhow::Result<Check>;

/// Check `id` over the running daemons, or the check reporting why none
/// can be inspected.
fn over_daemons(layout: &Layout, id: &str, check: DaemonCheck) -> Check {
    match probe::inspectable_daemons(id, CATEGORY) {
        Err(check) => check,
        Ok(pids) => check(layout, &pids).unwrap_or_else(|e| Check::probe_failed(id, CATEGORY, &e)),
    }
}

pub fn checks(layout: &Layout) -> Vec<Check> {
    vec![
        backend_check(),
        secretmem_check(layout)
            .unwrap_or_else(|e| Check::probe_failed("mem.config_secretmem", CATEGORY, &e)),
        over_daemons(layout, "mem.core_limit", core_limit_check),
        over_daemons(layout, "mem.lock_limit", lock_limit_check),
        over_daemons(layout, "mem.swap_usage", swap_check),
    ]
}

/// Whether this process obtains `memfd_secret` pages.
fn backend_check() -> Check {
    const ENFORCES: &str = "When on: the kernel keeps secret pages out of its direct map.";
    let (status, value, description) = match sesame_memory::v1::ProtectedAlloc::new(1) {
        Ok(alloc) if alloc.is_secret_mem() => {
            (Status::Pass, "backend=memfd_secret", ENFORCES.to_owned())
        }
        Ok(_) => (
            Status::Fail,
            "backend=mmap",
            format!(
                "memfd_secret is off. Requires a kernel built with CONFIG_SECRETMEM=y. \
                 {ENFORCES} mem.config_secretmem states the kernel's setting."
            ),
        ),
        Err(e) => (
            Status::Fail,
            "backend=none",
            format!(
                "Secure allocation failed: {e}. mem.lock_limit states each daemon's \
                 locked-memory limit."
            ),
        ),
    };
    Check::new("mem.backend", CATEGORY, status, value, description)
}

/// The value of option `key` in kernel build configuration `config`:
/// `Some("y")` for `KEY=y`. `None` when it is unset: the line reads
/// `# KEY is not set`, or there is none.
fn kernel_option<'c>(config: &'c str, key: &str) -> Option<&'c str> {
    config.lines().find_map(|line| {
        line.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
    })
}

/// The running kernel's build configuration: `/proc/config.gz`, which a
/// kernel built with `CONFIG_IKCONFIG_PROC` has, else the distribution's
/// `/boot/config-<release>`. `None` when neither exists.
fn kernel_config(layout: &Layout) -> anyhow::Result<Option<String>> {
    if let Some(compressed) = probe::proc_bytes(layout, "config.gz")? {
        let mut config = String::new();
        flate2::read::GzDecoder::new(compressed.as_slice())
            .read_to_string(&mut config)
            .context("failed to decompress config.gz in the process filesystem")?;
        return Ok(Some(config));
    }
    let release = super::platform::kernel_release()?;
    let Some(path) = layout.kernel_config_file(&release) else {
        return Ok(None);
    };
    probe::read_optional(&path)?
        .map(|bytes| {
            String::from_utf8(bytes).with_context(|| format!("{} is not UTF-8", path.display()))
        })
        .transpose()
}

fn secretmem_check(layout: &Layout) -> anyhow::Result<Check> {
    const ID: &str = "mem.config_secretmem";
    const ENFORCES: &str = "When on: the kernel provides memfd_secret(2), which keeps secret \
                            pages out of its direct map.";
    const ACTION: &str = "Run a kernel built with CONFIG_SECRETMEM=y.";
    let Some(config) = kernel_config(layout)? else {
        return Ok(Check::new(
            ID,
            CATEGORY,
            Status::Warn,
            "CONFIG_SECRETMEM=unread",
            "The kernel configuration is unread: /proc/config.gz and the boot configuration \
             are absent. mem.backend states the backend in use.",
        ));
    };
    Ok(match kernel_option(&config, "CONFIG_SECRETMEM") {
        Some("y") => Check::new(ID, CATEGORY, Status::Pass, "CONFIG_SECRETMEM=y", ENFORCES),
        Some(other) => Check::new(
            ID,
            CATEGORY,
            Status::Fail,
            format!("CONFIG_SECRETMEM={other}"),
            format!("{ENFORCES} {ACTION}"),
        ),
        None => Check::new(
            ID,
            CATEGORY,
            Status::Fail,
            "CONFIG_SECRETMEM=unset",
            format!("{ENFORCES} {ACTION}"),
        ),
    })
}

/// The soft and hard values of limit `name` in a `/proc/<pid>/limits`
/// table, proc(5); `None` when the table has no such limit.
fn limit_values<'t>(table: &'t str, name: &str) -> Option<(&'t str, &'t str)> {
    table.lines().find_map(|line| {
        let mut values = line.strip_prefix(name)?.split_whitespace();
        Some((values.next()?, values.next()?))
    })
}

fn core_limit_check(layout: &Layout, pids: &[(&'static str, u32)]) -> anyhow::Result<Check> {
    let mut dumping = Vec::new();
    for &(name, pid) in pids {
        let Some(table) = probe::proc_file(layout, &format!("{pid}/limits"))? else {
            continue;
        };
        let (soft, hard) = limit_values(&table, "Max core file size")
            .ok_or_else(|| anyhow::anyhow!("process {pid} limits have no core file size"))?;
        if soft != "0" {
            dumping.push(format!("{name}:{soft}/{hard}"));
        }
    }
    // The value is `core=0 off=<daemon>:<soft>/<hard>,...`.
    let enforces = "When on: a core file size of 0 keeps the daemons' memory out of core dumps.";
    Ok(if dumping.is_empty() {
        Check::new(
            "mem.core_limit",
            CATEGORY,
            Status::Pass,
            "core=0 off=none",
            enforces,
        )
    } else {
        Check::new(
            "mem.core_limit",
            CATEGORY,
            Status::Fail,
            format!("core=0 off={}", dumping.join(",")),
            format!("{enforces} Set LimitCORE=0 in the daemon's unit."),
        )
    })
}

/// The size of a key, the secure allocation the daemons make most.
const KEY_BYTES: usize = 32;

/// Each running daemon's soft locked-memory limit against what
/// `[global.memory]` states, read from the process filesystem. Linux 7.2
/// shows a daemon's secret pages in no process's status, so the limit is
/// what is read from outside.
fn lock_limit_check(layout: &Layout, pids: &[(&'static str, u32)]) -> anyhow::Result<Check> {
    let config = sesame_config::v1::load_config(layout)
        .context("the configuration that states the locked memory is not loaded")?;
    let mut held = Vec::new();
    for &(name, pid) in pids {
        let Some(table) = probe::proc_file(layout, &format!("{pid}/limits"))? else {
            continue;
        };
        let (soft, _hard) = limit_values(&table, "Max locked memory")
            .ok_or_else(|| anyhow::anyhow!("process {pid} limits have no locked memory"))?;
        let soft = match soft {
            "unlimited" => None,
            bytes => Some(
                bytes
                    .parse::<u64>()
                    .with_context(|| format!("process {pid} locked memory limit '{bytes}'"))?,
            ),
        };
        held.push((name, soft));
    }
    Ok(lock_limit(&config.global.memory, &held))
}

/// The verdict on the soft locked-memory limits `held`, one for each
/// daemon, under `memory`. A limit of `None` is unlimited.
///
/// The value is `key=value` fields: `locked`, what the daemons ask for,
/// `floor`, and `below`, each daemon under the lesser bound it misses with
/// the bytes it holds. A daemon below the floor fails with the line
/// `Minimum::unmet` returns. One below what the daemons ask for warns. The
/// description states the key-sized secure allocations each has room for.
fn lock_limit(
    memory: &sesame_config::v1::MemoryConfig,
    held: &[(&'static str, Option<u64>)],
) -> Check {
    use sesame_types::v1::Level;
    const ID: &str = "mem.lock_limit";
    let floor = &memory.require_locked;
    let asked = memory.asked();
    let each = u64::try_from(sesame_memory::v1::locked_cost(KEY_BYTES)).ok();
    let under = |least: u64| -> Vec<(&'static str, u64)> {
        held.iter()
            .filter_map(|&(name, soft)| Some((name, soft.filter(|soft| *soft < least)?)))
            .collect()
    };
    let fields = |below: &[(&'static str, u64)]| {
        let below = below
            .iter()
            .map(|(name, soft)| format!("{name}:{soft}"))
            .collect::<Vec<_>>();
        format!(
            "locked={asked} floor={} below={}",
            floor.level(),
            if below.is_empty() {
                "none".to_owned()
            } else {
                below.join(",")
            }
        )
    };
    let room = |below: &[(&'static str, u64)]| {
        below
            .iter()
            .map(
                |(name, soft)| match each.and_then(|each| soft.checked_div(each)) {
                    Some(allocations) => format!(
                        "{name} holds {soft} bytes, room for {allocations} key-sized secure \
                     allocations."
                    ),
                    None => format!("{name} holds {soft} bytes."),
                },
            )
            .collect::<Vec<_>>()
            .join(" ")
    };
    let below_floor = under(floor.level().bytes());
    if !below_floor.is_empty() {
        return Check::new(
            ID,
            CATEGORY,
            Status::Fail,
            fields(&below_floor),
            floor.unmet(&room(&below_floor)),
        );
    }
    let below_asked = under(asked.bytes());
    if !below_asked.is_empty() {
        return Check::new(
            ID,
            CATEGORY,
            Status::Warn,
            fields(&below_asked),
            format!(
                "Daemons ask for {asked}. {} {}",
                room(&below_asked),
                asked.remedy()
            ),
        );
    }
    Check::new(ID, CATEGORY, Status::Pass, fields(&[]), "")
}

fn swap_check(layout: &Layout, pids: &[(&'static str, u32)]) -> anyhow::Result<Check> {
    let mut swapped = Vec::new();
    let mut total = 0;
    for &(name, pid) in pids {
        let Some(swap) = probe::process_status_field(layout, pid, "VmSwap")? else {
            continue;
        };
        let kib = probe::kib(&swap)?;
        if kib > 0 {
            swapped.push(name);
            total += kib;
        }
    }
    Ok(if swapped.is_empty() {
        Check::new(
            "mem.swap_usage",
            CATEGORY,
            Status::Pass,
            "swap=0kB daemons=none",
            "",
        )
    } else {
        Check::new(
            "mem.swap_usage",
            CATEGORY,
            Status::Warn,
            format!("swap={total}kB daemons={}", swapped.join(",")),
            "Pages of these daemons are in swap. Use encrypted swap, or run `swapoff -a`.",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_options_match_whole_keys() {
        let config = "CONFIG_SECRETMEM_X=y\n# CONFIG_FOO is not set\nCONFIG_SECRETMEM=y\n";
        assert_eq!(kernel_option(config, "CONFIG_SECRETMEM"), Some("y"));
        assert_eq!(kernel_option(config, "CONFIG_FOO"), None);
        assert_eq!(
            kernel_option("# CONFIG_SECRETMEM is not set\n", "CONFIG_SECRETMEM"),
            None
        );
    }

    #[test]
    fn core_limits_read_soft_and_hard_columns() {
        let table = "Limit                     Soft Limit           Hard Limit           Units     \n\
                     Max cpu time              unlimited            unlimited            seconds   \n\
                     Max core file size        1024000              unlimited            bytes     \n";
        assert_eq!(
            limit_values(table, "Max core file size"),
            Some(("1024000", "unlimited"))
        );
        assert_eq!(limit_values(table, "Max open files"), None);
    }

    /// A daemon whose soft limit is below its unit's is named with the
    /// limit it holds; one at the unit's limit, or unlimited, is not.
    #[test]
    fn a_daemon_below_its_units_locked_memory_limit_is_named_with_what_it_holds() {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        let limits = |pid: u32, soft: &str| {
            let dir = layout.proc_root().unwrap().join(pid.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            let table = format!(
                "Limit                     Soft Limit           Hard Limit           Units     \n\
                 Max locked memory         {soft}              {soft}              bytes     \n"
            );
            std::fs::write(dir.join("limits"), table).unwrap();
        };
        limits(41, "8388608");
        limits(42, "67108864");
        limits(43, "unlimited");

        let held = lock_limit_check(&layout, &[("profile", 42), ("launcher", 43)]).unwrap();
        assert_eq!(held.status, Status::Pass, "{}", held.value);

        let below = lock_limit_check(
            &layout,
            &[("secrets", 41), ("profile", 42), ("launcher", 43)],
        )
        .unwrap();
        assert_eq!(below.status, Status::Warn);
        assert_eq!(below.value, "locked=64M floor=0 below=secrets:8388608");

        // The configuration's floor makes the same limit a failure that
        // names the layer that set it.
        let user = layout.config_file().unwrap();
        std::fs::create_dir_all(user.parent().unwrap()).unwrap();
        std::fs::write(&user, "[global.memory]\nrequire_locked = \"32M\"\n").unwrap();
        let refused = lock_limit_check(&layout, &[("secrets", 41), ("profile", 42)]).unwrap();
        assert_eq!(refused.status, Status::Fail, "{}", refused.value);
        assert_eq!(refused.value, "locked=64M floor=32M below=secrets:8388608");
        assert!(
            refused.description.starts_with(&format!(
                "Policy [global.memory] require_locked is 32M. Source: {}. secrets holds \
                 8388608 bytes",
                user.display()
            )),
            "{}",
            refused.description
        );
    }

    /// A daemon below the floor fails with the floor's own line, one below
    /// what is asked for warns, and one with no limit is below neither.
    /// Each daemon named is stated with its room in key-sized allocations.
    #[test]
    fn limits_are_judged_against_the_floor_and_then_against_what_is_asked() {
        use sesame_config::v1::{ByteSize, MemoryConfig};
        const MIB: u64 = 1 << 20;
        let memory = |locked: u64, floor: u64| MemoryConfig {
            locked: ByteSize::from_bytes(locked * MIB),
            require_locked: ByteSize::from_bytes(floor * MIB).into(),
        };
        let held = [
            ("secrets", Some(8 * MIB)),
            ("profile", Some(64 * MIB)),
            ("launcher", None),
        ];
        let each = u64::try_from(sesame_memory::v1::locked_cost(KEY_BYTES)).unwrap();
        let room = format!(
            "secrets holds 8388608 bytes, room for {} key-sized secure allocations.",
            8 * MIB / each
        );

        let warned = lock_limit(&memory(64, 0), &held);
        assert_eq!(warned.status, Status::Warn);
        assert_eq!(warned.value, "locked=64M floor=0 below=secrets:8388608");
        assert_eq!(
            warned.description,
            format!(
                "Daemons ask for 64M. {room} Set LimitMEMLOCK=64M or more in the system's \
                 user@.service."
            )
        );

        let failed = lock_limit(&memory(64, 16), &held);
        assert_eq!(failed.status, Status::Fail);
        assert_eq!(failed.value, "locked=64M floor=16M below=secrets:8388608");
        assert_eq!(
            failed.description,
            format!(
                "Policy [global.memory] require_locked is 16M. Source: default. {room} Set \
                 LimitMEMLOCK=16M or more in the system's user@.service."
            )
        );

        let met = lock_limit(&memory(8, 8), &held);
        assert_eq!(
            (met.status, met.value.as_str(), met.description.as_str()),
            (Status::Pass, "locked=8M floor=8M below=none", "")
        );
        // A floor above what is asked for is what the daemons ask for.
        assert_eq!(lock_limit(&memory(8, 64), &held).status, Status::Fail);
    }

    /// The locked memory the daemons ask for by default is the limit
    /// their units state.
    #[test]
    fn the_locked_memory_asked_for_by_default_is_the_one_the_units_state() {
        let units = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contrib/systemd");
        let mut stated = Vec::new();
        let mut services = 0;
        for entry in std::fs::read_dir(&units).unwrap() {
            let path = entry.unwrap().path();
            if path
                .extension()
                .is_some_and(|extension| extension == "service")
            {
                services += 1;
                let unit = std::fs::read_to_string(&path).unwrap();
                stated.extend(
                    unit.lines()
                        .filter_map(|line| line.strip_prefix("LimitMEMLOCK="))
                        .map(str::to_owned),
                );
            }
        }
        assert_eq!(
            stated.len(),
            sesame_types::v1::Daemon::ALL.len(),
            "every daemon's unit states the limit once"
        );
        assert_eq!(stated.len(), services, "{}", units.display());
        let default = sesame_config::v1::MemoryConfig::DEFAULT_LOCKED.to_string();
        for limit in stated {
            assert_eq!(limit, default);
        }
    }

    #[test]
    fn gzip_kernel_config_is_read_from_the_process_filesystem() {
        use std::io::Write;
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        let proc_root = layout.proc_root().unwrap();
        std::fs::create_dir_all(proc_root).unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"CONFIG_SECRETMEM=y\n").unwrap();
        std::fs::write(proc_root.join("config.gz"), gz.finish().unwrap()).unwrap();
        let check = secretmem_check(&layout).unwrap();
        assert_eq!(
            (check.status, check.value.as_str()),
            (Status::Pass, "CONFIG_SECRETMEM=y")
        );
    }

    #[test]
    fn boot_kernel_config_is_read_when_config_gz_is_absent() {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        let path = layout
            .kernel_config_file(&super::super::platform::kernel_release().unwrap())
            .unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "# CONFIG_SECRETMEM is not set\n").unwrap();
        let check = secretmem_check(&layout).unwrap();
        assert_eq!(
            (check.status, check.value.as_str()),
            (Status::Fail, "CONFIG_SECRETMEM=unset")
        );
        std::fs::remove_file(&path).unwrap();
        assert_eq!(secretmem_check(&layout).unwrap().status, Status::Warn);
    }
}
