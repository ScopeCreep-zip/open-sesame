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
    let (status, value, description) = match sesame_memory::v1::ProtectedAlloc::new(1) {
        Ok(alloc) if alloc.is_secret_mem() => (
            Status::Pass,
            "memfd_secret".to_owned(),
            "pages removed from the kernel direct map",
        ),
        Ok(_) => (
            Status::Fail,
            "mmap fallback".to_owned(),
            "secret pages visible in the kernel direct map; CONFIG_SECRETMEM may be disabled",
        ),
        Err(e) => (
            Status::Fail,
            format!("allocation failed: {e}"),
            "secure memory probe failed; check RLIMIT_MEMLOCK",
        ),
    };
    Check::new("mem.backend", CATEGORY, status, value, description)
}

/// The value of option `key` in kernel build configuration `config`:
/// `Some("y")` for `KEY=y`, `None` when it is unset (`# KEY is not set`
/// or absent).
fn kernel_option<'c>(config: &'c str, key: &str) -> Option<&'c str> {
    config.lines().find_map(|line| {
        line.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
    })
}

/// The running kernel's build configuration: `/proc/config.gz`
/// (`CONFIG_IKCONFIG_PROC`), else the distribution's
/// `/boot/config-<release>`; `None` when neither exists.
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
    let description = "kernel CONFIG_SECRETMEM enables the memfd_secret syscall";
    let Some(config) = kernel_config(layout)? else {
        return Ok(Check::new(
            "mem.config_secretmem",
            CATEGORY,
            Status::Warn,
            "kernel configuration unavailable",
            "neither config.gz in the process filesystem nor the boot configuration exists; mem.backend reports the effective backend",
        ));
    };
    Ok(match kernel_option(&config, "CONFIG_SECRETMEM") {
        Some("y") => Check::new(
            "mem.config_secretmem",
            CATEGORY,
            Status::Pass,
            "y",
            description,
        ),
        Some(other) => Check::new(
            "mem.config_secretmem",
            CATEGORY,
            Status::Fail,
            other,
            description,
        ),
        None => Check::new(
            "mem.config_secretmem",
            CATEGORY,
            Status::Fail,
            "not set",
            description,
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
            dumping.push(format!("{name} (soft {soft}, hard {hard})"));
        }
    }
    Ok(if dumping.is_empty() {
        Check::new(
            "mem.core_limit",
            CATEGORY,
            Status::Pass,
            "0 (disabled)",
            "LimitCORE=0 prevents secret material in core dumps",
        )
    } else {
        Check::new(
            "mem.core_limit",
            CATEGORY,
            Status::Fail,
            format!("core dumps possible: {}", dumping.join(", ")),
            "set LimitCORE=0 in the daemon units",
        )
    })
}

/// The size of a key, the secure allocation the daemons make most.
const KEY_BYTES: usize = 32;

/// Each running daemon's soft locked-memory limit against what the
/// configuration states (`[global.memory]`), read from the process
/// filesystem. Linux 7.2 shows a daemon's secret pages in no process's
/// status, so the limit is what is read from outside.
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
    let origin = sesame_config::v1::FloorOrigins::describe(&config.floors.memory_require_locked);
    Ok(lock_limit(config.global.memory, &origin, &held))
}

/// The verdict on the soft locked-memory limits `held`, each daemon's
/// (`None` is unlimited), under `memory`: a failure where one is below the
/// floor, whose layers `floor_origin` names; a warning where one is below
/// what the daemons ask for; a pass otherwise. A daemon below either is
/// named with its limit and the key-sized secure allocations it has room
/// for.
fn lock_limit(
    memory: sesame_config::v1::MemoryConfig,
    floor_origin: &str,
    held: &[(&'static str, Option<u64>)],
) -> Check {
    let (asked, floor) = (memory.asked().bytes(), memory.require_locked.bytes());
    let each = u64::try_from(sesame_memory::v1::locked_cost(KEY_BYTES)).ok();
    let named = |least: u64| {
        held.iter()
            .filter_map(|&(name, soft)| Some((name, soft.filter(|soft| *soft < least)?)))
            .map(|(name, soft)| {
                let room = each.and_then(|each| soft.checked_div(each)).map_or_else(
                    || "an unknown number of".to_owned(),
                    |allocations| allocations.to_string(),
                );
                format!("{name} {soft} bytes (room for {room} key-sized secure allocations)")
            })
            .collect::<Vec<_>>()
    };
    let remedy = "a process raises its soft limit no further than its hard limit, which for a \
                  user unit is its user manager's own: raise LimitMEMLOCK= of the system's \
                  user@.service (systemd's DefaultLimitMEMLOCK is 8M)";
    let below_floor = named(floor);
    if !below_floor.is_empty() {
        return Check::new(
            "mem.lock_limit",
            CATEGORY,
            Status::Fail,
            format!(
                "below the floor of {floor} bytes ({floor_origin}): {}",
                below_floor.join(", ")
            ),
            format!("a daemon below [global.memory] require_locked refuses to start; {remedy}"),
        );
    }
    let below_asked = named(asked);
    if !below_asked.is_empty() {
        return Check::new(
            "mem.lock_limit",
            CATEGORY,
            Status::Warn,
            format!(
                "below the {asked} bytes asked for: {}",
                below_asked.join(", ")
            ),
            format!(
                "a secure allocation beyond a daemon's limit is refused, and the request that \
                 needed it fails; {remedy}"
            ),
        );
    }
    Check::new(
        "mem.lock_limit",
        CATEGORY,
        Status::Pass,
        format!("at least {asked} bytes"),
        "each daemon holds the locked memory [global.memory] asks for",
    )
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
        Check::new("mem.swap_usage", CATEGORY, Status::Pass, "0 kB", "")
    } else {
        Check::new(
            "mem.swap_usage",
            CATEGORY,
            Status::Warn,
            format!("{total} kB ({})", swapped.join(", ")),
            "daemon pages in swap; secret material may be on disk",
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
        assert!(
            below.value.contains("secrets 8388608 bytes"),
            "{}",
            below.value
        );
        assert!(!below.value.contains("profile"), "{}", below.value);
        assert!(!below.value.contains("launcher"), "{}", below.value);

        // The configuration's floor makes the same limit a failure that
        // names the layer that set it.
        let user = layout.config_file().unwrap();
        std::fs::create_dir_all(user.parent().unwrap()).unwrap();
        std::fs::write(&user, "[global.memory]\nrequire_locked = \"32M\"\n").unwrap();
        let refused = lock_limit_check(&layout, &[("secrets", 41), ("profile", 42)]).unwrap();
        assert_eq!(refused.status, Status::Fail, "{}", refused.value);
        assert!(
            refused.value.contains("33554432") && refused.value.contains("config.toml"),
            "{}",
            refused.value
        );
        assert!(
            refused.value.contains("secrets 8388608 bytes"),
            "{}",
            refused.value
        );
    }

    /// A daemon below the floor fails, one below what is asked for warns,
    /// and one with no limit is below neither; each named has its room in
    /// key-sized allocations.
    #[test]
    fn limits_are_judged_against_the_floor_and_then_against_what_is_asked() {
        use sesame_config::v1::{ByteSize, MemoryConfig};
        const MIB: u64 = 1 << 20;
        let memory = |locked: u64, floor: u64| MemoryConfig {
            locked: ByteSize::from_bytes(locked * MIB),
            require_locked: ByteSize::from_bytes(floor * MIB),
        };
        let held = [
            ("secrets", Some(8 * MIB)),
            ("profile", Some(64 * MIB)),
            ("launcher", None),
        ];
        let each = u64::try_from(sesame_memory::v1::locked_cost(KEY_BYTES)).unwrap();

        let warned = lock_limit(memory(64, 0), "the default", &held);
        assert_eq!(warned.status, Status::Warn);
        let room = format!("room for {} key-sized", 8 * MIB / each);
        assert!(warned.value.contains(&room), "{}", warned.value);

        let failed = lock_limit(memory(64, 16), "set by /etc/pds/policy.toml", &held);
        assert_eq!(failed.status, Status::Fail);
        assert!(
            failed.value.contains("set by /etc/pds/policy.toml"),
            "{}",
            failed.value
        );
        assert!(!failed.value.contains("profile"), "{}", failed.value);

        assert_eq!(lock_limit(memory(8, 8), "x", &held).status, Status::Pass);
        // A floor above what is asked for is what the daemons ask for.
        assert_eq!(lock_limit(memory(8, 64), "x", &held).status, Status::Fail);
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
        assert_eq!((check.status, check.value.as_str()), (Status::Pass, "y"));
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
            (Status::Fail, "not set")
        );
        std::fs::remove_file(&path).unwrap();
        assert_eq!(secretmem_check(&layout).unwrap().status, Status::Warn);
    }
}
