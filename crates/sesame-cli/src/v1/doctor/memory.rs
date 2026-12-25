//! Memory protection checks: the secure allocation backend, the kernel's
//! `memfd_secret` support, and each running daemon's core file limit,
//! locked-memory limit and pages in swap.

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
fn over_daemons(
    layout: &Layout,
    expected: probe::Expected<'_>,
    id: &str,
    check: DaemonCheck,
) -> Check {
    match probe::inspectable_daemons(expected, id, CATEGORY) {
        Err(check) => check,
        Ok(pids) => check(layout, &pids).unwrap_or_else(|e| Check::probe_failed(id, CATEGORY, &e)),
    }
}

pub(super) fn checks(layout: &Layout, expected: probe::Expected<'_>) -> Vec<Check> {
    vec![
        backend_check(),
        secretmem_check(layout).unwrap_or_else(|e| Check::probe_failed(SECRETMEM_ID, CATEGORY, &e)),
        over_daemons(layout, expected, CORE_LIMIT_ID, core_limit_check),
        over_daemons(layout, expected, LOCK_LIMIT_ID, lock_limit_check),
        over_daemons(layout, expected, SWAP_ID, swap_check),
    ]
}

const BACKEND_ID: &str = "memory.backend";
const SECRETMEM_ID: &str = "memory.config_secretmem";
const CORE_LIMIT_ID: &str = "memory.core_limit";
const LOCK_LIMIT_ID: &str = "memory.lock_limit";
const SWAP_ID: &str = "memory.swap_usage";

/// Whether this process obtains `memfd_secret` pages.
fn backend_check() -> Check {
    const STATED: &str = "Control: the kernel keeps secret pages out of its direct map. \
                          Expected: backend=memfd_secret.";
    let (status, value, description) = match sesame_memory::v1::ProtectedAlloc::new(1) {
        Ok(alloc) if alloc.is_secret_mem() => {
            (Status::Pass, "backend=memfd_secret", STATED.to_owned())
        }
        Ok(_) => (
            Status::Fail,
            "backend=mmap",
            format!(
                "{STATED} Cause: memfd_secret(2) is unavailable. Remediation: Run a kernel \
                 built with CONFIG_SECRETMEM=y. See: {SECRETMEM_ID}."
            ),
        ),
        Err(e) => (
            Status::Fail,
            "backend=none",
            format!("{STATED} Cause: secure allocation failed: {e}. See: {LOCK_LIMIT_ID}."),
        ),
    };
    Check::new(BACKEND_ID, CATEGORY, status, value, description)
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
    const ID: &str = SECRETMEM_ID;
    const STATED: &str = "Control: the kernel provides memfd_secret(2), which keeps secret \
                          pages out of its direct map. Expected: CONFIG_SECRETMEM=y.";
    const REMEDIATION: &str = "Remediation: Run a kernel built with CONFIG_SECRETMEM=y.";
    let Some(config) = kernel_config(layout)? else {
        return Ok(Check::new(
            ID,
            CATEGORY,
            Status::Warn,
            "CONFIG_SECRETMEM=unread",
            format!(
                "{STATED} Cause: /proc/config.gz and the boot configuration are absent. See: \
                 {BACKEND_ID}."
            ),
        ));
    };
    Ok(match kernel_option(&config, "CONFIG_SECRETMEM") {
        Some("y") => Check::new(ID, CATEGORY, Status::Pass, "CONFIG_SECRETMEM=y", STATED),
        Some(other) => Check::new(
            ID,
            CATEGORY,
            Status::Fail,
            format!("CONFIG_SECRETMEM={other}"),
            format!("{STATED} {REMEDIATION}"),
        ),
        None => Check::new(
            ID,
            CATEGORY,
            Status::Fail,
            "CONFIG_SECRETMEM=unset",
            format!("{STATED} {REMEDIATION}"),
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
    const STATED: &str = "Control: a core file size limit of 0 keeps daemon memory out of core \
                          dumps. Expected: every running daemon at core-limit=0.";
    let mut dumping = Vec::new();
    let mut read = 0_usize;
    for &(name, pid) in pids {
        let Some(table) = probe::proc_file(layout, &format!("{pid}/limits"))? else {
            continue;
        };
        read += 1;
        let (soft, hard) = limit_values(&table, "Max core file size")
            .ok_or_else(|| anyhow::anyhow!("process {pid} limits have no core file size"))?;
        if soft != "0" {
            dumping.push(format!("{name}:{soft}/{hard}"));
        }
    }
    // The value is `core-limit=0 daemons=<at it>/<read>`, and
    // `exceeding=<daemon>:<soft>/<hard>,...` where a daemon exceeds it.
    Ok(if dumping.is_empty() {
        Check::new(
            CORE_LIMIT_ID,
            CATEGORY,
            Status::Pass,
            format!("core-limit=0 daemons={read}/{read}"),
            STATED,
        )
    } else {
        Check::new(
            CORE_LIMIT_ID,
            CATEGORY,
            Status::Fail,
            format!(
                "core-limit=0 daemons={}/{read} exceeding={}",
                read - dumping.len(),
                dumping.join(",")
            ),
            format!("{STATED} Remediation: Set LimitCORE=0 in the daemon's unit."),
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
/// The value is `key=value` fields: `asked`, the limit the daemons ask
/// for; `floor`, the configured floor, `unset` for none; `daemons`, how
/// many hold what is asked over how many were read; and, where a daemon is
/// below a bound, `below-floor` or `below-asked` with each such daemon and
/// the bytes it holds. A daemon below the floor fails with the line
/// `Minimum::unmet` returns. One below what the daemons ask for warns. The
/// description states the key-sized secure allocations each has room for.
fn lock_limit(
    memory: &sesame_config::v1::MemoryConfig,
    held: &[(&'static str, Option<u64>)],
) -> Check {
    use sesame_types::v1::Level;
    const ID: &str = LOCK_LIMIT_ID;
    const STATED: &str = "Control: locked memory keeps secrets out of swap. Expected: the soft \
                          locked-memory limit of every running daemon at or above asked. Warn: \
                          below asked. Fail: below the [global.memory] require_locked floor.";
    let floor = &memory.require_locked;
    let asked = memory.asked();
    let each = u64::try_from(sesame_memory::v1::locked_cost(KEY_BYTES)).ok();
    let under = |least: u64| -> Vec<(&'static str, u64)> {
        held.iter()
            .filter_map(|&(name, soft)| Some((name, soft.filter(|soft| *soft < least)?)))
            .collect()
    };
    let fields = |bound: &str, below: &[(&'static str, u64)]| {
        let floor = if floor.level().bytes() == 0 {
            "unset".to_owned()
        } else {
            floor.level().to_string()
        };
        let counted = format!(
            "asked={asked} floor={floor} daemons={}/{}",
            held.len() - under(asked.bytes()).len(),
            held.len()
        );
        if below.is_empty() {
            return counted;
        }
        let below = below
            .iter()
            .map(|(name, soft)| format!("{name}:{soft}"))
            .collect::<Vec<_>>();
        format!("{counted} below-{bound}={}", below.join(","))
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
            fields("floor", &below_floor),
            floor.unmet(&room(&below_floor)),
        );
    }
    let below_asked = under(asked.bytes());
    if !below_asked.is_empty() {
        return Check::new(
            ID,
            CATEGORY,
            Status::Warn,
            fields("asked", &below_asked),
            format!(
                "{STATED} Cause: {} Remediation: {}",
                room(&below_asked),
                asked.remedy()
            ),
        );
    }
    Check::new(ID, CATEGORY, Status::Pass, fields("asked", &[]), STATED)
}

fn swap_check(layout: &Layout, pids: &[(&'static str, u32)]) -> anyhow::Result<Check> {
    const STATED: &str = "Expected: swapped=0kB for every running daemon.";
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
        Check::new(SWAP_ID, CATEGORY, Status::Pass, "swapped=0kB", STATED)
    } else {
        Check::new(
            SWAP_ID,
            CATEGORY,
            Status::Warn,
            format!("swapped={total}kB daemons={}", swapped.join(",")),
            format!(
                "{STATED} Impact: daemon pages in swap persist on disk. Remediation: Use \
                 encrypted swap, or run `swapoff -a`."
            ),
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
        assert_eq!(
            below.value,
            "asked=64M floor=unset daemons=2/3 below-asked=secrets:8388608"
        );

        // The configuration's floor makes the same limit a failure that
        // names the layer that set it.
        let user = layout.config_file().unwrap();
        std::fs::create_dir_all(user.parent().unwrap()).unwrap();
        std::fs::write(&user, "[global.memory]\nrequire_locked = \"32M\"\n").unwrap();
        let refused = lock_limit_check(&layout, &[("secrets", 41), ("profile", 42)]).unwrap();
        assert_eq!(refused.status, Status::Fail, "{}", refused.value);
        assert_eq!(
            refused.value,
            "asked=64M floor=32M daemons=1/2 below-floor=secrets:8388608"
        );
        assert!(
            refused.description.starts_with(&format!(
                "Policy: [global.memory] require_locked=32M. Source: {}. Cause: secrets holds \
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
        assert_eq!(
            warned.value,
            "asked=64M floor=unset daemons=2/3 below-asked=secrets:8388608"
        );
        assert!(
            warned.description.starts_with(
                "Control: locked memory keeps secrets out of swap. Expected: the soft \
                 locked-memory limit of every running daemon at or above asked."
            ),
            "{}",
            warned.description
        );
        assert!(
            warned.description.ends_with(&format!(
                " Cause: {room} Remediation: Set LimitMEMLOCK=64M or more in the system's \
                 user@.service."
            )),
            "{}",
            warned.description
        );

        let failed = lock_limit(&memory(64, 16), &held);
        assert_eq!(failed.status, Status::Fail);
        assert_eq!(
            failed.value,
            "asked=64M floor=16M daemons=2/3 below-floor=secrets:8388608"
        );
        assert_eq!(
            failed.description,
            format!(
                "Policy: [global.memory] require_locked=16M. Source: default. Cause: {room} \
                 Remediation: Set LimitMEMLOCK=16M or more in the system's user@.service."
            )
        );

        let met = lock_limit(&memory(8, 8), &held);
        assert_eq!(
            (met.status, met.value.as_str()),
            (Status::Pass, "asked=8M floor=8M daemons=3/3")
        );
        assert!(
            met.description.contains("Expected: ") && !met.description.contains("Cause: "),
            "{}",
            met.description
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
