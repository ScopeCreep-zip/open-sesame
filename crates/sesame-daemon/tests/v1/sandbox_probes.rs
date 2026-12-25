//! The capability probes of sesame-daemon's tables (`harness = false`):
//! each probe's work runs on the main thread of a child confined as a
//! daemon is (`sesame_daemon::v1::sandbox::probe`).

/// The probe target's `main`: the probes on Linux; nothing where no
/// in-process sandbox exists.
pub fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    {
        linux::main()
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::process::ExitCode::SUCCESS
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::any::Any;
    use std::path::Path;
    use std::time::Duration;

    use sesame_bus::v1::hub::{Hub, Inboxes};
    use sesame_daemon::v1::sandbox::probe::{self, Probe, Proves};
    use sesame_layout::v1::Layout;
    use sesame_types::v1::DaemonCapability;

    /// The runtime probe's mapped chunk: above glibc's ceiling on the
    /// dynamic mmap threshold (32 MiB), a thread arena's heap (64 MiB), and
    /// the main arena's retained top (at most 64 MiB), so it is mapped
    /// whatever ran before ([`runtime`]).
    const MAPPED: usize = 128 << 20;

    /// The daemon the runtime probe joins the bus as: the one a probe
    /// child is confined as, whose key directory its sandbox grants.
    const PROBE_IDENTITY: sesame_daemon::v1::DaemonIdentity = sesame_daemon::v1::DaemonIdentity {
        daemon: probe::DAEMON,
        version: env!("CARGO_PKG_VERSION"),
        capabilities: &[sesame_types::v1::BusCapability::SandboxProbe],
    };

    pub(super) fn main() -> std::process::ExitCode {
        let mut probes = vec![
            Probe {
                name: "runtime",
                capabilities: &[
                    DaemonCapability::BusClient,
                    DaemonCapability::ConfigRead,
                    DaemonCapability::Notify,
                ],
                proves: Proves::Runtime,
                prepare: bus_host,
                work: runtime,
            },
            Probe {
                name: "audit_log",
                capabilities: sesame_daemon::v1::sandbox::declared(
                    sesame_types::v1::Daemon::Profile,
                )
                .expect("profile sandbox")
                .always,
                proves: Proves::Capability(DaemonCapability::AuditLog),
                prepare: audit_dir,
                work: audit_log,
            },
            Probe {
                name: "sqlite",
                capabilities: &[DaemonCapability::Cache, DaemonCapability::Sqlite],
                proves: Proves::Capability(DaemonCapability::Sqlite),
                prepare: cache_dir,
                work: sqlite,
            },
            Probe {
                name: "private_dirs",
                capabilities: &[DaemonCapability::ConfigWrite, DaemonCapability::PrivateDirs],
                proves: Proves::Capability(DaemonCapability::PrivateDirs),
                prepare: loose_dir,
                work: private_dirs,
            },
            Probe {
                name: "atomic_files",
                capabilities: &[DaemonCapability::ConfigWrite, DaemonCapability::AtomicFiles],
                proves: Proves::Capability(DaemonCapability::AtomicFiles),
                prepare: config_dir,
                work: atomic_files,
            },
            Probe {
                name: "bus_server",
                capabilities: &[DaemonCapability::BusServer],
                proves: Proves::Capability(DaemonCapability::BusServer),
                prepare: bus_connector,
                work: bus_server,
            },
            Probe {
                name: "wayland",
                capabilities: &[DaemonCapability::Wayland],
                proves: Proves::Capability(DaemonCapability::Wayland),
                prepare: compositor_stand_in,
                work: wayland,
            },
        ];
        // A host without a system bus (a build sandbox) has nothing for the
        // probe to connect to: it is reported, and proves nothing there.
        match Layout::from_process().system_bus_socket() {
            Ok(socket) if socket.exists() => probes.push(Probe {
                name: "system_bus",
                capabilities: &[DaemonCapability::SystemBus],
                proves: Proves::Capability(DaemonCapability::SystemBus),
                prepare: nothing,
                work: system_bus,
            }),
            // Reported by the parent alone: each probe child runs this main.
            Ok(_) | Err(_) if probe::in_child() => {}
            Ok(socket) => println!("probe system_bus ... no system bus at {}", socket.display()),
            Err(e) => println!("probe system_bus ... no system bus address: {e}"),
        }
        probe::main(&probes)
    }

    fn nothing(_: &Path) -> Box<dyn Any> {
        Box::new(())
    }

    /// What the runtime probe's parent keeps alive: the bus server's
    /// runtime and the systemd notification socket.
    struct BusHost {
        _runtime: tokio::runtime::Runtime,
        _notify: std::os::unix::net::UnixDatagram,
    }

    /// A hub for the probe directory `dir`, as the profile daemon opens
    /// it: the probe daemon's key issued and registered at its level, the
    /// socket bound and the endpoint published under the configuration's
    /// default Noise suite, serving on its own runtime. The
    /// configuration has a drop-in directory and a profile directory, so
    /// each capture lists directories that exist (`opendir(3)` checks each
    /// with `fstat`), as an installed configuration with either does.
    fn bus_host(dir: &Path) -> Box<dyn Any> {
        let layout = probe::layout(dir);
        layout.bootstrap().expect("probe directories");
        sesame_layout::v1::file::create_private_dir(
            &layout.config_drop_in_dir().expect("drop-in dir"),
        )
        .expect("drop-in directory");
        sesame_layout::v1::file::create_private_dir(
            &layout.profiles_dir().expect("profiles dir").join("default"),
        )
        .expect("profile directory");
        let notify =
            std::os::unix::net::UnixDatagram::bind(dir.join("notify")).expect("notify socket");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("bus host runtime");
        runtime.block_on(async {
            let crypto = sesame_config::v1::Config::default()
                .crypto()
                .expect("crypto");
            let hub = Hub::open(
                &std::sync::Arc::new(sesame_types::v1::exact::driver::Governance::start()),
                &layout,
                &[PROBE_IDENTITY.daemon.into()],
                crypto.noise_cipher,
                crypto.noise_hash,
                Inboxes::default(),
            )
            .await
            .expect("hub");
            tokio::spawn(async move {
                hub.run()
                    .await
                    .expect("the hub serves until its runtime ends");
            });
        });
        Box::new(BusHost {
            _runtime: runtime,
            _notify: notify,
        })
    }

    /// The runtime every daemon runs: the multi-threaded runtime and its
    /// blocking pool, the configuration watch and a reconciliation of it,
    /// the signal handlers, the
    /// bus connection and its announcement, the systemd notification, a
    /// timer, a contended lock, allocation growth, and a secure allocation.
    ///
    /// tokio is built on `parking_lot` here (its `parking_lot` feature): a
    /// contended lock spins, then yields the thread (`SpinWait::spin`,
    /// `parking_lot_core` `spinwait.rs`; `thread_yield`,
    /// `thread_parker/linux.rs`, `sched_yield(2)`) before it parks, as the
    /// blocking pool's lock did in a traced run (`LockedImpl::run_worker`,
    /// `runtime/blocking/pool.rs`). A lock held by one thread while another
    /// takes it yields every time.
    ///
    /// The future `block_on` polls runs on the main thread, whose
    /// allocations are glibc's main arena: chunks below the mmap threshold
    /// beyond its top grow it with `brk` (`sysmalloc`, malloc/malloc.c). A
    /// blocking task grows a mapped chunk, which `realloc` moves with
    /// `mremap` (`mremap_chunk`; a heap chunk grows without it).
    ///
    /// The chunk is [`MAPPED`] bytes: glibc 2.44 raises the mmap threshold
    /// to the size of each mapped chunk freed, up to
    /// `DEFAULT_MMAP_THRESHOLD_MAX` (32 MiB on 64-bit, malloc/malloc.c
    /// `__libc_free`), so a smaller request lands on a heap after an
    /// earlier free; a thread arena's heap holds at most `HEAP_MAX_SIZE`
    /// (64 MiB, malloc/arena.c) and the main arena keeps at most its trim
    /// threshold (twice the mmap threshold) free at its top.
    fn runtime(layout: &Layout) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let mut watch =
                sesame_daemon::v1::watch_config(layout, sesame_config::v1::Config::default())
                    .expect("watch");
            let reload = watch.candidate().expect("configuration");
            let _shutdown = sesame_daemon::v1::Shutdown::register().expect("signal handlers");
            let confinement = sesame_types::v1::Confinement::Sandboxed(
                probe::enforcement()
                    .expect("a probe child is confined")
                    .clone(),
            );
            let client = sesame_daemon::v1::connect_bus(
                &std::sync::Arc::new(sesame_types::v1::exact::driver::Governance::start()),
                layout,
                &PROBE_IDENTITY,
            )
            .await
            .expect("bus session");
            sesame_daemon::v1::announce_started(&client, &PROBE_IDENTITY, confinement).await;
            reload.applied(&client).await;
            // A reconciliation renews every watch with `inotify_rm_watch`
            // and `inotify_add_watch`. It is asked for here, as a reload
            // asks, so the work makes both whatever the timer and the
            // events do.
            watch
                .reconcile()
                .await
                .expect("the watches renewed and the layers reconciled");
            sesame_platform_linux::v1::notify::notify_ready();
            let lock = std::sync::Arc::new(parking_lot::Mutex::new(0u32));
            let held = lock.lock();
            let contender = {
                let lock = std::sync::Arc::clone(&lock);
                std::thread::spawn(move || *lock.lock() += 1)
            };
            std::thread::sleep(Duration::from_millis(50));
            drop(held);
            contender.join().expect("the contending thread");
            assert_eq!(*lock.lock(), 1);
            let main_arena: Vec<Vec<u8>> = (0..64).map(|i| vec![i; 64 << 10]).collect();
            std::hint::black_box(&main_arena);
            drop(main_arena);
            tokio::time::sleep(Duration::from_millis(20)).await;
            tokio::task::spawn_blocking(|| {
                // Reserved with one byte written: no other page is touched.
                let mut buffer: Vec<u8> = Vec::with_capacity(MAPPED);
                buffer.push(1);
                buffer.reserve_exact(2 * MAPPED);
                std::hint::black_box(&buffer);
            })
            .await
            .expect("blocking task");
            let secret = sesame_types::v1::SensitiveBytes::try_from_slice(b"sandbox probe")
                .expect("a secure allocation inside the sandbox");
            std::hint::black_box(&secret);
            sesame_daemon::v1::announce_stopped(&client).await;
            client.leave().await;
        });
    }

    fn audit_dir(dir: &Path) -> Box<dyn Any> {
        probe::layout(dir).bootstrap().expect("probe directories");
        Box::new(())
    }

    /// `HistoricalReader` reads through a clone sharing the writer's offset.
    fn audit_log(layout: &Layout) {
        use std::io::{Seek, Write};
        use std::os::unix::fs::FileExt;

        let path = layout.config_dir().expect("config dir").join("audit.log");
        let mut writer = std::fs::File::create_new(path).expect("audit file");
        writer.write_all(b"one:two").expect("audit bytes");
        let reader = writer.try_clone().expect("history descriptor");
        let mut bytes = [0; 3];
        assert_eq!(reader.read_at(&mut bytes, 0).expect("history read"), 3);
        assert_eq!(&bytes, b"one");
        assert_eq!(
            writer.stream_position().expect("append offset"),
            7,
            "HistoricalReader must read without moving the append offset"
        );
    }

    fn cache_dir(dir: &Path) -> Box<dyn Any> {
        std::fs::create_dir_all(probe::layout(dir).cache_dir().expect("cache dir"))
            .expect("cache directory");
        Box::new(())
    }

    /// A database created, written in a transaction, committed through its
    /// rollback journal, and read back.
    fn sqlite(layout: &Layout) {
        let path = layout.cache_dir().expect("cache dir").join("probe.db");
        let mut conn = rusqlite::Connection::open(path).expect("open");
        conn.execute_batch("CREATE TABLE entries (id INTEGER PRIMARY KEY, text TEXT)")
            .expect("schema");
        let tx = conn.transaction().expect("begin");
        tx.execute("INSERT INTO entries (text) VALUES (?1)", ["copied"])
            .expect("insert");
        tx.commit().expect("commit");
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM entries", [], |row| row.get(0))
            .expect("count");
        assert_eq!(count, 1);
    }

    fn loose_dir(dir: &Path) -> Box<dyn Any> {
        use std::os::unix::fs::PermissionsExt;
        let loose = probe::layout(dir)
            .config_dir()
            .expect("config dir")
            .join("loose");
        std::fs::create_dir_all(&loose).expect("loose directory");
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755))
            .expect("loose mode");
        Box::new(())
    }

    /// Owner-only directories: new ones with their parents, and an
    /// existing one restricted from 0755.
    fn private_dirs(layout: &Layout) {
        let config = layout.config_dir().expect("config dir");
        sesame_layout::v1::file::create_private_dir(&config.join("fresh").join("nested"))
            .expect("new directories");
        sesame_layout::v1::file::create_private_dir(&config.join("loose")).expect("restricted");
    }

    fn config_dir(dir: &Path) -> Box<dyn Any> {
        std::fs::create_dir_all(probe::layout(dir).config_dir().expect("config dir"))
            .expect("config directory");
        Box::new(())
    }

    /// A file published into a missing directory, replaced, and removed.
    fn atomic_files(layout: &Layout) {
        use sesame_layout::v1::file::{Mode, remove, write};
        let path = layout
            .config_dir()
            .expect("config dir")
            .join("keys")
            .join("probe.key");
        write(&path, b"one", Mode::OwnerOnly).expect("publish");
        write(&path, b"two", Mode::OwnerOnly).expect("replace");
        remove(&path).expect("remove");
    }

    /// Connect once the child binds; give up when it never does.
    fn bus_connector(dir: &Path) -> Box<dyn Any> {
        let socket = probe::layout(dir).bus_socket().expect("bus socket");
        std::fs::create_dir_all(socket.parent().expect("runtime dir")).expect("runtime directory");
        Box::new(std::thread::spawn(move || {
            for _ in 0..200 {
                if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }))
    }

    /// The bus server's socket bound, listening, and one connection
    /// accepted.
    fn bus_server(layout: &Layout) {
        let socket = layout.bus_socket().expect("bus socket");
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(async {
                let listener = tokio::net::UnixListener::bind(&socket).expect("bind");
                listener.accept().await.expect("accept");
            });
    }

    /// A stand-in compositor: accepts, reads the request, and hangs up.
    fn compositor_stand_in(dir: &Path) -> Box<dyn Any> {
        use std::io::Read;
        let socket = probe::layout(dir).wayland_socket().expect("wayland socket");
        std::fs::create_dir_all(socket.parent().expect("runtime dir")).expect("runtime directory");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("stand-in");
        Box::new(std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut request = [0u8; 64];
                let _ = stream.read(&mut request);
            }
        }))
    }

    /// A Wayland connection through sesame-platform-linux-bus (libwayland-client
    /// loaded with dlopen), a request sent, and the compositor's close
    /// read.
    fn wayland(layout: &Layout) {
        let conn = sesame_platform_linux_bus::v1::wayland::connect(
            &layout.wayland_socket().expect("socket"),
        )
        .expect("connection");
        // The stand-in hangs up after the request: the roundtrip ends in an
        // error, after the write and the read.
        let _ = conn.roundtrip();
    }

    /// A system bus connection as a daemon makes it
    /// (`sesame_platform_linux_bus::v1::dbus::connect_system_bus`): the D-Bus
    /// EXTERNAL authentication and `Hello`.
    fn system_bus(layout: &Layout) {
        let socket = layout.system_bus_socket().expect("system bus address");
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(async {
                let connection = sesame_platform_linux_bus::v1::dbus::connect_system_bus(&socket)
                    .await
                    .expect("system bus connection");
                drop(connection);
            });
    }
}
