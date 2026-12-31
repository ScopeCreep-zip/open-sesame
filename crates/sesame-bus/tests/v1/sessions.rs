//! The bus over a real socket: a hub, and daemons and the user's CLI
//! dialling it, each under the key the hub issued it.

use sesame_types::v1::exact::driver::Governance;
use std::sync::Arc;
use std::time::Duration;

use rekindle_transport_ipc::v4::crypto::noise::StaticKeypair;
use rekindle_transport_ipc::v4::io::read_task::SessionOutcome;
use sesame_bus::v1::carried::Refusal;
use sesame_bus::v1::dialler::{AskError, Asked, Attempts, Dialler, JoinError, Served};
use sesame_bus::v1::hub::{Hub, HubAskError, Inboxes, RefusedWhat, RotationError};
use sesame_bus::v1::keys::{self, Endpoint};
use sesame_layout::v1::Layout;
use sesame_types::v1::exact::identifier::{Identifier, Text};
use sesame_types::v1::{
    ClipboardRequest, Confinement, Daemon, DaemonAnnouncement, DaemonId, DaemonRequest, Event,
    HubRequest, Incarnation, InputRequest, LaunchUsage, LauncherRequest, NoiseCipher, NoiseHash,
    Principal, Reply, Request, SecretsRequest, SecurityLevel, SensitiveBytes, Serves,
    SnippetsRequest, TrustProfileName, VaultInventory, WindowManagerRequest,
};

const WITHIN: Duration = Duration::from_secs(10);

/// A hub serving under a layout of its own, with a key written and
/// registered for each of `daemons` and for the user.
struct Bus {
    _root: tempfile::TempDir,
    layout: Layout,
    hub: Arc<Hub>,
    serving: tokio::task::JoinHandle<()>,
}

impl Bus {
    /// Each daemon is admitted at its own level and the user at the
    /// highest, as the CLI is: it asks for secrets.
    async fn with(daemons: &[Daemon]) -> Self {
        Self::with_inboxes(daemons, Inboxes::default()).await
    }

    /// As [`Self::with`], the hub's application leaving unread, and its
    /// sessions causing, no more than `inboxes` says.
    async fn with_inboxes(daemons: &[Daemon], inboxes: Inboxes) -> Self {
        Self::under(
            daemons,
            NoiseCipher::default(),
            NoiseHash::default(),
            inboxes,
        )
        .await
    }

    /// As [`Self::with_inboxes`], the hub handshaking under the Noise
    /// protocol of `cipher` and `hash`.
    async fn under(
        daemons: &[Daemon],
        cipher: NoiseCipher,
        hash: NoiseHash,
        inboxes: Inboxes,
    ) -> Self {
        let root = tempfile::tempdir().expect("a directory");
        let layout = Layout::under(root.path());
        let admitted: Vec<Principal> = daemons
            .iter()
            .copied()
            .map(Principal::Daemon)
            .chain([Principal::User])
            .collect();
        let hub = Arc::new(
            Hub::open(
                &Arc::new(Governance::start()),
                &layout,
                &admitted,
                cipher,
                hash,
                inboxes,
            )
            .await
            .expect("opened"),
        );
        let running = Arc::clone(&hub);
        let serving = tokio::spawn(async move {
            running.run().await.expect("the hub serves until stopped");
        });
        Self {
            _root: root,
            layout,
            hub,
            serving,
        }
    }

    async fn join(&self, principal: impl Into<Principal>) -> Dialler {
        Dialler::join(
            &Arc::new(Governance::start()),
            &self.layout,
            principal.into(),
            Attempts::ONCE,
        )
        .await
        .expect("joined")
    }

    /// Whether an end that dials as `principal` now is refused a session.
    async fn refuses(&self, principal: impl Into<Principal>) -> bool {
        let refused = Dialler::join(
            &Arc::new(Governance::start()),
            &self.layout,
            principal.into(),
            Attempts::ONCE,
        )
        .await;
        matches!(refused, Err(JoinError::Session(_)))
    }

    /// The keypair on disk for `principal` now.
    fn key(&self, principal: impl Into<Principal>) -> StaticKeypair {
        keys::read(&self.layout, principal.into().name()).expect("the key on disk")
    }

    /// The public half on disk for `principal` now.
    fn public(&self, principal: impl Into<Principal>) -> [u8; 32] {
        keys::read_public(&self.layout, principal.into().name()).expect("the public half on disk")
    }

    /// Put `keypair` where `principal`'s key is read.
    fn put(&self, principal: impl Into<Principal>, keypair: &StaticKeypair) {
        keys::write(&self.layout, principal.into().name(), keypair).expect("written");
    }

    /// Announce that `daemon`'s key is rotating to `new_pubkey` until one
    /// subscriber is sent it, then wait until `dialler`'s daemon id is no
    /// longer `before`: the dialler subscribes on a task of its own after
    /// it joins, and its id changes when it has swapped sessions.
    async fn rotate_to(
        &self,
        daemon: Daemon,
        new_pubkey: [u8; 32],
        dialler: &Dialler,
        before: DaemonId,
    ) {
        let pending = Event::KeyRotationPending {
            principal: daemon.into(),
            new_pubkey: new_pubkey.into(),
            grace_period_s: 30,
        };
        tokio::time::timeout(WITHIN, async {
            while self
                .hub
                .publish(&pending, SecurityLevel::Internal)
                .await
                .expect("published")
                .sent
                == 0
            {
                tokio::task::yield_now().await;
            }
            while dialler.daemon_id() == before {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the daemon dials again within the grace period");
    }

    async fn stop(self) {
        self.hub.stop();
        self.serving.await.expect("the hub's task");
    }
}

fn work() -> TrustProfileName {
    TrustProfileName::try_from("work").expect("a profile name")
}

fn named(name: &str) -> Identifier {
    Identifier::new(name).expect("an identifier")
}

/// The input layer `to` taking the default one's place.
fn layer(to: &str) -> Event {
    Event::LayerChanged {
        from: named("default"),
        to: named(to),
        trigger_app: None,
    }
}

fn add() -> Request {
    Request::from(SnippetsRequest::SnippetAdd {
        profile: work(),
        trigger: named("t"),
        template: "x".try_into().unwrap(),
    })
}

fn secret() -> Request {
    Request::from(SecretsRequest::SecretGet {
        profile: work(),
        key: "api".into(),
    })
}

fn secrets_state() -> Reply {
    Reply::SecretsState {
        active_profiles: vec![],
        lock_state: VaultInventory::Known(sesame_types::v1::VaultLocks::default()),
    }
}

/// The next request of its own the snippets daemon is asked.
async fn own(snippets: &Dialler) -> Asked<SnippetsRequest> {
    match snippets.asked().await.expect("asked") {
        Served::Own(asked) => asked,
        Served::OfItself(other) => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_request_is_carried_to_the_daemon_that_serves_it_with_its_asker_stated_and_its_reply_carried_back()
 {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let snippets = bus.join(Daemon::Snippets).await;
    let cli = bus.join(Principal::User).await;

    let serving = tokio::spawn(async move {
        let asked = own(&snippets).await;
        let seen = (
            asked.asker().principal(),
            asked.level(),
            asked.request().name(),
        );
        asked
            .reply(&Reply::SnippetExpand {
                expanded: Some("123 Main St".try_into().unwrap()),
            })
            .await
            .expect("replied");
        (seen, snippets)
    });

    let request = Request::from(SnippetsRequest::SnippetExpand {
        profile: work(),
        trigger: named("addr"),
    });
    let reply = cli
        .ask(&request, SecurityLevel::Internal, WITHIN)
        .await
        .expect("answered");
    assert!(
        matches!(&*reply, Reply::SnippetExpand { expanded: Some(text) } if *text == "123 Main St")
    );

    let (seen, snippets) = serving.await.expect("the daemon's task");
    assert_eq!(
        seen,
        (Principal::User, SecurityLevel::Internal, "SnippetExpand"),
        "the CLI is stated as the user"
    );

    cli.leave().await;
    snippets.leave().await;
    bus.stop().await;
}

#[tokio::test]
async fn a_request_whose_daemon_is_absent_is_refused_at_once_with_why() {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let cli = bus.join(Principal::User).await;

    let refused = cli
        .ask(&add(), SecurityLevel::Internal, WITHIN)
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused,
            AskError::Refused {
                refusal: Refusal::ServerAbsent,
                ..
            }
        ),
        "{refused:?}"
    );

    cli.leave().await;
    bus.stop().await;
}

#[tokio::test]
async fn a_wait_for_a_daemon_ends_at_its_admission_and_at_once_for_one_in_session() {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let waiting = {
        let hub = Arc::clone(&bus.hub);
        tokio::spawn(async move { hub.in_session(Daemon::Snippets).await })
    };
    // No session yet: the wait is polled and stays pending.
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    assert!(
        !waiting.is_finished(),
        "a daemon with no session is not in session"
    );

    let snippets = bus.join(Daemon::Snippets).await;
    tokio::time::timeout(WITHIN, waiting)
        .await
        .expect("the wait ends at the daemon's admission")
        .expect("the waiting task");
    tokio::time::timeout(WITHIN, bus.hub.in_session(Daemon::Snippets))
        .await
        .expect("a daemon in session is waited for no further");

    snippets.leave().await;
    bus.stop().await;
}

#[tokio::test]
async fn leaving_waits_for_the_call_another_handle_has_in_flight_and_then_ends_the_session() {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let snippets = bus.join(Daemon::Snippets).await;
    let cli = bus.join(Principal::User).await;

    let asking = {
        let cli = cli.clone();
        tokio::spawn(async move { cli.ask(&add(), SecurityLevel::Internal, WITHIN).await })
    };
    // The call is in flight once its daemon is asked it.
    let asked = own(&snippets).await;
    let leaving = tokio::spawn(cli.leave());
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    assert!(
        !leaving.is_finished(),
        "the session is not ended under a call another handle is waiting on"
    );

    asked
        .reply(&Reply::SnippetAdd { success: true })
        .await
        .expect("replied");
    let reply = asking.await.expect("the asking task").expect("answered");
    assert!(matches!(*reply, Reply::SnippetAdd { success: true }));
    tokio::time::timeout(WITHIN, leaving)
        .await
        .expect("left once the other handle is dropped")
        .expect("the leaving task");

    snippets.leave().await;
    bus.stop().await;
}

#[tokio::test]
async fn a_daemons_refusal_is_its_askers_error() {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let snippets = bus.join(Daemon::Snippets).await;
    let cli = bus.join(Principal::User).await;

    let serving = tokio::spawn(async move {
        let asked = own(&snippets).await;
        asked
            .refuse(Refusal::Unauthorized, "not for this caller")
            .await
            .expect("refused");
        snippets
    });

    let refused = cli
        .ask(&add(), SecurityLevel::Internal, WITHIN)
        .await
        .unwrap_err();
    let AskError::Refused { refusal, detail } = refused else {
        panic!("{refused:?}")
    };
    assert_eq!(
        (refusal, detail.as_str()),
        (Refusal::Unauthorized, "not for this caller")
    );

    cli.leave().await;
    serving.await.expect("the daemon's task").leave().await;
    bus.stop().await;
}

// Read one real session as each possible receiver. A wrong receiver must
// reject on the wire without ever returning a request to its application.
async fn receive_as<R: Serves>(cli: &Dialler, server: &Dialler, request: &Request) {
    let asking = cli.ask(request, SecurityLevel::Internal, WITHIN);
    tokio::pin!(asking);
    let name = request.name();
    tokio::select! {
        result = &mut asking => {
            assert_ne!(R::SERVER, request.server(), "{name}: {result:?}");
            let Err(AskError::Refused { refusal, detail }) = result else {
                panic!("wrong destination did not refuse {name}");
            };
            assert_eq!((refusal, detail.as_str()), (Refusal::NotServed, name));
        }
        asked = server.asked::<R>() => {
            assert_eq!(R::SERVER, request.server(), "wrong dispatch of {name}");
            let asked = asked.expect("live session");
            assert_eq!(asked.name(), name);
            let explicit = matches!(request, Request::Daemon { .. });
            match asked {
                Served::Own(asked) => {
                    assert!(!explicit, "{name}");
                    assert_eq!(asked.asker().daemon_id(), cli.daemon_id());
                    asked.refuse(Refusal::Failed, "received").await.unwrap();
                }
                Served::OfItself(asked) => {
                    assert!(explicit, "{name}");
                    assert_eq!(asked.asker().daemon_id(), cli.daemon_id());
                    asked.refuse(Refusal::Failed, "received").await.unwrap();
                }
            }
            assert!(matches!(
                asking.await,
                Err(AskError::Refused { refusal: Refusal::Failed, detail }) if detail == "received"
            ));
        }
    }
}

#[tokio::test]
async fn only_the_intended_receiver_dispatches_each_carried_family_and_explicit_target() {
    let requests = [
        (Daemon::Secrets, secret()),
        (Daemon::Wm, WindowManagerRequest::WmListWindows.into()),
        (
            Daemon::Launcher,
            LauncherRequest::LaunchUsage(LaunchUsage {
                profile: None,
                query: None,
            })
            .into(),
        ),
        (
            Daemon::Clipboard,
            ClipboardRequest::ClipboardClear { profile: work() }.into(),
        ),
        (Daemon::Input, InputRequest::InputStatus.into()),
        (Daemon::Snippets, add()),
    ];
    let bus = Bus::with(&requests.each_ref().map(|(daemon, _)| *daemon)).await;
    let cli = bus.join(Principal::User).await;
    for (daemon, own) in requests {
        let server = bus.join(daemon).await;
        tokio::time::timeout(WITHIN, bus.hub.in_session(daemon))
            .await
            .unwrap();
        for request in [
            own,
            Request::Daemon {
                daemon,
                request: DaemonRequest::ConfigStatus,
            },
        ] {
            assert_eq!(request.server(), daemon);
            receive_as::<SecretsRequest>(&cli, &server, &request).await;
            receive_as::<HubRequest>(&cli, &server, &request).await;
            receive_as::<WindowManagerRequest>(&cli, &server, &request).await;
            receive_as::<LauncherRequest>(&cli, &server, &request).await;
            receive_as::<ClipboardRequest>(&cli, &server, &request).await;
            receive_as::<InputRequest>(&cli, &server, &request).await;
            receive_as::<SnippetsRequest>(&cli, &server, &request).await;
        }
        server.leave().await;
    }
    cli.leave().await;
    bus.stop().await;
}

/// Every question the window manager may ask the launcher, each lent as its
/// own part. `LaunchUsage` is the user's alone.
fn launcher_questions() -> [LauncherRequest; 6] {
    use sesame_types::v1::{
        ForgetTarget, LaunchChoice, LaunchExecuteRequest, LaunchForget, LaunchQuery, LaunchTarget,
    };

    [
        LauncherRequest::LaunchExecute(LaunchExecuteRequest {
            target: LaunchTarget::Entry {
                id: named("example"),
            },
            profile: Some(work()),
            tags: vec![],
            launch_args: vec![],
            uris: vec![],
            activation_token: None,
            query: Some("example".into()),
        }),
        LauncherRequest::KeyringUnlock { profile: work() },
        LauncherRequest::LaunchQuery(LaunchQuery {
            query: "example".into(),
            max_results: 7,
            profile: None,
            window_app_ids: vec![],
        }),
        LauncherRequest::LaunchChoice(LaunchChoice {
            app_id: named("example"),
            query: "ex".into(),
            profile: None,
        }),
        LauncherRequest::LaunchForget(LaunchForget {
            profile: Some(work()),
            target: ForgetTarget::All,
        }),
        LauncherRequest::LaunchDefaultApps {
            launch_names: vec![named("example")],
        },
    ]
}

#[tokio::test]
async fn deferred_launcher_questions_keep_identity_deadline_and_answer() {
    use sesame_bus::v1::dialler::LauncherQuestion;

    /// Refuse `asked` once it is held to who asked and until when.
    async fn refuse<P>(asked: Asked<P>, wm: &Dialler, deadline: tokio::time::Instant) {
        assert_eq!(asked.deadline(), deadline);
        assert_eq!(asked.asker().daemon_id(), wm.daemon_id());
        asked.refuse(Refusal::Failed, "unavailable").await.unwrap();
    }

    let bus = Bus::with(&[Daemon::Launcher, Daemon::Wm]).await;
    let launcher = bus.join(Daemon::Launcher).await;
    let wm = bus.join(Daemon::Wm).await;
    for request in launcher_questions() {
        let operation = request.name();
        let message = Request::from(request);
        let serve = async {
            let Some(Served::Own(asked)) = launcher.asked::<LauncherRequest>().await else {
                panic!("the launcher's own request");
            };
            let deadline = asked.deadline();
            let question = asked.launcher();
            tokio::task::yield_now().await;
            match question {
                LauncherQuestion::Launch(asked) => {
                    assert_eq!(operation, "LaunchExecute");
                    let query = asked.request().query.as_ref().map(Text::as_str);
                    assert_eq!(query, Some("example"));
                    refuse(asked, &wm, deadline).await;
                }
                LauncherQuestion::Unlock(asked) => {
                    assert_eq!(operation, "KeyringUnlock");
                    assert_eq!(asked.request(), &work());
                    refuse(asked, &wm, deadline).await;
                }
                LauncherQuestion::Query(asked) => {
                    assert_eq!(operation, "LaunchQuery");
                    assert_eq!(asked.request().max_results, 7);
                    refuse(asked, &wm, deadline).await;
                }
                LauncherQuestion::Choice(asked) => {
                    assert_eq!(operation, "LaunchChoice");
                    assert_eq!(asked.request().query.as_str(), "ex");
                    refuse(asked, &wm, deadline).await;
                }
                LauncherQuestion::Forget(asked) => {
                    assert_eq!(operation, "LaunchForget");
                    assert_eq!(asked.request().profile, Some(work()));
                    refuse(asked, &wm, deadline).await;
                }
                LauncherQuestion::Defaults(asked) => {
                    assert_eq!(operation, "LaunchDefaultApps");
                    assert_eq!(asked.request(), &[named("example")]);
                    refuse(asked, &wm, deadline).await;
                }
                LauncherQuestion::Usage(asked) => panic!("{asked:?}"),
            }
        };
        let (answer, ()) = tokio::time::timeout(WITHIN, async {
            tokio::join!(wm.ask(&message, SecurityLevel::Internal, WITHIN), serve)
        })
        .await
        .unwrap();
        assert!(matches!(
            answer,
            Err(AskError::Refused {
                refusal: Refusal::Failed,
                ..
            })
        ));
    }
    wm.leave().await;
    launcher.leave().await;
    bus.stop().await;
}

/// A request every daemon serves of itself reaches the daemon it names,
/// as that and not as one of the daemon's own; the hub asks one the same
/// way.
#[tokio::test]
async fn a_request_every_daemon_serves_is_carried_to_the_daemon_it_names() {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let snippets = bus.join(Daemon::Snippets).await;
    let cli = bus.join(Principal::User).await;

    let serving = tokio::spawn(async move {
        let mut askers = Vec::new();
        for _ in 0..2 {
            let Some(Served::OfItself(asked)) = snippets.asked::<SnippetsRequest>().await else {
                panic!("a request every daemon serves");
            };
            assert!(matches!(asked.request(), DaemonRequest::ConfigStatus));
            askers.push(asked.asker().principal());
            asked
                .refuse(Refusal::Failed, "no configuration is observed in this test")
                .await
                .expect("refused");
        }
        (askers, snippets)
    });

    let of = |daemon| Request::Daemon {
        daemon,
        request: DaemonRequest::ConfigStatus,
    };
    let refused = cli
        .ask(&of(Daemon::Snippets), SecurityLevel::Internal, WITHIN)
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused,
            AskError::Refused {
                refusal: Refusal::Failed,
                ..
            }
        ),
        "{refused:?}"
    );
    let refused = bus
        .hub
        .ask_of_itself(
            Daemon::Snippets,
            DaemonRequest::ConfigStatus,
            SecurityLevel::Internal,
            WITHIN,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused,
            HubAskError::Asked(AskError::Refused {
                refusal: Refusal::Failed,
                ..
            })
        ),
        "{refused:?}"
    );
    let (askers, snippets) = serving.await.expect("the daemon's task");
    assert_eq!(
        askers,
        [Principal::User, Principal::Daemon(Daemon::Profile)]
    );

    // Asked of a daemon with no session, it is refused as any request is.
    let absent = cli
        .ask(&of(Daemon::Input), SecurityLevel::Internal, WITHIN)
        .await
        .unwrap_err();
    assert!(
        matches!(
            absent,
            AskError::Refused {
                refusal: Refusal::ServerAbsent,
                ..
            }
        ),
        "{absent:?}"
    );

    cli.leave().await;
    snippets.leave().await;
    bus.stop().await;
}

#[tokio::test]
async fn the_hub_answers_its_own_requests_and_is_told_who_asked() {
    let bus = Bus::with(&[Daemon::Clipboard]).await;
    let cli = bus.join(Principal::User).await;

    let hub = Arc::clone(&bus.hub);
    let serving = tokio::spawn(async move {
        let empty = Reply::ProfileList { profiles: vec![] };
        let mut seen = Vec::new();
        for _ in 0..2 {
            let asked = hub.asked().await.expect("asked");
            let name = asked.name();
            let (principal, own, replied) = match asked {
                Served::Own(asked) => (asked.asker().principal(), true, asked.reply(&empty).await),
                Served::OfItself(asked) => {
                    (asked.asker().principal(), false, asked.reply(&empty).await)
                }
            };
            replied.expect("replied");
            seen.push((principal, name, own));
        }
        seen
    });

    let reply = cli
        .ask(&HubRequest::ProfileList.into(), SecurityLevel::Open, WITHIN)
        .await
        .expect("answered");
    assert!(matches!(*reply, Reply::ProfileList { .. }));
    // What every daemon serves of itself, asked of the profile daemon, is
    // the hub's application's too.
    let of_the_hub = Request::Daemon {
        daemon: Daemon::Profile,
        request: DaemonRequest::ConfigStatus,
    };
    cli.ask(&of_the_hub, SecurityLevel::Open, WITHIN)
        .await
        .expect("answered");
    assert_eq!(
        serving.await.expect("the hub's task"),
        [
            (Principal::User, "ProfileList", true),
            (Principal::User, "ConfigStatus", false)
        ]
    );

    cli.leave().await;
    bus.stop().await;
}

/// A daemon's session is good for what that daemon asks and nothing else:
/// a request it has no business asking is refused by the hub, and is not
/// carried to the daemon that serves it nor given to the hub's own
/// application.
#[tokio::test]
async fn a_request_is_refused_from_an_end_that_is_not_one_of_its_askers() {
    let bus = Bus::with(&[Daemon::Secrets, Daemon::Clipboard, Daemon::Launcher]).await;
    let secrets = bus.join(Daemon::Secrets).await;
    let clipboard = bus.join(Daemon::Clipboard).await;
    let launcher = bus.join(Daemon::Launcher).await;
    let unauthorized = |refused: &AskError| {
        matches!(
            refused,
            AskError::Refused {
                refusal: Refusal::Unauthorized,
                ..
            }
        )
    };

    // The clipboard daemon reads no secret, and rotates no key of the bus's.
    let set = Request::from(SecretsRequest::SecretSet {
        profile: work(),
        key: "api".into(),
        value: SensitiveBytes::try_from_slice(b"private").unwrap(),
    });
    let refused = clipboard
        .ask(&set, SecurityLevel::Internal, WITHIN)
        .await
        .unwrap_err();
    assert!(unauthorized(&refused), "{refused:?}");
    let refused = clipboard
        .ask(&secret(), SecurityLevel::Internal, WITHIN)
        .await
        .unwrap_err();
    assert!(unauthorized(&refused), "{refused:?}");
    let refused = clipboard
        .ask(
            &HubRequest::KeyRotation.into(),
            SecurityLevel::Internal,
            WITHIN,
        )
        .await
        .unwrap_err();
    assert!(unauthorized(&refused), "{refused:?}");
    // Nor does any session ask what only the hub asks.
    let refused = launcher
        .ask(
            &SecretsRequest::SecretsState.into(),
            SecurityLevel::Internal,
            WITHIN,
        )
        .await
        .unwrap_err();
    assert!(unauthorized(&refused), "{refused:?}");

    // The launcher's own is the first request the secrets daemon is asked:
    // neither refusal above reached it.
    let serving = tokio::spawn(async move {
        let Some(Served::Own(asked)) = secrets.asked::<SecretsRequest>().await else {
            panic!("the daemon's own request");
        };
        let seen = (asked.asker().principal(), asked.request().name());
        asked.reply(&secrets_state()).await.expect("replied");
        (seen, secrets)
    });
    launcher
        .ask(&secret(), SecurityLevel::Internal, WITHIN)
        .await
        .expect("carried and answered");
    let (seen, secrets) = serving.await.expect("the daemon's task");
    assert_eq!(seen, (Principal::Daemon(Daemon::Launcher), "SecretGet"));

    clipboard.leave().await;
    launcher.leave().await;
    secrets.leave().await;
    bus.stop().await;
}

#[tokio::test]
async fn the_hub_asks_a_daemon_as_itself_and_is_told_when_the_daemon_is_absent() {
    let bus = Bus::with(&[Daemon::Secrets]).await;
    let secrets = bus.join(Daemon::Secrets).await;

    let serving = tokio::spawn(async move {
        let Some(Served::Own(asked)) = secrets.asked::<SecretsRequest>().await else {
            panic!("the daemon's own request");
        };
        let stated = asked.asker().principal();
        asked.reply(&secrets_state()).await.expect("replied");
        (stated, secrets)
    });

    let reply = bus
        .hub
        .ask(
            SecretsRequest::SecretsState,
            SecurityLevel::SecretsOnly,
            WITHIN,
        )
        .await
        .expect("answered");
    assert!(
        matches!(&*reply, Reply::SecretsState { lock_state: VaultInventory::Known(states), active_profiles }
        if states.is_empty() && active_profiles.is_empty())
    );
    let (asker, secrets) = serving.await.expect("the daemon's task");
    assert_eq!(asker, Principal::Daemon(Daemon::Profile));

    // A request of the hub's own is not one it can ask: `Hub::ask` takes
    // only what a daemon serves.
    let absent = bus
        .hub
        .ask(
            WindowManagerRequest::WmListWindows,
            SecurityLevel::Internal,
            WITHIN,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(absent, HubAskError::Absent(Daemon::Wm)),
        "{absent:?}"
    );
    assert_eq!(bus.hub.connected(), [Daemon::Secrets]);

    secrets.leave().await;
    bus.stop().await;
}

/// An event reaches the hub's application and every other session that
/// subscribed to its topic; one from an end that is not its publisher
/// reaches nobody.
#[tokio::test]
async fn an_event_is_carried_from_its_publisher_and_from_no_other_end() {
    let bus = Bus::with(&[Daemon::Input, Daemon::Wm]).await;
    let input = bus.join(Daemon::Input).await;
    let wm = bus.join(Daemon::Wm).await;
    let mut layers = wm
        .events(&["LayerChanged"], WITHIN)
        .await
        .expect("subscribed");

    let stopped = |daemon_id| Event::DaemonStopped {
        daemon_id,
        reason: sesame_types::v1::DaemonStop::Shutdown,
    };
    // The window manager does not speak for the input layers: refused. The
    // input daemon's own, told after it, is the first the subscriber and
    // the hub's application hear.
    wm.publish(&layer("forged"), SecurityLevel::Internal)
        .await
        .expect("sent");
    input
        .publish(&layer("nav"), SecurityLevel::Internal)
        .await
        .expect("sent");

    let read = layers.next().await.expect("an event").expect("decoded");
    assert!(
        matches!(&*read.event, Event::LayerChanged { to, .. } if to.as_str() == "nav"),
        "{:?}",
        read.event
    );
    let told = bus.hub.told().await.expect("told");
    assert_eq!(told.publisher, Daemon::Input);
    assert!(matches!(&*told.event, Event::LayerChanged { to, .. } if to.as_str() == "nav"));

    // The user publishes nothing, whatever the event.
    let cli = bus.join(Principal::User).await;
    cli.publish(&stopped(cli.daemon_id()), SecurityLevel::Internal)
        .await
        .expect("sent");
    // Nor does a daemon announce under an id that is not its own.
    input
        .publish(&stopped(DaemonId::new()), SecurityLevel::Internal)
        .await
        .expect("sent");
    input
        .publish(&stopped(input.daemon_id()), SecurityLevel::Internal)
        .await
        .expect("sent");
    let told = bus.hub.told().await.expect("told");
    assert_eq!(told.publisher, Daemon::Input);
    assert!(
        matches!(*told.event, Event::DaemonStopped { daemon_id, .. } if daemon_id == input.daemon_id())
    );

    cli.leave().await;
    input.leave().await;
    wm.leave().await;
    bus.stop().await;
}

/// An end that subscribed to the topic of an event it publishes does not
/// hear its own: the hub carries an event to every other session.
#[tokio::test]
async fn an_end_does_not_hear_the_event_it_told() {
    let bus = Bus::with(&[Daemon::Input, Daemon::Wm]).await;
    let input = bus.join(Daemon::Input).await;
    let wm = bus.join(Daemon::Wm).await;
    let mut own = input
        .events(&["LayerChanged"], WITHIN)
        .await
        .expect("subscribed");
    let mut others = wm
        .events(&["LayerChanged"], WITHIN)
        .await
        .expect("subscribed");

    input
        .publish(&layer("first"), SecurityLevel::Internal)
        .await
        .expect("sent");
    // Carried on: the other subscriber has it.
    let read = others.next().await.expect("an event").expect("decoded");
    assert!(matches!(&*read.event, Event::LayerChanged { to, .. } if to.as_str() == "first"));
    // The hub's own, published after, is the first the publisher hears.
    bus.hub
        .publish(&layer("second"), SecurityLevel::Internal)
        .await
        .expect("published");
    let read = own.next().await.expect("an event").expect("decoded");
    assert!(
        matches!(&*read.event, Event::LayerChanged { to, .. } if to.as_str() == "second"),
        "{:?}",
        read.event
    );
    assert_eq!(read.missed, 0);

    drop((own, others));
    input.leave().await;
    wm.leave().await;
    bus.stop().await;
}

/// What an end has told the hub is written before its session ends: an
/// event published just before leaving reaches the hub.
#[tokio::test]
async fn an_event_told_before_leaving_is_carried() {
    let bus = Bus::with(&[Daemon::Input]).await;
    let input = bus.join(Daemon::Input).await;
    let stopped = Event::DaemonStopped {
        daemon_id: input.daemon_id(),
        reason: sesame_types::v1::DaemonStop::Shutdown,
    };
    input
        .publish(&stopped, SecurityLevel::Internal)
        .await
        .expect("sent");
    input.leave().await;

    let told = tokio::time::timeout(WITHIN, bus.hub.told())
        .await
        .expect("carried")
        .expect("told");
    assert!(matches!(
        *told.event,
        Event::DaemonStopped {
            reason: sesame_types::v1::DaemonStop::Shutdown,
            ..
        }
    ));
    bus.stop().await;
}

/// A request its daemon takes no notice of is its asker's typed
/// "unanswered", within the time the asker gave, and not a refusal.
#[tokio::test]
async fn a_request_its_daemon_does_not_answer_is_unanswered_within_the_time_given() {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    // In session, and never reading what it is asked.
    let snippets = bus.join(Daemon::Snippets).await;
    let cli = bus.join(Principal::User).await;

    let unanswered = cli
        .ask(&add(), SecurityLevel::Internal, Duration::from_millis(300))
        .await
        .unwrap_err();
    assert!(matches!(unanswered, AskError::Unanswered), "{unanswered:?}");

    cli.leave().await;
    snippets.leave().await;
    bus.stop().await;
}

// SECURITY INVARIANT: an end sends nothing above the level its key is
// registered at: the request is refused unsent, and nothing is carried.
#[tokio::test]
async fn a_request_above_its_askers_level_is_not_sent() {
    let bus = Bus::with(&[Daemon::Snippets, Daemon::Secrets]).await;
    let snippets = bus.join(Daemon::Snippets).await;
    assert_eq!(snippets.level(), Ok(SecurityLevel::Internal));

    let unsent = snippets
        .ask(&add(), SecurityLevel::SecretsOnly, WITHIN)
        .await
        .unwrap_err();
    assert!(matches!(unsent, AskError::NotSent(_)), "{unsent:?}");

    snippets.leave().await;
    bus.stop().await;
}

/// Where no hub has published an endpoint there is nothing to join, and
/// the error says the endpoint was not read.
#[tokio::test]
async fn an_end_does_not_join_where_no_hub_is() {
    let root = tempfile::tempdir().expect("a directory");
    let layout = Layout::under(root.path());
    let refused = Dialler::join(
        &Arc::new(Governance::start()),
        &layout,
        Principal::User,
        Attempts::ONCE,
    )
    .await;
    assert!(
        matches!(
            refused,
            Err(JoinError::Key(keys::KeyError::Io { what: "read", .. }))
        ),
        "{refused:?}"
    );
}

/// The hub's own events reach the sessions admitted at their level and no
/// session below it.
#[tokio::test]
async fn the_hubs_event_reaches_subscribers_at_its_level_and_none_below() {
    let bus = Bus::with(&[Daemon::Secrets, Daemon::Snippets]).await;
    let secrets = bus.join(Daemon::Secrets).await;
    let snippets = bus.join(Daemon::Snippets).await;
    assert_eq!(
        snippets.level(),
        Ok(SecurityLevel::Internal),
        "admitted at what its key is registered at"
    );
    assert_eq!(secrets.level(), Ok(SecurityLevel::SecretsOnly));
    let mut high = secrets
        .events(&["KeyRotationComplete"], WITHIN)
        .await
        .expect("subscribed");
    let mut low = snippets
        .events(&["KeyRotationComplete"], WITHIN)
        .await
        .expect("subscribed");

    // Told apart by the principal each states.
    let (sealed_of, open_of) = (Principal::User, Principal::Daemon(Daemon::Wm));
    let rotated = |principal| Event::KeyRotationComplete { principal };
    let sealed = bus
        .hub
        .publish(&rotated(sealed_of), SecurityLevel::SecretsOnly)
        .await
        .expect("published");
    assert_eq!(
        (sealed.sent, sealed.missed),
        (1, 0),
        "withheld from the session below its level"
    );
    let open = bus
        .hub
        .publish(&rotated(open_of), SecurityLevel::Internal)
        .await
        .expect("published");
    assert_eq!((open.sent, open.missed), (2, 0));

    let first = high.next().await.expect("an event").expect("decoded");
    assert!(
        matches!(*first.event, Event::KeyRotationComplete { principal } if principal == sealed_of)
    );
    let only = low.next().await.expect("an event").expect("decoded");
    assert!(
        matches!(*only.event, Event::KeyRotationComplete { principal } if principal == open_of)
    );
    assert_eq!(only.missed, 0, "an event withheld is not one it missed");

    secrets.leave().await;
    snippets.leave().await;
    bus.stop().await;
}

// SECURITY INVARIANT: the hub's private key is in memory only. What the
// hub writes is its endpoint and the keys it issues, each principal's in a
// directory of its own.
#[tokio::test]
async fn the_hub_publishes_its_endpoint_and_writes_no_key_of_its_own() {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let endpoint = keys::read_endpoint(&bus.layout).expect("the endpoint");
    let mut written: Vec<_> = std::fs::read_dir(bus.layout.runtime_dir().expect("placed"))
        .expect("read")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a name")
        })
        .collect();
    written.sort();
    assert_eq!(written, ["bus.endpoint", "bus.sock", "keys"]);
    let mut issued: Vec<_> = std::fs::read_dir(bus.layout.keys_dir().expect("placed"))
        .expect("read")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a name")
        })
        .collect();
    issued.sort();
    assert_eq!(issued, [Daemon::Snippets.name(), "user"]);
    assert_ne!(endpoint.public_key, bus.public(Daemon::Snippets));
    assert_ne!(endpoint.public_key, bus.public(Principal::User));

    // An end joins the hub its endpoint names and no other: an endpoint
    // that names another key is one no listener answers under.
    let (_, another) = keys::generate().expect("a keypair");
    let elsewhere = Endpoint {
        public_key: another,
        ..endpoint
    };
    keys::publish_endpoint(&bus.layout, &elsewhere).expect("replaced");
    assert!(bus.refuses(Principal::User).await);
    keys::publish_endpoint(&bus.layout, &endpoint).expect("put back");
    bus.join(Principal::User).await.leave().await;

    bus.stop().await;
}

/// The hub handshakes under the Noise protocol it was opened with, names
/// it in its endpoint, and an end that reads the endpoint joins and is
/// served, whichever cipher and hash it is.
#[tokio::test]
async fn every_cipher_and_hash_serves_ends_that_read_the_hubs_endpoint() {
    for cipher in [NoiseCipher::ChaChaPoly, NoiseCipher::AesGcm] {
        for hash in [NoiseHash::Blake2s, NoiseHash::Sha256] {
            let bus = Bus::under(&[Daemon::Snippets], cipher, hash, Inboxes::default()).await;
            let endpoint = keys::read_endpoint(&bus.layout).expect("the endpoint");
            assert_eq!((endpoint.cipher, endpoint.hash), (cipher, hash));
            let snippets = bus.join(Daemon::Snippets).await;
            let cli = bus.join(Principal::User).await;

            let serving = tokio::spawn(async move {
                own(&snippets)
                    .await
                    .reply(&Reply::SnippetAdd { success: true })
                    .await
                    .expect("replied");
                snippets
            });
            let reply = cli
                .ask(&add(), SecurityLevel::Internal, WITHIN)
                .await
                .expect("answered");
            assert!(
                matches!(*reply, Reply::SnippetAdd { success: true }),
                "{cipher:?} {hash:?}"
            );

            cli.leave().await;
            serving.await.expect("the daemon's task").leave().await;
            bus.stop().await;
        }
    }
}

/// An end that dials under another Noise protocol than the hub's is
/// refused a session: an endpoint that names another cipher or hash than
/// the hub handshakes under leads nowhere.
#[tokio::test]
async fn an_end_under_another_noise_protocol_is_refused() {
    let bus = Bus::under(
        &[Daemon::Snippets],
        NoiseCipher::ChaChaPoly,
        NoiseHash::Blake2s,
        Inboxes::default(),
    )
    .await;
    let endpoint = keys::read_endpoint(&bus.layout).expect("the endpoint");
    for (cipher, hash) in [
        (NoiseCipher::AesGcm, NoiseHash::Blake2s),
        (NoiseCipher::ChaChaPoly, NoiseHash::Sha256),
        (NoiseCipher::AesGcm, NoiseHash::Sha256),
    ] {
        let another = Endpoint {
            cipher,
            hash,
            ..endpoint
        };
        keys::publish_endpoint(&bus.layout, &another).expect("replaced");
        assert!(bus.refuses(Principal::User).await, "{cipher:?} {hash:?}");
    }
    keys::publish_endpoint(&bus.layout, &endpoint).expect("put back");
    bus.join(Principal::User).await.leave().await;

    bus.stop().await;
}

/// A key reissued is the only one its daemon is admitted under, and its
/// registration counts a generation up.
#[tokio::test]
async fn a_key_reissued_replaces_the_one_revoked_which_is_admitted_no_longer() {
    let bus = Bus::with(&[Daemon::Launcher]).await;
    let revoked = bus.key(Daemon::Launcher);
    assert_eq!(bus.hub.generation(Daemon::Launcher), Some(0));
    assert_ne!(
        bus.hub.daemon_id(),
        bus.join(Daemon::Launcher).await.daemon_id(),
        "the hub's id is its own key's"
    );

    let reissued = bus.hub.reissue(Daemon::Launcher).await.expect("reissued");
    assert_eq!(reissued.generation, 1);
    assert_eq!(bus.hub.generation(Daemon::Launcher), Some(1));
    assert_eq!(bus.public(Daemon::Launcher), reissued.key);
    let launcher = bus.join(Daemon::Launcher).await;
    assert_eq!(launcher.level(), Ok(SecurityLevel::Internal));
    launcher.leave().await;

    bus.put(Daemon::Launcher, &revoked);
    assert!(bus.refuses(Daemon::Launcher).await);

    bus.stop().await;
}

/// While a key is in rotation both it and the key before are admitted;
/// once the rotation is finalized, only the new one.
#[tokio::test]
async fn a_key_in_rotation_is_admitted_beside_the_one_before_until_the_rotation_is_finalized() {
    let bus = Bus::with(&[Daemon::Clipboard]).await;
    let before = bus.key(Daemon::Clipboard);

    let pending = bus
        .hub
        .begin_rotation(Daemon::Clipboard)
        .await
        .expect("begun");
    assert_eq!(bus.public(Daemon::Clipboard), pending);
    assert_eq!(
        bus.hub.generation(Daemon::Clipboard),
        Some(0),
        "a rotation begun counts nothing up"
    );
    let rotated = bus.key(Daemon::Clipboard);
    bus.join(Daemon::Clipboard).await.leave().await;
    bus.put(Daemon::Clipboard, &before);
    bus.join(Daemon::Clipboard).await.leave().await;

    assert!(bus.hub.finalize_rotation(Daemon::Clipboard));
    assert_eq!(bus.hub.generation(Daemon::Clipboard), Some(1));
    assert!(
        !bus.hub.finalize_rotation(Daemon::Clipboard),
        "no rotation is begun now"
    );
    assert!(bus.refuses(Daemon::Clipboard).await);
    bus.put(Daemon::Clipboard, &rotated);
    bus.join(Daemon::Clipboard).await.leave().await;

    // A daemon the hub registered no key for has none to rotate, and none
    // is written for it.
    let unregistered = bus.hub.begin_rotation(Daemon::Input).await.unwrap_err();
    assert!(
        matches!(
            unregistered,
            RotationError::Unregistered(Principal::Daemon(Daemon::Input))
        ),
        "{unregistered:?}"
    );
    assert!(keys::read_public(&bus.layout, Daemon::Input.name()).is_err());

    bus.stop().await;
}

/// Every refusal of an end that sent what it may not is handed to the
/// hub's application to record: who was refused, as its admission
/// established, what for, and of whom it was asked.
#[tokio::test]
async fn a_refusal_of_what_an_end_may_not_send_is_handed_to_the_hubs_application_to_record() {
    let bus = Bus::with(&[Daemon::Clipboard]).await;
    let clipboard = bus.join(Daemon::Clipboard).await;

    let refused = clipboard
        .ask(&secret(), SecurityLevel::Internal, WITHIN)
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused,
            AskError::Refused {
                refusal: Refusal::Unauthorized,
                ..
            }
        ),
        "{refused:?}"
    );
    let recorded = bus.hub.refused().await.expect("a refusal");
    assert_eq!(
        recorded.principal,
        Some(Principal::Daemon(Daemon::Clipboard))
    );
    assert_eq!(
        recorded.sender,
        clipboard.daemon_id(),
        "the sender is the session's key's, not anything the request states"
    );
    assert_eq!(
        recorded.what,
        RefusedWhat::Request {
            name: "SecretGet",
            server: Daemon::Secrets
        }
    );

    // An event that is another end's to publish is a refusal too.
    clipboard
        .publish(&Event::WmOverlayShown, SecurityLevel::Internal)
        .await
        .expect("sent");
    let recorded = bus.hub.refused().await.expect("a refusal");
    assert_eq!(
        recorded.principal,
        Some(Principal::Daemon(Daemon::Clipboard))
    );
    assert_eq!(
        recorded.what,
        RefusedWhat::Event {
            name: "WmOverlayShown"
        }
    );

    clipboard.leave().await;
    bus.stop().await;
}

/// A session costs the hub no more decisions and records than a session
/// may cause: the refusal that takes it past that closes it, the close is
/// recorded as a refusal of the session itself, and another session of the
/// same end's is untouched.
#[tokio::test]
async fn a_session_that_causes_more_refusals_than_a_session_may_is_closed_and_the_close_recorded() {
    let most = 2;
    let bus = Bus::with_inboxes(
        &[Daemon::Clipboard],
        Inboxes {
            most_refusals: most,
            ..Inboxes::default()
        },
    )
    .await;
    let clipboard = bus.join(Daemon::Clipboard).await;
    let bystander = bus.join(Principal::User).await;
    let refused_secret = RefusedWhat::Request {
        name: "SecretGet",
        server: Daemon::Secrets,
    };

    // As many as a session may cause, each refused and the session going
    // on; then one more, refused as the others were.
    for _ in 0..=most {
        let refused = clipboard
            .ask(&secret(), SecurityLevel::Internal, WITHIN)
            .await
            .unwrap_err();
        assert!(
            matches!(
                refused,
                AskError::Refused {
                    refusal: Refusal::Unauthorized,
                    ..
                }
            ),
            "{refused:?}"
        );
        let recorded = bus.hub.refused().await.expect("a refusal");
        assert_eq!(recorded.what, refused_secret);
    }

    // The session is closed for the last one, and the close recorded.
    let closed = bus.hub.refused().await.expect("the close");
    assert_eq!(closed.what, RefusedWhat::Session { refusals: most + 1 });
    assert_eq!(closed.principal, Some(Principal::Daemon(Daemon::Clipboard)));
    let ended = tokio::time::timeout(WITHIN, clipboard.closed())
        .await
        .expect("the session ends");
    assert!(
        matches!(
            ended,
            SessionOutcome::Closed {
                peer_initiated: true
            }
        ),
        "{ended:?}"
    );

    // Another end's session is its own: it is still asked and refused, not
    // closed.
    let absent = bystander
        .ask(&secret(), SecurityLevel::Internal, WITHIN)
        .await
        .unwrap_err();
    assert!(
        matches!(
            absent,
            AskError::Refused {
                refusal: Refusal::ServerAbsent,
                ..
            }
        ),
        "{absent:?}"
    );

    bystander.leave().await;
    bus.stop().await;
}

/// An end dials as a principal or not at all: a key the hub issued nobody
/// is admitted under no name and at no level, so an end that cannot read
/// the user's key (a daemon, once confined) cannot ask as the user.
#[tokio::test]
async fn a_key_the_hub_did_not_issue_is_admitted_nowhere() {
    let bus = Bus::with(&[Daemon::Clipboard]).await;
    let issued = bus.key(Principal::User);

    let (own, _) = keys::generate().expect("a key of its own making");
    bus.put(Principal::User, &own);
    assert!(bus.refuses(Principal::User).await);

    bus.put(Principal::User, &issued);
    bus.join(Principal::User).await.leave().await;
    bus.stop().await;
}

/// The user runs commands at once: each has its session, and one that
/// joins ends no other. A daemon is one process and holds one.
#[tokio::test]
async fn the_user_holds_a_session_for_each_command_run_at_once() {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let snippets = bus.join(Daemon::Snippets).await;
    let first = bus.join(Principal::User).await;
    let second = bus.join(Principal::User).await;
    assert_eq!(
        first.daemon_id(),
        second.daemon_id(),
        "both are the user: one key, one id"
    );

    let serving = tokio::spawn(async move {
        for _ in 0..2 {
            own(&snippets)
                .await
                .reply(&Reply::SnippetAdd { success: true })
                .await
                .expect("replied");
        }
        snippets
    });
    // The first, asking after the second joined, is still in session.
    for cli in [&first, &second] {
        let reply = cli
            .ask(&add(), SecurityLevel::Internal, WITHIN)
            .await
            .expect("answered");
        assert!(matches!(*reply, Reply::SnippetAdd { success: true }));
    }

    first.leave().await;
    second.leave().await;
    serving.await.expect("the daemon's task").leave().await;
    bus.stop().await;
}

/// Key rotation reaches a running daemon. The dialler's own task receives
/// `KeyRotationPending`, dials under the new key and replaces the session.
/// The daemon id changes with the key, `finalize_rotation` leaves the new
/// session open, and the old key is refused afterwards.
#[tokio::test]
async fn a_daemon_in_session_dials_again_under_its_rotated_key_and_serves_from_there() {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let snippets = Arc::new(bus.join(Daemon::Snippets).await);
    let before = snippets.daemon_id();
    let key_before = bus.key(Daemon::Snippets);
    let cli = bus.join(Principal::User).await;

    let serving = {
        let snippets = Arc::clone(&snippets);
        tokio::spawn(async move {
            let asked = own(&snippets).await;
            let under = snippets.daemon_id();
            asked
                .reply(&Reply::SnippetAdd { success: true })
                .await
                .expect("replied");
            under
        })
    };

    let new_pubkey = bus
        .hub
        .begin_rotation(Daemon::Snippets)
        .await
        .expect("begun");
    bus.rotate_to(Daemon::Snippets, new_pubkey, &snippets, before)
        .await;

    assert!(bus.hub.finalize_rotation(Daemon::Snippets));
    let reply = cli
        .ask(&add(), SecurityLevel::Internal, WITHIN)
        .await
        .expect("answered after the rotation ended");
    assert!(matches!(*reply, Reply::SnippetAdd { success: true }));
    let under = serving.await.expect("the daemon's task");
    assert_ne!(
        under, before,
        "its id is its key's, and its key is the new one"
    );
    assert_eq!(bus.hub.connected(), [Daemon::Snippets]);

    // The registry no longer admits the old key.
    let rotated = bus.key(Daemon::Snippets);
    bus.put(Daemon::Snippets, &key_before);
    assert!(bus.refuses(Daemon::Snippets).await);
    bus.put(Daemon::Snippets, &rotated);

    cli.leave().await;
    Arc::try_unwrap(snippets)
        .expect("the daemon's task is done")
        .leave()
        .await;
    bus.stop().await;
}

/// A daemon that announced itself is announced again by its dialler on
/// the session taken under a rotated key, with the same announcement and
/// under the id of the new key: the hub's application holds, for the id a
/// daemon has now, what the daemon stated of itself.
#[tokio::test]
async fn a_daemon_is_announced_again_under_its_rotated_key_with_what_it_announced_before() {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let snippets = bus.join(Daemon::Snippets).await;
    let before = snippets.daemon_id();
    let announcement = DaemonAnnouncement {
        incarnation: Incarnation::new(),
        version: "1.2.3".parse().expect("a build identifier"),
        capabilities: sesame_types::v1::BusCapabilities::new([
            sesame_types::v1::BusCapability::Snippets,
        ])
        .unwrap(),
        confinement: Confinement::UnitOnly,
        process: sesame_types::v1::ProcessEnforcement {
            transport_io: sesame_types::v1::TransportIo::Ring,
            user_namespace: sesame_types::v1::UserNamespace::Private { mapped: 1 },
            #[cfg(unix)]
            custody_home: Some(
                sesame_types::v1::exact::NativePath::new(
                    <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"/\xff"),
                )
                .unwrap(),
            ),
            #[cfg(not(unix))]
            custody_home: Some(sesame_types::v1::exact::NativePath::new("/home/alice").unwrap()),
            // A daemon the user's manager runs: every unit and helper
            // protection off, carried as the announcement states them.
            unit_unenforced: sesame_types::v1::UnitProtections::ALL,
            process_unenforced: sesame_types::v1::ProcessProtections::EMPTY,
            helper_unenforced: sesame_types::v1::HelperProtections::ALL,
        },
    };
    snippets
        .announce_started(announcement.clone())
        .await
        .expect("announced");
    let told = bus.hub.told().await.expect("told");
    let Event::DaemonStarted {
        daemon_id,
        announcement: first,
    } = &*told.event
    else {
        panic!("{:?}", told.event)
    };
    assert_eq!((told.publisher, *daemon_id), (Daemon::Snippets, before));
    assert_eq!(*first, announcement);

    let new_pubkey = bus
        .hub
        .begin_rotation(Daemon::Snippets)
        .await
        .expect("begun");
    bus.rotate_to(Daemon::Snippets, new_pubkey, &snippets, before)
        .await;

    let told = tokio::time::timeout(WITHIN, bus.hub.told())
        .await
        .expect("announced again")
        .expect("told");
    let Event::DaemonStarted {
        daemon_id,
        announcement: again,
    } = &*told.event
    else {
        panic!("{:?}", told.event)
    };
    assert_eq!(*daemon_id, snippets.daemon_id());
    assert_ne!(*daemon_id, before);
    assert_eq!(*again, announcement);

    snippets.announce_stopped().await.unwrap();
    let stopped = tokio::time::timeout(WITHIN, bus.hub.told())
        .await
        .unwrap()
        .unwrap();
    let Event::DaemonStopped { daemon_id, reason } = *stopped.event else {
        panic!("expected stop announcement");
    };
    assert_eq!(daemon_id, snippets.daemon_id());
    assert_eq!(reason, sesame_types::v1::DaemonStop::Shutdown);

    snippets.leave().await;
    bus.stop().await;
}

/// A request the hub carried to a daemon before its key rotation is
/// answered after the swap, on the session it arrived on. The hub closes
/// that session only once the answer is in, and carries the next request
/// to the session under the new key. The daemon is not in `asked` while
/// the rotation happens: the dialler's own task performs it.
#[tokio::test]
async fn a_request_in_flight_when_its_daemons_key_is_rotated_is_answered_and_the_next_goes_to_the_new_session()
 {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let snippets = bus.join(Daemon::Snippets).await;
    let before = snippets.daemon_id();
    let cli = Arc::new(bus.join(Principal::User).await);
    let asking = |cli: &Arc<Dialler>| {
        let cli = Arc::clone(cli);
        tokio::spawn(async move { cli.ask(&add(), SecurityLevel::Internal, WITHIN).await })
    };
    let added = Reply::SnippetAdd { success: true };

    let first = asking(&cli);
    // Taken and held unanswered across the rotation.
    let in_flight = own(&snippets).await;

    let new_pubkey = bus
        .hub
        .begin_rotation(Daemon::Snippets)
        .await
        .expect("begun");
    bus.rotate_to(Daemon::Snippets, new_pubkey, &snippets, before)
        .await;

    in_flight
        .reply(&added)
        .await
        .expect("replied on the session the request arrived on");
    let reply = first
        .await
        .expect("the asker's task")
        .expect("the request in flight at the swap is answered");
    assert!(matches!(*reply, Reply::SnippetAdd { success: true }));

    // The next request arrives on the session under the new key. `asked`
    // also reads the session before until the hub has closed it.
    let next = asking(&cli);
    own(&snippets).await.reply(&added).await.expect("replied");
    next.await
        .expect("the asker's task")
        .expect("answered from the new session");

    // Nothing is left under the key before: finalizing closes no session
    // the daemon still needs.
    assert!(bus.hub.finalize_rotation(Daemon::Snippets));
    let after = asking(&cli);
    own(&snippets).await.reply(&added).await.expect("replied");
    after
        .await
        .expect("the asker's task")
        .expect("answered after the rotation ended");
    assert_eq!(bus.hub.connected(), [Daemon::Snippets]);

    Arc::try_unwrap(cli)
        .expect("the askers are done")
        .leave()
        .await;
    snippets.leave().await;
    bus.stop().await;
}

#[tokio::test]
async fn cancelled_answers_on_retired_and_current_sessions_do_not_replay_requests() {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let snippets = bus.join(Daemon::Snippets).await;
    let cli = bus.join(Principal::User).await;
    let ask = || {
        let client = cli.clone();
        tokio::spawn(async move { client.ask(&add(), SecurityLevel::Internal, WITHIN).await })
    };
    tokio::time::timeout(WITHIN, async {
        let first = ask();
        let retired = own(&snippets).await;
        let before = snippets.daemon_id();
        let key = bus.hub.begin_rotation(Daemon::Snippets).await.unwrap();
        bus.rotate_to(Daemon::Snippets, key, &snippets, before)
            .await;
        let second = ask();
        let current = own(&snippets).await;
        for (asked, waiting) in [(current, second), (retired, first)] {
            assert_eq!(asked.request().name(), "SnippetAdd");
            drop(asked);
            assert!(matches!(waiting.await.unwrap(), Err(AskError::LetGo)));
        }
        assert!(bus.hub.finalize_rotation(Daemon::Snippets));
        let request = Request::from(SnippetsRequest::SnippetList { profile: work() });
        let serve = async {
            let asked = own(&snippets).await;
            assert_eq!(asked.request().name(), "SnippetList");
            asked
                .reply(&Reply::SnippetList { snippets: vec![] })
                .await
                .unwrap();
        };
        let (reply, ()) = tokio::join!(cli.ask(&request, SecurityLevel::Internal, WITHIN), serve);
        assert!(matches!(&*reply.unwrap(), Reply::SnippetList { snippets } if snippets.is_empty()));
    })
    .await
    .unwrap();
    cli.leave().await;
    snippets.leave().await;
    bus.stop().await;
}

/// Long enough for a request to reach its daemon's session unread, so the
/// first wait for it is dropped while it is read. A request later than this
/// is still served: the test then shows less, and does not fail.
const ARRIVED: Duration = Duration::from_millis(100);

/// Await what `wait` waits for as an event loop does whose other sources
/// keep winning: each wait is dropped after it was polled once more than
/// the one before, so the first is dropped at its first suspension and one
/// is at last left to finish.
async fn interrupted<T>(mut wait: impl AsyncFnMut() -> T) -> T {
    tokio::time::timeout(WITHIN, async {
        for polls in 1_u32.. {
            let mut left = polls;
            let mut waiting = std::pin::pin!(wait());
            let found = std::future::poll_fn(|cx| {
                if let std::task::Poll::Ready(found) = waiting.as_mut().poll(cx) {
                    return std::task::Poll::Ready(Some(found));
                }
                left -= 1;
                if left == 0 {
                    return std::task::Poll::Ready(None);
                }
                std::task::Poll::Pending
            });
            // A poll not woken again is given up on, and the wait dropped.
            if let Ok(Some(found)) = tokio::time::timeout(Duration::from_millis(20), found).await {
                return found;
            }
        }
        unreachable!("the polls are unbounded")
    })
    .await
    .expect("found within the time")
}

/// A request stays the daemon's while a wait for it is dropped at any
/// point, its decoding included: it is served once, and in its order.
#[tokio::test]
async fn a_request_survives_every_wait_for_it_that_is_dropped() {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let snippets = bus.join(Daemon::Snippets).await;
    let cli = bus.join(Principal::User).await;
    for request in [
        add(),
        SnippetsRequest::SnippetList { profile: work() }.into(),
    ] {
        let serve = async {
            tokio::time::sleep(ARRIVED).await;
            let asked = interrupted(async || own(&snippets).await).await;
            assert_eq!(asked.request().name(), request.name());
            asked
                .reply(&Reply::SnippetAdd { success: true })
                .await
                .expect("replied");
        };
        let (reply, ()) = tokio::join!(cli.ask(&request, SecurityLevel::Internal, WITHIN), serve);
        assert!(matches!(
            *reply.expect("answered, not let go of"),
            Reply::SnippetAdd { success: true }
        ));
    }
    cli.leave().await;
    snippets.leave().await;
    bus.stop().await;
}

/// A request this end does not serve is refused with why, whatever becomes
/// of the wait that read it.
#[tokio::test]
async fn a_refusal_is_sent_though_the_wait_that_made_it_is_dropped() {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let snippets = bus.join(Daemon::Snippets).await;
    let cli = bus.join(Principal::User).await;
    let request = add();
    let reading = async {
        tokio::time::sleep(ARRIVED).await;
        interrupted(async || snippets.asked::<InputRequest>().await).await
    };
    let refused = tokio::select! {
        refused = cli.ask(&request, SecurityLevel::Internal, WITHIN) => refused,
        _ = reading => panic!("another daemon's request is served"),
    };
    assert!(
        matches!(
            refused,
            Err(AskError::Refused {
                refusal: Refusal::NotServed,
                ..
            })
        ),
        "{:?}",
        refused.map(|reply| reply.name())
    );
    cli.leave().await;
    snippets.leave().await;
    bus.stop().await;
}

/// Every event published is read, once and in order, though the waits for
/// it are dropped at every point, before and across a key rotation.
#[tokio::test]
async fn events_survive_every_wait_for_them_that_is_dropped_and_a_rotation() {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let snippets = bus.join(Daemon::Snippets).await;
    let before = snippets.daemon_id();
    let mut events = snippets
        .events(&["LayerChanged"], WITHIN)
        .await
        .expect("subscribed");
    for name in ["one", "two", "three"] {
        bus.hub
            .publish(&layer(name), SecurityLevel::Internal)
            .await
            .expect("published");
    }
    let read = async |events: &mut sesame_bus::v1::dialler::Events<'_>| {
        let read = interrupted(async || events.next().await).await;
        let read = read.expect("the subscription goes on").expect("decoded");
        let Event::LayerChanged { to, .. } = &*read.event else {
            panic!("{:?}", read.event);
        };
        to.as_str().to_owned()
    };
    assert_eq!(read(&mut events).await, "one");

    let key = bus.hub.begin_rotation(Daemon::Snippets).await.unwrap();
    bus.rotate_to(Daemon::Snippets, key, &snippets, before)
        .await;
    // Held by the subscription on the session before.
    assert_eq!(read(&mut events).await, "two");
    assert_eq!(read(&mut events).await, "three");

    drop(events);
    snippets.leave().await;
    bus.stop().await;
}

/// An event subscription follows its dialler across a key rotation: an
/// event published after the swap is read from the same `Events`.
#[tokio::test]
async fn a_subscription_follows_its_dialler_to_the_session_under_the_rotated_key() {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let snippets = bus.join(Daemon::Snippets).await;
    let before = snippets.daemon_id();
    let mut events = snippets
        .events(&["KeyRotationComplete"], WITHIN)
        .await
        .expect("subscribed");

    let new_pubkey = bus
        .hub
        .begin_rotation(Daemon::Snippets)
        .await
        .expect("begun");
    bus.rotate_to(Daemon::Snippets, new_pubkey, &snippets, before)
        .await;
    // The session before carries nothing and the hub has closed it, or is
    // closing it: finalizing leaves only the new one.
    assert!(bus.hub.finalize_rotation(Daemon::Snippets));

    let complete = Event::KeyRotationComplete {
        principal: Daemon::Snippets.into(),
    };
    let read = tokio::time::timeout(WITHIN, async {
        // Published until the subscription is registered on the new
        // session, which `next` does when it sees the swap.
        let mut next = std::pin::pin!(events.next());
        loop {
            bus.hub
                .publish(&complete, SecurityLevel::Internal)
                .await
                .expect("published");
            tokio::select! {
                read = &mut next => break read,
                () = tokio::task::yield_now() => {}
            }
        }
    })
    .await
    .expect("an event after the swap")
    .expect("the subscription goes on")
    .expect("decoded");
    assert!(
        matches!(*read.event, Event::KeyRotationComplete { .. }),
        "{:?}",
        read.event
    );

    drop(events);
    snippets.leave().await;
    bus.stop().await;
}

/// `Hub::finalize_rotation` closes a session that is still under the old
/// key. Sessions of other principals are unaffected.
#[tokio::test]
async fn a_session_still_under_the_key_before_is_closed_when_its_rotation_ends() {
    let bus = Bus::with(&[Daemon::Clipboard, Daemon::Snippets]).await;
    // No `KeyRotationPending` is published, so this dialler never re-dials.
    let stale = bus.join(Daemon::Clipboard).await;
    let bystander = bus.join(Daemon::Snippets).await;

    bus.hub
        .begin_rotation(Daemon::Clipboard)
        .await
        .expect("begun");
    assert!(bus.hub.finalize_rotation(Daemon::Clipboard));
    let ended = tokio::time::timeout(WITHIN, stale.closed())
        .await
        .expect("the session under the key before ends");
    assert!(
        matches!(
            ended,
            SessionOutcome::Closed {
                peer_initiated: true
            }
        ),
        "{ended:?}"
    );

    // The snippets daemon's key was not rotated, so its session stays open.
    // `ProfileList` is not a request snippets may ask: an `Unauthorized`
    // refusal proves the hub still answers on that session.
    let answered = bystander
        .ask(&HubRequest::ProfileList.into(), SecurityLevel::Open, WITHIN)
        .await;
    assert!(
        matches!(
            answered,
            Err(AskError::Refused {
                refusal: Refusal::Unauthorized,
                ..
            })
        ),
        "{answered:?}"
    );

    bystander.leave().await;
    bus.stop().await;
}

/// A daemon that dials again takes its name's session: requests it serves
/// go to the new one.
#[tokio::test]
async fn a_daemon_that_dials_again_replaces_the_session_it_had() {
    let bus = Bus::with(&[Daemon::Snippets]).await;
    let first = bus.join(Daemon::Snippets).await;
    let second = bus.join(Daemon::Snippets).await;
    first.closed().await;
    let cli = bus.join(Principal::User).await;

    let serving = tokio::spawn(async move {
        own(&second)
            .await
            .reply(&Reply::SnippetAdd { success: true })
            .await
            .expect("replied");
        second
    });
    let reply = cli
        .ask(&add(), SecurityLevel::Internal, WITHIN)
        .await
        .expect("answered by the new session");
    assert!(matches!(*reply, Reply::SnippetAdd { success: true }));
    assert_eq!(bus.hub.connected(), [Daemon::Snippets]);

    cli.leave().await;
    serving.await.expect("the daemon's task").leave().await;
    bus.stop().await;
}
