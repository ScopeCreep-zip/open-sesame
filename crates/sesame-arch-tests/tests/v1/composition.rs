//! Admission/authority guards exercise Rust syntax rather than textual needles.
use sesame_arch_tests::v1::anti_seams;
use std::path::Path;

fn codec_findings(source: &str) -> Vec<(String, usize)> {
    anti_seams::inspect_source(Path::new("codec.rs"), "sesame-bus", source)
        .unwrap()
        .into_iter()
        .map(|finding| (finding.rule, finding.line))
        .collect()
}

#[test]
fn only_binary_entry_wiring_can_create_governance() {
    let source = r"
        use sesame_types::v1::exact::driver::Governance as Owner;
        fn main() { application::main(Owner::start()) }
        fn handler() { let create = Owner::start; }
        impl Service { fn main() { Owner::start(); } }
    ";
    assert_eq!(
        codec_findings(source),
        [3, 4, 5].map(|line| ("governance-root".into(), line))
    );
    let findings = anti_seams::inspect_source(Path::new("src/main.rs"), "service", source).unwrap();
    assert_eq!(findings.iter().map(|d| d.line).collect::<Vec<_>>(), [4, 5]);
    let duplicate = "fn main() { run(Governance::start(), Governance::start()) }";
    let findings =
        anti_seams::inspect_source(Path::new("src/main.rs"), "service", duplicate).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "governance-root");
}

#[test]
fn byte_limits_cannot_be_selected_at_codec_calls() {
    let source = r"
        use sesame_types::v1::archive::encode_public as publish;
        fn store() {
            publish(&value, 4 * 1024);
            exact::encode_bounded(&value, 512);
            record::read(&bytes, 123);
            exact::encode_into(&scope, &value, &mut bytes);
            const SIZE: usize = 99;
            publish(&value, SIZE);
            exact::encode_bounded(&value, other::CAP);
            archive::commitment(&value, allowance);
        }
        fn scoped(budget: &sesame_types::v1::exact::driver::Scope<'_, Data>, owner: &sesame_types::v1::exact::driver::Governance) {
            publish(budget, &value);
            archive::commitment(&owner.scope(), &value);
        }
    ";
    assert_eq!(
        codec_findings(source),
        [4, 5, 6, 9, 10, 11].map(|line| ("literal-codec-limit".into(), line))
    );
}

#[test]
fn equal_sized_contracts_cannot_share_authority() {
    let source = r"
        use sesame_types::v1::exact::driver::Contract as Budget;
        use other::STATE_FRAME_BYTES as ALLOWANCE;
        impl Budget for Plan { const BYTES: usize = Journal::BYTES - 1; }
        impl Budget for State { const BYTES: usize = ALLOWANCE; }
        impl Budget for Frame { const BYTES: usize = 16 * 1024 - 1; }
        impl Budget for Other { const BYTES: usize = Journal::CAP; }
        const COPY: usize = Other::BYTES;
        impl Budget for Alias { const BYTES: usize = COPY; }
    ";
    assert_eq!(
        codec_findings(source),
        [4, 5, 7, 9].map(|line| ("borrowed-codec-limit".into(), line))
    );
}

#[test]
fn a_message_bytes_call_cannot_supply_a_frame_limit() {
    let source = r"
        use sesame_types::v1::exact::driver::Contract;
        impl Contract for Frame {
            const BYTES: usize = ::sesame_types::v1::exact::driver::message_bytes(
                ::rekindle_transport_ipc::v4::wire::constants::MAX_MESSAGE_LEN
            );
        }
    ";
    assert_eq!(codec_findings(source), [("borrowed-codec-limit".into(), 4)]);
    for changed in [
        source.replace("::rekindle_transport_ipc", "other"),
        source.replace("::sesame_types", "other"),
        source.replace("MAX_MESSAGE_LEN", "MAX_MESSAGE_LEN - 1"),
        source.replace("message_bytes", "arbitrary"),
    ] {
        assert_eq!(
            codec_findings(&changed),
            [("borrowed-codec-limit".into(), 4)]
        );
    }
}

#[test]
fn only_a_declared_transport_can_supply_a_frame_limit() {
    let source = r"
        use sesame_types::v1::exact::driver::{Contract, TransportCeiling as Transport};
        impl Transport for Frame { const MESSAGE_BYTES: u32 = 4096; }
        impl Contract for Frame { const BYTES: usize = <Self as Transport>::LIMIT; }
        impl Contract for Other { const BYTES: usize = <Frame as Transport>::LIMIT; }
        impl Contract for Fake { const BYTES: usize = <Self as unrelated::Transport>::LIMIT; }
        impl Contract for Missing { const BYTES: usize = <Self as Transport>::LIMIT; }
    ";
    assert_eq!(
        codec_findings(source),
        [5, 6, 7].map(|line| ("borrowed-codec-limit".into(), line))
    );
}

#[test]
fn projected_limits_refuse_workspace_sources_and_overrides() {
    let source = r"
        use sesame_types::v1::exact::driver::{TransportCeiling as Grant, JsonEnvelope as Json};
        use crate::LOCAL as Alias;
        use core::primitive::u32::MAX as External;
        impl Grant for Literal { const MESSAGE_BYTES: u32 = 1024; }
        impl Grant for Native { const MESSAGE_BYTES: u32 = External; }
        impl Grant for Borrowed { const MESSAGE_BYTES: u32 = Alias; }
        impl Grant for Cast { const MESSAGE_BYTES: u32 = <Other as Contract>::BYTES as u32; }
        impl Grant for Unknown { const MESSAGE_BYTES: u32 = missing::MAX; }
        impl Grant for Computed { const MESSAGE_BYTES: u32 = 2 * 512; }
        impl Grant for Override { const MESSAGE_BYTES: u32 = 1; const LIMIT: usize = 8192; }
        impl Json for Envelope { const LIMIT: usize = 1; }
        impl Json for Shared { const OVERHEAD: usize = Other::BYTES; }
        impl Json for Own { const OVERHEAD: usize = 8 * 1024; }
        impl unrelated::Grant for Other { const MESSAGE_BYTES: u32 = Alias; const LIMIT: usize = 1; }
        const LOCAL: u32 = 1024;
    ";
    assert_eq!(
        codec_findings(source),
        [7, 8, 9, 11, 12, 13].map(|line| ("borrowed-codec-limit".into(), line))
    );
}

#[test]
fn manually_implemented_clone_preserves_a_codec_receiver() {
    let source = r"
        use core::clone::Clone as Duplicate;
        struct Writer;
        impl Duplicate for Writer { fn clone(&self) -> Self { Writer } }
        impl Writer { fn write(&self) { wire::reply(bytes); } }
        async fn send(writer: Writer) { writer.clone().write(); }
    ";
    assert_eq!(codec_findings(source), [("async-codec".into(), 5)]);
}

#[test]
fn async_calls_require_the_driver_even_in_nested_closures() {
    let source = r"
        use sesame_types::v1::exact as binary;
        async fn read(scope: &binary::driver::Scope<'_, Data>) {
            binary::decode(&scope, bytes);
            scope.run(deadline, |s| binary::decode(s, bytes)).await;
            scope.run(archive::decode(timer), |s| async { exact::encode(s, value) });
        }
        impl Client {
            fn schedule() { spawn(async move { record::read(bytes); }); }
            async fn send() { let f = || archive::write(writer, value); }
            async fn receive(owner: &binary::driver::Governance) {
                use crate::v1::wire::reply as answer;
                answer(bytes);
                wire::carried(bytes);
                wire::publication(bytes);
                wire::request(bytes);
                wire::event(bytes);
                wire::encode(kind, value);
                unrelated.run(timer, |ignored| wire::reply(bytes));
                owner.scope().run(timer, |scope| archive::encode_public(scope, data));
                archive::string_fields(scope, data, fields);
                owner.scope().run(timer, |s| archive::string_fields(s, data, fields));
                archive::frame(scope, data);
                owner.scope().run(timer, |s| archive::frame(s, data));
            }
        }
    ";
    assert_eq!(
        codec_findings(source),
        [4, 6, 6, 9, 10, 13, 14, 15, 16, 17, 18, 19, 21, 23]
            .map(|line| ("async-codec".into(), line))
    );
}

#[test]
fn inspecting_a_scoped_record_is_a_decode_even_through_an_alias() {
    let source = r"
        use sesame_types::v1::exact::driver::{Scope as Grant, Governance};
        struct Other;
        impl Other { fn inspect(&self, bytes: &[u8], read: Callback) {} }
        fn wrapped(grant: &Grant<'_, Data>) { grant.inspect(bytes, read); }
        async fn receive(owner: &Governance, grant: &Grant<'_, Data>, other: &Other) {
            grant.inspect(bytes, read);
            Grant::inspect(grant, bytes, read);
            owner.scope::<Data>().inspect(bytes, read);
            wrapped(grant);
            other.inspect(bytes, read);
            grant.run(timer, |turn| turn.inspect(bytes, read)).await;
        }
    ";
    assert_eq!(
        codec_findings(source),
        [5, 7, 8, 9].map(|line| ("async-codec".into(), line))
    );
}

#[test]
fn adapter_authority_follows_the_owner_and_ends_at_shadowing() {
    let source = r"
        use sesame_types::v1::exact::driver::Governance as Owner;
        async fn task(client: Client, fake: exact::driver::Scope, owner: Owner) {
            let budget = client.owner.scope();
            budget.run(timer, |s| relay(s)).await;
            fake.run(timer, |s| wire::reply(s, bytes)).await;
            client.scope().run(timer, |s| wire::event(s, bytes)).await;
            { let owner = client; owner.scope().run(timer, |s| hidden(s)).await; }
            owner.scope().run(timer, |s| archive::encode_public(s, data)).await;
            archive::encode_public(&client.scope(), data);
        }
        struct Client { owner: std::sync::Arc<Owner> }
        fn relay(s: &sesame_types::v1::exact::driver::Scope) { wire::reply(s, bytes); }
        fn hidden(s: Fake) { wire::request(s, bytes); }
    ";
    assert_eq!(
        codec_findings(source),
        [
            ("async-codec".into(), 6),
            ("async-codec".into(), 7),
            ("literal-codec-limit".into(), 10),
            ("async-codec".into(), 10),
            ("async-codec".into(), 14),
        ]
    );
}

#[test]
fn synchronous_record_boundaries_require_a_scope_even_without_a_visible_task() {
    let source = r"
        use sesame_storage_protocol::v1::{self as helper, HelperRequest as Request};
        use helper::call as exchange;
        fn handle() { Request::decode(frame); }
        fn custody() { exchange(send, id, request); }
        fn hello() { helper::negotiate(send, id, version, caps); }
        fn admitted(scope: &sesame_types::v1::exact::driver::Scope<'_, Request>, rpc: &helper::HelperRpc<'_>) {
            Request::decode(scope, frame);
            exchange(rpc, send, id, request);
            exchange(scope, send, id, request);
            Request::decode(rpc, frame);
        }
        fn unrelated() { local::call(value); }
        impl sesame_types::v1::exact::Payload for Request { type Storage = Vec<u8>; }
    ";
    assert_eq!(
        codec_findings(source),
        [4, 5, 6, 10, 11].map(|line| ("unscoped-record".into(), line))
    );
}

#[test]
fn response_capacity_must_narrow_an_existing_scope() {
    let source = r"
        use sesame_types::v1::exact::driver::Scope;
        impl sesame_types::v1::exact::Payload for Response { type Storage = Vec<u8>; }
        fn send(answer: Response, scope: &Scope<'_, Response>, capacity: usize) {
            answer.encode(capacity);
            answer.encode(32);
            answer.encode(&scope.within_transport(capacity));
            answer.encode(&foreign.within_transport(capacity));
        }
        impl Scope<'_, Response> {
            fn within_transport(self, _: usize) -> Self { self }
        }
    ";
    assert_eq!(
        codec_findings(source),
        [5, 6, 8].map(|line| ("literal-codec-limit".into(), line))
    );
    assert_eq!(
        codec_findings(&source.replace("within_transport", "narrow")),
        codec_findings(source)
    );
}

#[test]
fn transport_narrowing_cannot_import_a_static_allowance() {
    let source = r"
        use sesame_types::v1::exact::driver::Scope;
        use sesame_storage_protocol::v1::HelperRpc as Rpc;
        use other::HANDOFF as grant;
        impl Scope<'_, Frame> { fn lower(self, _: usize) -> Self { self } }
        impl Rpc<'_> { fn send(self, _: usize) -> Self { self } }
        fn serve(scope: Scope<'_, Frame>, rpc: Rpc<'_>, socket: Socket) {
            let copied: usize = grant;
            let actual = socket.capacity();
            scope.lower(copied);
            scope.lower(Other::BYTES - 1);
            scope.lower(4096);
            scope.lower(actual);
            rpc.send(grant);
            rpc.send(socket.capacity());
            socket.lower(grant);
            { let copied = socket.capacity(); scope.lower(copied); }
            Scope::lower(scope, grant);
        }
        mod other { pub const HANDOFF: usize = 4096; }
        impl Other { const BYTES: usize = 32; }
    ";
    assert_eq!(
        codec_findings(source),
        [10, 11, 12, 14, 18].map(|line| ("borrowed-codec-limit".into(), line))
    );
}

#[test]
fn a_grant_tracks_declared_constants_and_scope_reads_without_guessing_unbound_names() {
    let source = r"
        use sesame_types::v1::exact::driver::Scope;
        impl Scope<'_, Frame> { fn cap(self, _: usize) -> Self { self } }
        fn serve(scope: Scope<'_, Frame>, other: Scope<'_, Different>, socket: Socket) {
            let from_contract = other.bytes();
            scope.cap(from_contract);
            scope.cap(socket.bytes());
            scope.cap(unresolved);
            scope.cap(external::runtime_value);
            scope.cap(forwarded());
            scope.cap(usize::from(COUNT));
            { let COUNT = socket.capacity(); scope.cap(COUNT); }
        }
        const COUNT: u16 = 8;
        fn forwarded() -> usize { next() }
        fn next() -> usize { usize::from(COUNT) }
    ";
    assert_eq!(
        codec_findings(source),
        [6, 10, 11].map(|line| ("borrowed-codec-limit".into(), line))
    );
}

#[test]
fn grants_track_static_items_lexical_constants_and_explicit_returns() {
    let source = r"
        use sesame_types::v1::exact::driver::Scope;
        impl Scope<'_, Frame> { fn cap(self, _: usize) -> Self { self } }
        static LIMIT: usize = 1024;
        fn direct() -> usize { return LIMIT; }
        fn early() -> usize { if condition { return direct(); } socket.capacity() }
        fn runtime() -> usize { let f = || { return LIMIT; }; socket.capacity() }
        fn serve(s: Scope<'_, Frame>, socket: Socket) {
            s.cap(LIMIT);
            s.cap(early());
            s.cap(runtime());
            { s.cap(LOCAL); const LOCAL: usize = 42; }
            s.cap(LOCAL);
            s.cap(socket.capacity() - LIMIT);
            s.cap(std::cmp::min(socket.capacity(), LIMIT));
            s.cap(direct());
            s.cap(COUNTER.load(Relaxed));
        }
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        fn unrelated(s: Scope<'_, Frame>) { s.cap(LOCAL); }
    ";
    assert_eq!(
        codec_findings(source),
        [9, 10, 12, 16].map(|line| ("borrowed-codec-limit".into(), line))
    );
}

#[test]
fn grants_follow_reassignment_and_parameters_across_wrappers() {
    let source = r"
        use sesame_types::v1::exact::driver::Scope;
        impl Scope<'_, Frame> { fn cap(self, _: usize) -> Self { self } }
        fn lower(s: Scope<'_, Frame>, allowance: usize) { s.cap(allowance); }
        fn forward(s: Scope<'_, Frame>, n: usize) { lower(s, n); }
        fn serve(s: Scope<'_, Frame>, socket: Socket) {
            let mut grant = socket.capacity();
            s.cap(grant);
            grant = LIMIT;
            s.cap(grant);
            forward(s, LIMIT);
            s.cap(if active { LIMIT } else { socket.capacity() });
        }
        const LIMIT: usize = 1024;
    ";
    assert_eq!(
        codec_findings(source),
        [10, 11, 12].map(|line| ("borrowed-codec-limit".into(), line))
    );
    assert_eq!(
        codec_findings(&source.replace("forward(s, LIMIT)", "forward(s, socket.capacity())")),
        [10, 12].map(|line| ("borrowed-codec-limit".into(), line))
    );
}

#[test]
fn fixed_grants_identify_each_supplier_and_follow_loop_back_edges() {
    let source = r"
        use sesame_types::v1::exact::driver::Scope;
        impl Scope<'_, Frame> { fn cap(self, _: usize) -> Self { self } }
        impl Client { fn apply(&self, s: Scope<'_, Frame>, n: usize) { s.cap(n - 1); } }
        fn forward(c: Client, s: Scope<'_, Frame>, n: usize) { c.apply(s, n); }
        fn task(c: Client, s: Scope<'_, Frame>, socket: Socket) {
            forward(c, s, socket.capacity());
            forward(c, s, 32);
            c.apply(s, 64);
            let mut a = socket.capacity();
            let mut b = socket.capacity();
            s.cap(a);
            loop {
                s.cap(a);
                a = b;
                b = 1024;
                let mut a = socket.capacity();
                s.cap(a);
                a = 128;
            }
        }
    ";
    for header in ["loop", "while ready()", "for _ in items"] {
        assert_eq!(
            codec_findings(&source.replace("loop {", &format!("{header} {{"))),
            [8, 9, 14].map(|line| ("borrowed-codec-limit".into(), line))
        );
    }
}

#[test]
fn a_numeric_argument_only_establishes_a_limit_on_a_record() {
    let source = r"
        struct Other;
        impl Other { fn encode(&self, input: usize) {} }
        fn send(other: Other) {
            other.encode(1);
            unknown().encode(2);
        }
    ";
    assert_eq!(codec_findings(source), []);
    let possible = format!(
        "{source}
        impl sesame_types::v1::exact::Payload for Frame {{ type Storage = Vec<u8>; }}
        impl Frame {{ fn encode(&self, allowance: usize) {{}} }}
    "
    );
    assert_eq!(codec_findings(&possible), [("unscoped-record".into(), 6)]);
    let task = source.replace("fn send", "async fn send");
    assert_eq!(codec_findings(&task), []);
    let wrapped = task
        .replace("input: usize) {}", "input: usize) { wire::reply(bytes); }")
        .replace("other.encode(1);", "");
    let findings = anti_seams::inspect_source(Path::new("task.rs"), "sample", &wrapped).unwrap();
    assert_eq!(findings.iter().map(|d| d.line).collect::<Vec<_>>(), [6]);
    assert_eq!(findings[0].rule, "unresolved-codec-dispatch");
}

#[test]
fn macro_arguments_and_select_branches_keep_the_callers_bindings() {
    let source = r"
        use tokio::select as race;
        async fn task(writer: Other, scope: sesame_types::v1::exact::driver::Scope) {
            race! {
                biased;
                Some(writer) = acquire(), if wire::request(bytes) => { writer.send(); }
                _ = wait(wire::event(bytes)) => writer.log(),
                else => show!(wire::publication(bytes)),
            }
            matches!(wire::reply(bytes), Ok(_) if wire::carried(bytes));
            show!(scope.run(timer, |s| wire::reply(s, bytes)).await);
            writer.after();
        }
        async fn acquire() -> Option<Writer> { None }
        impl Writer {
            fn send(&self) { wire::event(bytes); }
            fn log(&self) { wire::event(bytes); }
            fn after(&self) { wire::event(bytes); }
        }
        impl Other {
            fn send(&self) { wire::event(bytes); }
            fn log(&self) { wire::event(bytes); }
            fn after(&self) { wire::event(bytes); }
        }
    ";
    assert_eq!(
        codec_findings(source),
        [6, 7, 8, 10, 10, 16, 22, 23].map(|line| ("async-codec".into(), line))
    );
}

#[test]
fn unknown_receivers_retain_possible_edges_without_hiding_known_dispatch() {
    let source = r"
        struct Writer;
        impl Writer {
            fn flush(&self) { wire::reply(bytes); }
            fn save(&self) { wire::event(bytes); }
            fn flush_other(&self, arg: u8) { wire::event(bytes); }
        }
        async fn task(writer: Writer) {
            unknown().flush();
            unknown().save();
            writer.save();
            unknown().flush_other();
        }
    ";
    let findings = anti_seams::inspect_source(Path::new("task.rs"), "sample", source).unwrap();
    assert_eq!(
        findings
            .iter()
            .map(|d| (d.rule.as_str(), d.line))
            .collect::<Vec<_>>(),
        [
            ("async-codec", 5),
            ("unresolved-codec-dispatch", 9),
            ("unresolved-codec-dispatch", 10)
        ]
    );
    assert!(findings[0].detail.contains("sample::Writer::save"));
    assert!(findings[1].detail.contains("flush/0"));
    assert!(findings[2].detail.contains("save/0"));
}

#[test]
fn foreign_fields_and_factory_results_never_select_local_methods() {
    let source = r"
        use std::fs::File as Handle;
        struct Store { file: Handle }
        async fn task(store: Store) {
            let file = Handle::open(path)?;
            file.flush();
            let other = store.file.try_clone().unwrap();
            other.flush();
            std::fs::OpenOptions::new().read(true).open(path)?.flush();
            acquire().and_then(|local| local.flush());
            acquire().context(message)?.flush();
        }
        fn acquire() -> Result<Writer, Error> { todo!() }
        impl Writer { fn flush(&self) { wire::reply(bytes); } }
        impl Other { fn flush(&self) { wire::event(bytes); } }
    ";
    assert_eq!(codec_findings(source), [("async-codec".into(), 14)]);
    for call in [
        "acquire().and_then(|local| local.flush());",
        "acquire().context(message)?.flush();",
    ] {
        assert_eq!(
            codec_findings(&source.replace(call, "")),
            codec_findings(source)
        );
    }
}

#[test]
fn service_exchange_requires_the_pair_after_context_and_question_mark() {
    let source = r"
        use sesame_storage_protocol::v1 as helper;
        struct Connection { scope: helper::HelperRpc<'static>, socket: std::fs::File }
        fn offered() -> anyhow::Result<Option<Connection>> { todo!() }
        fn reload() {
            offered().and_then(|connection| {
                let connection = connection.context(message)?;
                helper::call(&connection.scope, send, id, request)
            });
        }
    ";
    assert_eq!(codec_findings(source), []);
    assert_eq!(
        codec_findings(&source.replace("connection.scope", "connection.socket")),
        [("unscoped-record".into(), 8)]
    );
    let task = format!("{source}\nasync fn stand_for() {{ spawn_blocking(|| reload()); }}");
    assert_eq!(codec_findings(&task), [("async-codec".into(), 8)]);
    assert_eq!(
        codec_findings(&task.replace("connection.scope", "connection.socket")),
        [("unscoped-record".into(), 8), ("async-codec".into(), 8)]
    );
}

#[test]
fn production_receivers_survive_reexports_and_nested_results() {
    let root = tempfile::tempdir().unwrap();
    let src = root.path().join("src/v1");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("mod.rs"),
        r"
        mod schema;
        pub use schema::*;
        struct Runtime { client: Dialler }
        impl Runtime {
            fn schedule(&self) {
                let client = self.client.clone();
                spawn(async move { client.ask(a, b, c); });
            }
        }
        async fn task(floors: &crate::v1::SandboxConfig) {
            floors.process.hold(a, b);
            let account = Retained::read().context(message)?;
            account.head();
            let installed = Installed::open().context(message)?;
            installed.writer(a, b, c, d, e);
            let (local, _) = account_custody()?;
            local.retained();
            local.historical(0);
            let remote = Remote::enrolled_by()?;
            remote.retained();
            remote.commit(a, b);
        }
        ",
    )
    .unwrap();
    std::fs::write(
        src.join("schema.rs"),
        r"
        use crate::v1::Outcome as Result;
        pub type Outcome<T> = std::result::Result<T, Error>;
        pub struct SandboxConfig { pub process: Floor<Protection> }
        pub struct Floor<T>(T);
        #[derive(Clone)] pub struct Dialler;
        pub struct Retained;
        pub struct Installed;
        pub struct Local;
        pub struct Remote;
        impl Dialler { fn ask(&self, a: A, b: B, c: C) { wire::event(bytes); } }
        impl<T> Floor<T> { fn hold(&self, a: A, b: B) { wire::event(bytes); } }
        impl Retained {
            fn read() -> Result<Self> { loop {} }
            fn head(&self) { wire::event(bytes); }
        }
        impl Installed {
            fn open() -> Result<Self> { loop {} }
            fn writer(&self, a: A, b: B, c: C, d: D, e: E) { wire::event(bytes); }
        }
        pub fn account_custody() -> Result<(Local, Genesis)> { loop {} }
        impl Local {
            fn retained(&self) { wire::event(bytes); }
            fn historical(&self, n: usize) { wire::event(bytes); }
        }
        impl Remote {
            fn enrolled_by() -> Result<Self> { loop {} }
            fn retained(&self) { wire::event(bytes); }
            fn commit(&self, a: A, b: B) { wire::event(bytes); }
        }
        ",
    )
    .unwrap();
    let report = sesame_arch_tests::v1::source_graph::inspect(root.path(), "sample").unwrap();
    let mut findings: Vec<_> = report
        .diagnostics
        .iter()
        .map(|d| (d.rule.as_str(), d.line))
        .collect();
    findings.sort_unstable();
    assert_eq!(
        findings,
        [11, 12, 15, 19, 23, 24, 28, 29].map(|line| ("async-codec", line))
    );
}

#[test]
fn recursive_aliases_cannot_expand_forever_or_hide_a_nested_identity() {
    let source = r"
        type Grow<T> = Grow<Vec<T>>;
        type Identity<T> = T;
        async fn task(x: Grow<Writer>, y: Identity<Identity<Writer>>) {
            x.save();
            y.save();
        }
        impl Writer { fn save(&self) { wire::event(bytes); } }
    ";
    assert_eq!(
        codec_findings(source),
        [
            ("unresolved-codec-dispatch".into(), 5),
            ("async-codec".into(), 8),
        ]
    );
    let growing = source.replace("Vec<T>", "Holder<T>");
    let growing = format!("{growing}\nstruct Holder<T>(T);");
    assert_eq!(codec_findings(&growing), codec_findings(source));
    let mutual = growing.replace("Grow<Holder<T>>", "More<Holder<T>>");
    let mutual = format!("{mutual}\ntype More<T> = Grow<Holder<T>>;");
    assert_eq!(codec_findings(&mutual), codec_findings(source));
}

#[test]
fn generic_self_preserves_the_receiver_arguments_through_method_results() {
    let source = r"
        struct Holder<T> { value: T }
        impl<T> Holder<T> { fn shared(&self) -> Option<&Self> { Some(self) } }
        async fn task(holder: Holder<Writer>) { holder.shared()?.value.save(); }
        impl Writer { fn save(&self) { wire::event(bytes); } }
        impl Other { fn save(&self) { wire::request(bytes); } }
    ";
    assert_eq!(codec_findings(source), [("async-codec".into(), 5)]);
}

#[test]
fn prelude_spelling_does_not_hide_workspace_codec_methods() {
    for wrapper in ["Result", "Box", "Vec", "Option"] {
        let source = format!(
            r"
            async fn task(value: {wrapper}<Payload>) {{ value.encode(); }}
            struct {wrapper}<T>(T);
            impl<T> {wrapper}<T> {{ fn encode(&self) {{ wire::event(bytes); }} }}
            impl Payload {{ fn encode(&self) {{ wire::reply(bytes); }} }}
        "
        );
        assert_eq!(
            codec_findings(&source),
            [("async-codec".into(), 4)],
            "{wrapper}"
        );
        let enumeration = source.replace(
            &format!("struct {wrapper}<T>(T);"),
            &format!("enum {wrapper}<T> {{ Value(T) }}"),
        );
        assert_eq!(
            codec_findings(&enumeration),
            [("async-codec".into(), 4)],
            "{wrapper} enum"
        );
    }
}

#[test]
fn local_result_alias_substitutes_its_declared_success_type() {
    let source = r"
        async fn task(value: Result<Other>) { value.unwrap().save(); }
        type Result<T> = core::result::Result<Writer, T>;
        impl Writer { fn save(&self) { wire::event(bytes); } }
        impl Other { fn save(&self) { wire::reply(bytes); } }
    ";
    assert_eq!(codec_findings(source), [("async-codec".into(), 4)]);
}

#[test]
fn foreign_wrappers_preserve_their_workspace_payloads() {
    let source = r"
        use std::cell::{Cell, RefCell};
        use std::sync::{Weak, OnceLock, LazyLock};
        async fn task(a: RefCell<Writer>, b: Cell<Writer>, c: Weak<Writer>,
            d: OnceLock<Writer>, e: LazyLock<Writer>, f: std::borrow::Cow<'_, Writer>,
            g: std::pin::Pin<Box<Writer>>, h: tokio::sync::OnceCell<Writer>,
            i: tokio::sync::mpsc::Receiver<Writer>) {
            a.borrow().save_a();
            b.get().save_b();
            c.upgrade().unwrap().save_c();
            d.get().unwrap().save_d();
            e.save_e();
            f.as_ref().save_f();
            g.as_mut().save_g();
            h.get().unwrap().save_h();
            i.recv().await.unwrap().save_i();
        }
        impl Writer {
            fn save_a(&self) { wire::event(bytes); }
            fn save_b(&self) { wire::event(bytes); }
            fn save_c(&self) { wire::event(bytes); }
            fn save_d(&self) { wire::event(bytes); }
            fn save_e(&self) { wire::event(bytes); }
            fn save_f(&self) { wire::event(bytes); }
            fn save_g(&self) { wire::event(bytes); }
            fn save_h(&self) { wire::event(bytes); }
            fn save_i(&self) { wire::event(bytes); }
        }
    ";
    assert_eq!(
        codec_findings(source),
        (19..=27)
            .map(|line| ("async-codec".into(), line))
            .collect::<Vec<_>>()
    );
}

#[test]
fn each_opaque_projection_reports_the_call_without_selecting_a_target() {
    for projection in [
        "value.unwrap()",
        "value.extract()",
        "value.inner",
        "value[0]",
    ] {
        let source = format!(
            r"
            async fn task(value: std::opaque::Result<Writer>) {{
                {projection}.publish();
            }}
            impl Writer {{ fn publish(&self) {{ wire::event(bytes); }} }}
            "
        );
        assert_eq!(
            codec_findings(&source),
            [("unresolved-codec-dispatch".into(), 3)],
            "{projection}"
        );
    }
}

#[test]
fn opaque_generic_fields_cannot_hide_a_record() {
    let source = r"
        struct Store { item: std::opaque::Container<Frame> }
        impl sesame_types::v1::exact::Payload for Frame { type Storage = Vec<u8>; }
        impl Frame { fn encode(&self) {} }
        fn send(store: Store) { store.item.extract().encode(); }
    ";
    assert_eq!(codec_findings(source), [("unscoped-record".into(), 5)]);
}

#[test]
fn generic_result_aliases_keep_the_actual_success_type() {
    let source = r"
        type Outcome<T> = std::result::Result<T, Failure>;
        fn acquire() -> Outcome<(Writer, Other)> { todo!() }
        async fn task() {
            let (writer, _) = acquire().context(message)?;
            writer.clone().save();
        }
        #[derive(Clone)] struct Writer;
        impl Writer { fn save(&self) { wire::event(bytes); } }
        impl Other { fn save(&self) { wire::reply(bytes); } }
    ";
    assert_eq!(codec_findings(source), [("async-codec".into(), 9)]);
}

#[test]
fn a_method_name_alone_never_preserves_the_receiver() {
    for method in ["clone", "as_ref", "as_mut", "get_ref"] {
        let source = format!(
            "async fn task(x: Reader) {{ x.{method}().save(); }}\n\
             impl Reader {{ fn save(&self) {{ wire::event(bytes); }} }}\n\
             impl Other {{ fn save(&self) {{ wire::reply(bytes); }} }}"
        );
        assert_eq!(
            codec_findings(&source),
            [("unresolved-codec-dispatch".into(), 1)]
        );
        let declared =
            format!("{source}\nimpl Reader {{ fn {method}(&self) -> Other {{ loop {{}} }} }}");
        assert_eq!(codec_findings(&declared), [("async-codec".into(), 3)]);
    }
}

#[test]
fn pointer_access_is_limited_to_the_declared_wrapper() {
    let source = r"
        type Shared<T> = std::sync::Arc<T>;
        async fn task(a: Shared<Reader>, b: std::pin::Pin<Box<Reader>>) {
            a.clone().as_ref().first();
            b.as_ref().get_ref().second();
            a.as_ref().get_ref().third();
        }
        impl Reader {
            fn first(&self) { wire::event(bytes); }
            fn second(&self) { wire::reply(bytes); }
            fn third(&self) { wire::event(bytes); }
        }
    ";
    assert_eq!(
        codec_findings(source),
        [
            ("unresolved-codec-dispatch".into(), 6),
            ("async-codec".into(), 9),
            ("async-codec".into(), 10),
        ]
    );
}

#[test]
fn generic_fields_and_aliases_substitute_in_declaration_order() {
    let source = r"
        struct Holder<A, B> { value: Option<B>, other: A }
        type Reversed<X, Y> = Holder<Y, X>;
        type Read<T> = std::result::Result<Reversed<T, Other>, Failure>;
        fn acquire() -> Read<Writer> { todo!() }
        async fn task() {
            let holder = acquire()?;
            holder.value.unwrap().save();
            holder.other.flush();
        }
        impl Writer { fn save(&self) { wire::event(bytes); } }
        impl Other { fn flush(&self) { wire::reply(bytes); } }
        impl Other { fn save(&self) { wire::publication(bytes); } }
    ";
    assert_eq!(
        codec_findings(source),
        [11, 12].map(|line| ("async-codec".into(), line))
    );
}

#[test]
fn unbound_type_parameters_never_establish_dispatch() {
    let source = r"
        async fn task<T>(item: T) { item.save(); }
        impl Writer { fn save(&self) { wire::event(bytes); } }
    ";
    assert_eq!(
        codec_findings(source),
        [("unresolved-codec-dispatch".into(), 2)]
    );
}

#[test]
fn ambiguous_dispatch_reports_the_unresolved_call_once() {
    let source = r"
        async fn task() { forward(); }
        fn forward() { unknown().flush(); unknown().unrelated(); }
        impl First {
            fn flush(&self) { serialize(); }
            fn unrelated(&self) {}
        }
        impl Second {
            fn flush(&self) { wire::reply(bytes); }
            fn unrelated(&self) {}
        }
        fn serialize() { wire::event(bytes); }
        async fn task_two() { forward(); }
    ";
    let findings = anti_seams::inspect_source(Path::new("task.rs"), "sample", source).unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].line, 3);
    assert_eq!(findings[0].rule, "unresolved-codec-dispatch");
    assert!(
        findings[0]
            .detail
            .contains("sample::task -> sample::forward")
    );
    assert!(findings[0].detail.contains("flush/0"));
    assert!(!findings[0].detail.contains("unrelated"));
}

#[test]
fn sets_locks_iterator_pairs_and_stored_callbacks_preserve_nominal_dispatch() {
    let source = r"
        use std::collections::{HashSet, BTreeSet};
        struct Factory { make: Box<dyn Fn() -> Writer>, pointer: fn() -> Writer }
        async fn task(a: HashSet<Writer>, b: BTreeSet<Writer>, f: Factory, m: parking_lot::Mutex<Writer>) {
            m.lock().locked();
            for (x, y) in a.iter().zip(b.iter()) { x.left(); y.right(); }
            a.iter().chain(b.iter()).for_each(|x| x.each());
            a.iter().fold(0, |n, x| { x.folded(); n });
            (f.make)().made(); (f.pointer)().pointed();
        }
        impl Writer {
            fn locked(&self) { wire::reply(bytes); }
            fn left(&self) { wire::reply(bytes); }
            fn right(&self) { wire::reply(bytes); }
            fn each(&self) { wire::reply(bytes); }
            fn folded(&self) { wire::reply(bytes); }
            fn made(&self) { wire::reply(bytes); }
            fn pointed(&self) { wire::reply(bytes); }
        }
        impl Unrelated { fn made(&self) { wire::event(bytes); } fn pointed(&self) { wire::event(bytes); } }
    ";
    let findings = anti_seams::inspect_source(Path::new("task.rs"), "sample", source).unwrap();
    assert_eq!(
        findings.iter().map(|d| d.line).collect::<Vec<_>>(),
        [12, 13, 14, 15, 16, 17, 18]
    );
    assert!(
        findings
            .iter()
            .all(|d| !d.detail.contains("unresolved receiver"))
    );
}

#[test]
fn records_follow_declarations_through_aliases_and_method_syntax() {
    let source = r"
        struct Unlisted;
        impl sesame_types::v1::exact::Payload for Unlisted { type Storage = Vec<u8>; }
        type Message = Unlisted;
        fn receive(value: &Message, scope: &sesame_types::v1::exact::driver::Scope<'_, Message>) {
            value.encode();
            Message::decode(bytes);
            value.encode(scope);
            Message::decode(scope, bytes);
        }
        struct HelperRequest;
        fn unrelated(value: HelperRequest) { value.encode(); HelperRequest::decode(bytes); }
        impl Unlisted { fn send(&self) { self.encode(); } }
    ";
    assert_eq!(
        codec_findings(source),
        [6, 7, 13].map(|line| ("unscoped-record".into(), line))
    );
}

#[test]
fn only_codec_traits_declare_records_and_limits() {
    let source = r"
        use sesame_types::v1::exact::{Payload as Message, driver::Contract as Limit};
        impl other::Payload for Local {}
        impl other::Contract for Local { const BYTES: usize = EXTERNAL; }
        impl Message for Packet { type Storage = Vec<u8>; }
        impl Limit for Packet { const BYTES: usize = EXTERNAL; }
        fn send(local: Local, packet: Packet) {
            local.encode();
            packet.encode();
        }
    ";
    assert_eq!(
        codec_findings(source),
        [
            ("borrowed-codec-limit".into(), 6),
            ("unscoped-record".into(), 9),
        ]
    );
}

#[test]
fn receiver_projections_keep_the_async_witness_and_respect_shadowing() {
    let source = r"
        struct Outer { inner: Writer }
        impl Outer {
            async fn task(&self) {
                let local = &self.inner;
                { let local: Other = make_other(); local.send(); }
                local.send();
                self.inner.read();
                make().publish();
                self.writer().save();
            }
            fn writer(&self) -> &Writer { &self.inner }
        }
        fn make() -> Writer { Writer }
        impl Writer {
            fn send(&self) { relay(); }
            fn read(&self) { wire::request(bytes); }
            fn publish(&self) { wire::event(bytes); }
            fn save(&self) { wire::carried(bytes); }
        }
        fn relay() { relay(); wire::reply(bytes); }
        impl Other { fn send(&self) { wire::publication(bytes); } }
    ";
    let findings = anti_seams::inspect_source(Path::new("caller.rs"), "sample", source).unwrap();
    assert_eq!(
        findings.iter().map(|d| d.line).collect::<Vec<_>>(),
        [17, 18, 19, 21, 22]
    );
    assert!(findings[4].detail.contains("sample::Other::send"));
    assert!(
        findings[3]
            .detail
            .contains("sample::Outer::task -> sample::Writer::send -> sample::relay")
    );
}

#[test]
fn patterns_project_receivers_and_end_shadowing_at_the_branch_boundary() {
    let source = r"
        use std::sync::{Arc, Mutex};
        struct Runner { inner: Arc<Mutex<Writer>>, maybe: Option<Writer>, list: Vec<Writer> }
        struct Pair(Writer, Other);
        impl Runner {
            async fn task(&self, x: Other, pair: Pair) {
                self.inner.lock().unwrap().locked();
                if let Some(x) = &self.maybe { x.optional(); } else { x.wrong(); }
                match &self.maybe { Some(x) => x.arm(), None => x.wrong() }
                for x in &self.list { x.element(); }
                let f = |x: &Writer| x.callback();
                let Pair(x, _) = pair;
                x.tuple();
                if let Some(x) = other() { x.wrong(); }
                while let Some(x) = other() { x.wrong(); }
                for x in others() { x.wrong(); }
                let g = |x: Other| x.wrong();
                x.restored();
            }
        }
        fn other() -> Option<Other> { None }
        fn others() -> Vec<Other> { vec![] }
        impl Writer {
            fn locked(&self) { wire::reply(bytes); }
            fn optional(&self) { wire::reply(bytes); }
            fn arm(&self) { wire::reply(bytes); }
            fn element(&self) { wire::reply(bytes); }
            fn callback(&self) { wire::reply(bytes); }
            fn tuple(&self) { wire::reply(bytes); }
            fn restored(&self) { wire::reply(bytes); }
            fn wrong(&self) { wire::reply(bytes); }
        }
    ";
    assert_eq!(
        codec_findings(source),
        [24, 25, 26, 27, 28, 29, 30].map(|line| ("async-codec".into(), line))
    );
}

#[test]
fn destructuring_selects_the_actual_result_variant_and_tuple_position() {
    let source = r"
        async fn task(result: Result<Writer, Failure>, other: Other) {
            let (nested, _) = (&result, other);
            match nested { Ok(x) => x.send(), Err(x) => x.report() }
            result.as_ref().unwrap_err().retry();
        }
        impl Writer {
            fn send(&self) { wire::request(bytes); }
            fn report(&self) { wire::request(bytes); }
        }
        impl Failure {
            fn report(&self) { wire::reply(bytes); }
            fn retry(&self) { wire::reply(bytes); }
        }
    ";
    assert_eq!(
        codec_findings(source),
        [8, 12, 13].map(|line| ("async-codec".into(), line))
    );
}

#[test]
fn enum_patterns_select_only_the_declared_variant_fields() {
    let source = r"
        use Message::Write as Send;
        async fn task(message: Message) {
            match message {
                Send { output: Some(writer) } => writer.send(),
                Message::Fail(error) => error.report(),
                _ => {}
            }
        }
        enum Message { Write { output: Option<Writer> }, Fail(Failure), Other(Writer) }
        impl Writer {
            fn send(&self) { wire::event(bytes); }
            fn report(&self) { wire::event(bytes); }
        }
        impl Failure { fn report(&self) { wire::reply(bytes); } }
    ";
    assert_eq!(
        codec_findings(source),
        [12, 15].map(|line| ("async-codec".into(), line))
    );
}

#[test]
fn or_patterns_keep_both_projections_and_restore_the_outer_binding() {
    let source = r"
        enum Pair { First(Writer, Other), Second(Other, <Writer as Identity>::Output) }
        async fn task(pair: Pair, writer: Other) {
            match pair {
                Pair::First(writer, _) | Pair::Second(_, writer) => writer.send(),
            }
            writer.after();
        }
        impl Writer {
            fn send(&self) { wire::reply(bytes); }
            fn after(&self) { wire::event(bytes); }
        }
        trait Identity { type Output; }
        impl Identity for Writer { type Output = Self; }
    ";
    let reversed = source.replace(
        "Pair::First(writer, _) | Pair::Second(_, writer)",
        "Pair::Second(_, writer) | Pair::First(writer, _)",
    );
    assert_eq!(codec_findings(source), [("async-codec".into(), 10)]);
    assert_eq!(codec_findings(&reversed), codec_findings(source));
}

#[test]
fn wrapped_bounds_keep_each_possible_dispatch_target() {
    let source = r"
        use std::sync::{Arc, Mutex};
        trait Relay { fn relay(&self); }
        trait Save { fn save(&self); }
        async fn task<T: Save>(writers: Vec<Arc<Mutex<T>>>, other: Option<Box<dyn Relay>>)
        where T: Relay {
            for writer in writers {
                let held = writer.lock().unwrap();
                held.relay();
                held.save();
            }
            if let Some(writer) = other { writer.relay(); }
        }
        impl Relay for Writer { fn relay(&self) { wire::request(bytes); } }
        impl Save for Writer { fn save(&self) { wire::event(bytes); } }
    ";
    for case in [
        source.to_owned(),
        source.replace("held.relay();", ""),
        source.replace("writer.relay();", ""),
    ] {
        let findings = anti_seams::inspect_source(Path::new("task.rs"), "sample", &case).unwrap();
        assert_eq!(
            findings.iter().map(|d| d.line).collect::<Vec<_>>(),
            [14, 15]
        );
        assert!(
            findings
                .iter()
                .all(|d| d.detail.contains("possible trait dispatch"))
        );
    }
}

#[test]
fn async_locks_maps_queues_and_closure_results_retain_the_receiver() {
    let source = r"
        use tokio::sync::{Mutex, RwLock as Gate};
        use std::collections::{HashMap, BTreeMap, VecDeque};
        async fn task(lock: Mutex<Writer>, gate: Gate<Writer>, queue: VecDeque<Writer>,
                      writers: HashMap<Key, Writer>, tree: BTreeMap<Key, Writer>) {
            lock.lock().await.locked();
            gate.read().await.reading();
            gate.write().await.writing();
            queue.front().unwrap().front_item();
            writers.get(&key).unwrap().lookup();
            tree[&key].indexed();
            for (k, v) in &tree { k.key(); v.value(); }
            writers.values().rev().next().unwrap().last_value();
            let produce = || queue.back().unwrap();
            produce().returned();
            queue.iter().filter(|x| x.test()).for_each(|x| x.visit());
            queue.iter().map(|entry| &entry.child).next().unwrap().child();
        }
        struct Writer { child: Child }
        impl Key { fn key(&self) { wire::event(bytes); } }
        impl Child { fn child(&self) { wire::event(bytes); } }
        impl Writer {
            fn locked(&self) { wire::reply(bytes); }
            fn reading(&self) { wire::reply(bytes); }
            fn writing(&self) { wire::reply(bytes); }
            fn front_item(&self) { wire::reply(bytes); }
            fn lookup(&self) { wire::reply(bytes); }
            fn indexed(&self) { wire::reply(bytes); }
            fn value(&self) { wire::reply(bytes); }
            fn last_value(&self) { wire::reply(bytes); }
            fn returned(&self) { wire::reply(bytes); }
            fn test(&self) { wire::reply(bytes); }
            fn visit(&self) { wire::reply(bytes); }
            fn key(&self) { wire::reply(bytes); }
            fn child(&self) { wire::reply(bytes); }
        }
    ";
    assert_eq!(
        codec_findings(source),
        [20, 21, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33]
            .map(|line| ("async-codec".into(), line))
    );
}

#[test]
fn typed_locals_and_closures_keep_enclosing_bounds() {
    let source = r"
        trait SendRecord { fn send(&self); }
        trait WriteRecord { fn write(&self); }
        struct Client<T>(T);
        impl<T: SendRecord> Client<T> {
            async fn task<U>(&self, value: T, other: U) where U: WriteRecord {
                let local: &T = &value;
                local.send();
                let callback = |item: &U| item.write();
                callback(&other);
            }
        }
        impl SendRecord for Writer { fn send(&self) { wire::event(bytes); } }
        impl WriteRecord for Writer { fn write(&self) { wire::request(bytes); } }
    ";
    assert_eq!(
        codec_findings(source),
        [13, 14].map(|line| ("async-codec".into(), line))
    );
}

#[test]
fn receiver_aliases_retain_wrapper_projections_in_either_declaration_order() {
    let source = r"
        struct Client { pending: Pending }
        type Pending = Option<Shared>;
        type Shared = std::sync::Arc<std::sync::Mutex<Writer>>;
        async fn task(client: Client) {
            if let Some(shared) = client.pending { shared.lock().unwrap().send(); }
        }
        impl Writer { fn send(&self) { wire::reply(bytes); } }
    ";
    assert_eq!(codec_findings(source), [("async-codec".into(), 8)]);
    let reversed = source.replace(
        "type Pending = Option<Shared>;\n        type Shared = std::sync::Arc<std::sync::Mutex<Writer>>;",
        "type Shared = std::sync::Arc<std::sync::Mutex<Writer>>;\n        type Pending = Option<Shared>;",
    );
    assert_eq!(codec_findings(&reversed), codec_findings(source));
}

#[test]
fn an_unresolved_alternative_cannot_grant_adapter_authority() {
    let source = r"
        use sesame_types::v1::exact::driver::Governance;
        enum Pair { Known(Governance), Unknown(Foreign) }
        async fn task(pair: Pair) {
            match pair {
                Pair::Known(x) | Pair::Unknown(x) => {
                    x.scope().run(timer, |s| wire::reply(s, bytes)).await;
                }
            }
        }
    ";
    assert_eq!(codec_findings(source), [("async-codec".into(), 7)]);
}

#[test]
fn unresolved_record_receivers_and_where_bounds_do_not_depend_on_case() {
    let source = r"
        fn unknown() { LOWER.encode(); upper.encode(); }
        struct writer;
        impl writer { fn send(&self) { wire::event(bytes); } }
        async fn run() { writer.send(); }
        trait Relay { fn relay(&self); }
        impl Relay for Sender { fn relay(&self) { wire::reply(bytes); } }
        async fn send<T>(input: T) where T: Relay { input.relay(); }
    ";
    assert_eq!(
        codec_findings(source),
        [
            ("unscoped-record".into(), 2),
            ("unscoped-record".into(), 2),
            ("async-codec".into(), 4),
            ("async-codec".into(), 7),
        ]
    );
}

#[test]
fn test_predicates_must_exclude_every_production_configuration() {
    let source = r"
        #[tokio::test] async fn fixture() { wire::event(bytes); }
        #[cfg(all(unix, test))] async fn unix_test() { wire::event(bytes); }
        #[cfg(any(test, all(test, unix)))] async fn tests() { wire::event(bytes); }
        #[cfg(any(test, unix))] async fn mixed() { wire::event(bytes); }
        #[cfg(not(test))] async fn production() { wire::event(bytes); }
        #[other::test] async fn unknown() { wire::event(bytes); }
    ";
    assert_eq!(
        codec_findings(source),
        [5, 6, 7].map(|line| ("async-codec".into(), line))
    );
}

#[test]
fn external_records_cannot_expose_a_payload_through_an_alias() {
    let root = tempfile::tempdir().unwrap();
    let src = root.path().join("src/v1");
    std::fs::create_dir_all(&src).unwrap();
    for (package, derive) in [
        ("sesame-config", "Deserialize"),
        ("sesame-cli", "Serialize"),
        ("sesame-workspace", "Serialize"),
        ("another-consumer", "Deserialize"),
    ] {
        let source = format!(
            r"
            #[derive(serde::{derive})] struct Internal(u32);
            impl sesame_types::v1::exact::Payload for Internal {{ type Storage = Vec<u8>; }}
            type Alias = Internal;
            struct Nested {{ data: Vec<Option<Alias>> }}
            #[derive(serde::{derive})] struct Shared {{ value: Nested }}
            #[derive(serde::{derive})] struct Split {{ value: u32 }}
            impl From<Internal> for Split {{
                fn from(input: Internal) -> Self {{ Self {{ value: input.0 }} }}
            }}
            use serde::{derive} as Representation;
            #[derive(Representation)] struct Renamed(Nested);
            struct Manual(Alias);
            impl Representation for Manual {{}}
            #[derive(serde::{derive})] struct Envelope {{ inner: Internal }}
            impl sesame_types::v1::exact::Payload for Message {{ type Storage = Vec<u8>; }}
            trait Serialize {{}}
            struct Local(Internal);
            impl Serialize for Local {{}}
            mod unrelated {{ pub trait Deserialize {{}} }}
            use unrelated::Deserialize as LocalRead;
            struct Other(Internal);
            impl LocalRead for Other {{}}
            #[derive(unrelated::Serialize)] struct LocalDerive(Internal);
            struct Core(Internal);
            impl serde_core::{derive} for Core {{}}
            type Body = Option<Box<Envelope>>;
            #[derive(serde::{derive})] enum Message {{ Data(Body), Empty }}
            #[derive(serde::{derive})] struct PublicReport {{ value: Envelope }}
            #[derive(serde_core::{derive})] struct CoreDerived(Internal);
        "
        );
        std::fs::write(src.join("mod.rs"), source).unwrap();
        let report = sesame_arch_tests::v1::source_graph::inspect(root.path(), package).unwrap();
        let findings: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|d| d.rule == "external-payload")
            .collect();
        // Manual implementations can delegate directly to a contained payload.
        assert_eq!(findings.len(), 6, "{package}: {:?}", report.diagnostics);
        for (line, owner) in [
            (6, "Shared"),
            (12, "Renamed"),
            (14, "Manual"),
            (26, "Core"),
            (29, "PublicReport"),
            (30, "CoreDerived"),
        ] {
            assert!(
                findings.iter().any(|finding| finding.line == line
                    && finding.detail.contains(owner)
                    && finding.detail.contains("Internal")),
                "{package}: {findings:?}"
            );
        }
    }
}

#[test]
fn external_codecs_refuse_the_payload_itself_even_without_an_enclosing_record() {
    let root = tempfile::tempdir().unwrap();
    let src = root.path().join("src/v1");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("mod.rs"),
        r#"#[derive(serde::Serialize, serde::Deserialize)] struct Internal { number: u32 }
impl sesame_types::v1::exact::Payload for Internal { type Storage = Vec<u8>; }
type Alias = Internal;
use serde_json::to_string_pretty as print;
use toml as config;
fn load() -> Result<Alias, toml::de::Error> { config::from_str(text) }
fn show(value: &Alias, group: Vec<Option<Alias>>) {
    print(value);
    serde_json::to_writer(out, &group);
    config::to_string(&Internal { number: 1 });
    serde_json::from_slice::<Alias>(data);
    let parsed: Internal = config::from_str(text).unwrap();
    let forwarded = value;
    serde_json::to_value(forwarded);
    let value = External { number: value.number };
    print(&value);
    config::from_str::<External>(text);
}
#[derive(serde::Serialize, serde::Deserialize)] struct External { number: u32 }
mod unrelated { pub fn to_string(_: &super::Internal) {} }
fn local(value: &Internal) { unrelated::to_string(value); }
#[cfg(test)] fn fixture(value: &Internal) { print(value); }
fn direct(payload: Internal) { serde_json::to_vec(&payload); }
#[derive(serde::Serialize)] struct Envelope { inner: Internal }
#[derive(serde::Serialize)] struct Frame(Envelope);
impl sesame_types::v1::exact::Payload for Frame { type Storage = Vec<u8>; }
fn publish(envelope: &Envelope) { print(envelope); }
fn private(envelope: &Envelope) { consume(envelope); }
fn shadow(payload: &Internal, print: fn(&Internal)) { print(payload); }
use serde_json::json as document;
fn nested(payload: &Internal) { document!({"values": [0, {"body": payload}]}); }"#,
    )
    .unwrap();
    let report = sesame_arch_tests::v1::source_graph::inspect(root.path(), "sesame-cli").unwrap();
    let mut lines = report
        .diagnostics
        .iter()
        .filter(|d| d.rule == "external-payload")
        .map(|d| {
            assert!(d.detail.contains("Internal"), "{d:?}");
            d.line
        })
        .collect::<Vec<_>>();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [6, 8, 9, 10, 11, 12, 14, 23, 27, 31],
        "{:?}",
        report.diagnostics
    );
}

#[test]
fn constructor_expressions_retain_the_type_that_owns_the_external_value() {
    let root = tempfile::tempdir().unwrap();
    let src = root.path().join("src/v1");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("mod.rs"),
        r"use sesame_types::v1::exact::Payload;
use serde_json::to_vec as emit;
#[derive(serde::Serialize)] struct Packet(u8);
impl Payload for Packet { type Storage = Vec<u8>; }
#[derive(serde::Serialize)] enum Message { Ready, Data(Packet), Named { packet: Packet } }
impl Payload for Message { type Storage = Vec<u8>; }
use Message::Data as Body;
fn inspect() {
    emit(&Packet(0));
    emit(&Message::Ready);
    emit(&Body(Packet(1)));
    let named = Message::Named { packet: Packet(2) };
    emit(&named);
    emit(&external(Packet(3)));
}
fn external(packet: Packet) -> u8 { packet.0 }",
    )
    .unwrap();
    let report = sesame_arch_tests::v1::source_graph::inspect(root.path(), "sesame-cli").unwrap();
    let lines: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|d| d.rule == "external-payload")
        .map(|d| d.line)
        .collect();
    assert_eq!(lines, [9, 10, 11, 13], "{:?}", report.diagnostics);
}

fn external_lines(source: &str) -> Vec<usize> {
    external_lines_in("sesame-cli", source)
}

fn external_lines_in(package: &str, source: &str) -> Vec<usize> {
    let root = tempfile::tempdir().unwrap();
    let src = root.path().join("src/v1");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("mod.rs"), source).unwrap();
    let report = sesame_arch_tests::v1::source_graph::inspect(root.path(), package).unwrap();
    let mut lines: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|finding| finding.rule == "external-payload")
        .map(|finding| finding.line)
        .collect();
    lines.sort_unstable();
    lines
}

#[test]
fn plist_inputs_and_outputs_require_external_representations() {
    let source = r"use plist::from_bytes as parse;
struct Packet;
impl sesame_types::v1::exact::Payload for Packet { type Storage = Vec<u8>; }
fn exchange(packet: &Packet) {
    let value: Packet = parse(bytes).unwrap();
    plist::from_reader::<_, Packet>(reader);
    plist::from_reader_xml::<_, Packet>(reader);
    plist::to_writer_xml(writer, packet);
    plist::to_file_xml(path, packet);
    let file: Packet = plist::from_file(path).unwrap();
    plist::to_writer_binary(writer, packet);
    plist::to_file_binary(path, packet);
    plist::to_writer_xml(writer, &42);
    parse::<String>(bytes);
    plist::other::from_bytes::<Packet>(bytes);
}";
    assert_eq!(external_lines(source), [5, 6, 7, 8, 9, 10, 11, 12]);
}

#[test]
fn editable_toml_documents_require_external_representations() {
    let source = r"use toml_edit::{de, ser as edit};
struct Packet;
impl sesame_types::v1::exact::Payload for Packet { type Storage = Vec<u8>; }
fn exchange(packet: &Packet) {
    de::from_str::<Packet>(text);
    de::from_slice::<Packet>(bytes);
    let parsed: Packet = de::from_document(document).unwrap();
    edit::to_document(packet);
    edit::to_string(packet);
    edit::to_string_pretty(packet);
    edit::to_document(&42);
    de::from_str::<String>(text);
    toml_edit::other::to_document(packet);
}";
    assert_eq!(external_lines(source), [5, 6, 7, 8, 9, 10]);
}

#[test]
fn shadowed_codec_bindings_end_at_the_block_boundary() {
    let source = r"use serde_json::{from_slice as read, to_vec as write};
struct Packet;
impl sesame_types::v1::exact::Payload for Packet { type Storage = Vec<u8>; }
fn exchange(bytes: &[u8], packet: &Packet) {
    {
        let read = local_read;
        let write = local_write;
        let local: Packet = read(bytes).unwrap();
        write(packet);
    }
    let decoded: Packet = read(bytes).unwrap();
    write(packet);
}";
    assert_eq!(external_lines(source), [11, 12]);
}

fn storage_lines(source: &str) -> Vec<usize> {
    external_lines_in("sesame-types", source)
}

const STORAGE_DECLARATION: &str = r"struct PublicMessage<'a, M>(&'a M);
struct PrivateMessage<'a, M>(&'a M);
impl<M> sesame_types::v1::exact::Payload for PublicMessage<'_, M> { type Storage = Vec<u8>; }
impl<M> sesame_types::v1::exact::Payload for PrivateMessage<'_, M> {
    type Storage = crate::v1::GuardedRecord;
}
pub enum MessageStorage<'a, M> {
    Public(PublicMessage<'a, M>),
    Guarded(PrivateMessage<'a, M>),
}
macro_rules! message_storage {
    ($($message:ty),+) => {$(
        impl $message {
            #[must_use]
            pub fn storage(&self) -> MessageStorage<'_, Self> {
                if self.is_sensitive() {
                    MessageStorage::Guarded(PrivateMessage(self))
                } else {
                    MessageStorage::Public(PublicMessage(self))
                }
            }
        }
    )+};
}";

#[test]
fn relocated_message_storage_resolves_through_a_renamed_import() {
    let source = format!(
        r"use self::routing::classify; pub use self::routing::MessageStorage;
struct Packet;
impl sesame_types::v1::exact::Payload for Packet {{ type Storage = Vec<u8>; }}
#[derive(serde::Serialize)] struct Body(Packet);
classify!(Body);
fn export(body: &Body) {{ serde_json::to_vec(body); }}
mod routing {{
    {STORAGE_DECLARATION}
    pub(crate) use message_storage as classify;
}}"
    );
    assert_eq!(storage_lines(&source), [6]);
}

#[test]
fn renamed_storage_rule_resolves_the_return_declaration_through_aliases() {
    let declaration = STORAGE_DECLARATION
        .replace("message_storage", "classify")
        .replace("MessageStorage", "Decision")
        .replace("-> Decision", "-> Selected");
    let source = format!(
        r"struct Packet;
impl sesame_types::v1::exact::Payload for Packet {{ type Storage = Vec<u8>; }}
#[derive(serde::Serialize)] struct Body(Packet);
fn export(body: &Body) {{ serde_json::to_vec(body); }}
{declaration}
classify!(Body);
type Selected<'a, M> = Alias<'a, M>;
use self::Decision as Alias;
pub use self::Decision as MessageStorage;"
    );
    assert_eq!(storage_lines(&source), [4]);
}

#[test]
fn unrelated_return_declaration_cannot_grant_storage_by_spelling() {
    let source = format!(
        r"struct Packet;
impl sesame_types::v1::exact::Payload for Packet {{ type Storage = Vec<u8>; }}
mod unrelated {{
    #[derive(serde::Serialize)] struct Report(super::Packet);
    {STORAGE_DECLARATION}
    message_storage!(Report);
}}
mod routing {{ {STORAGE_DECLARATION} }}
pub use self::routing::MessageStorage;"
    );
    assert_eq!(storage_lines(&source), [4]);
}

#[test]
fn both_storage_arms_must_carry_the_message_with_distinct_custody() {
    for declaration in [
        STORAGE_DECLARATION.replace("crate::v1::GuardedRecord", "Vec<u8>"),
        STORAGE_DECLARATION.replace("crate::v1::GuardedRecord", "other::GuardedRecord"),
        STORAGE_DECLARATION.replace("Vec<u8>", "OtherStorage"),
        STORAGE_DECLARATION.replace("(&'a M)", "(pub &'a M)"),
        STORAGE_DECLARATION.replace(
            "Guarded(PrivateMessage<'a, M>)",
            "Guarded(PrivateMessage<'a, u8>)",
        ),
        STORAGE_DECLARATION.replace("-> MessageStorage<'_, Self>", "-> MessageStorage<'_, u8>"),
        STORAGE_DECLARATION.replace("storage(&self)", "storage(&mut self)"),
        STORAGE_DECLARATION.replace("storage(&self)", "storage(self)"),
        STORAGE_DECLARATION.replace("storage(&self)", "storage(self: &Self)"),
        STORAGE_DECLARATION.replace("storage(&self)", "storage(mut self)"),
        STORAGE_DECLARATION.replace("storage(&self)", "storage(&self, other: &Self)"),
        STORAGE_DECLARATION.replace("-> MessageStorage<'_, Self>", "-> Specialized<'_, Self>"),
    ] {
        let source = format!(
            r"struct Packet;
impl sesame_types::v1::exact::Payload for Packet {{ type Storage = Vec<u8>; }}
#[derive(serde::Serialize)] struct Report(Packet);
{declaration}
type Specialized<'a, M> = MessageStorage<'a, Vec<M>>;
message_storage!(Report);"
        );
        assert_eq!(storage_lines(&source), [3], "{source}");
    }
}

#[test]
fn a_nested_argument_cannot_prove_guarded_message_storage() {
    let declaration = STORAGE_DECLARATION.replace(
        "type Storage = crate::v1::GuardedRecord;",
        "type Storage = other::GuardedRecord;",
    );
    let source = format!(
        r"struct Packet;
impl crate::v1::exact::Payload for Packet {{ type Storage = Vec<u8>; }}
#[derive(serde::Serialize)] struct Report(Packet);
{declaration}
struct Outer<T>(T);
impl<M> crate::v1::exact::Payload for Outer<PrivateMessage<'_, M>> {{
    type Storage = crate::v1::GuardedRecord;
}}
message_storage!(Report);"
    );
    assert_eq!(storage_lines(&source), [3]);
}

#[test]
fn unrelated_message_storage_cannot_hide_an_external_record() {
    let source = format!(
        r"struct Packet;
impl sesame_types::v1::exact::Payload for Packet {{ type Storage = Vec<u8>; }}
#[derive(serde::Serialize)] struct Report(Packet);
macro_rules! message_storage {{ ($ty:ty) => {{}}; }}
message_storage!(Report);
mod routing {{ {STORAGE_DECLARATION} }}
pub use self::routing::MessageStorage;"
    );
    assert_eq!(storage_lines(&source), [3]);
}

#[test]
fn local_message_storage_shadowing_only_changes_later_calls() {
    let source = format!(
        r"struct Packet;
impl sesame_types::v1::exact::Payload for Packet {{ type Storage = Vec<u8>; }}
#[derive(serde::Serialize)] struct Body(Packet);
#[derive(serde::Serialize)] struct Report(Packet);
{STORAGE_DECLARATION}
message_storage!(Body);
macro_rules! message_storage {{ ($ty:ty) => {{}}; }}
message_storage!(Report);"
    );
    assert_eq!(storage_lines(&source), [4]);
}

#[test]
fn invalid_message_storage_arguments_are_reported_at_the_invocation() {
    let source = format!(
        "{STORAGE_DECLARATION}\nmessage_storage!();\nmessage_storage!(42);\nmessage_storage!(Body,);"
    );
    let offset = STORAGE_DECLARATION.lines().count();
    assert_eq!(storage_lines(&source), [offset + 1, offset + 2, offset + 3]);
}

#[test]
fn ambiguous_macro_imports_cannot_establish_message_storage() {
    let source = format!(
        r"use self::routing::*;
use self::other::*;
message_storage!(Body);
mod routing {{ {STORAGE_DECLARATION} pub(crate) use message_storage; }}
mod other {{
    macro_rules! message_storage {{ ($ty:ty) => {{}}; }}
    pub(crate) use message_storage;
}}"
    );
    assert_eq!(storage_lines(&source), [3]);
}

#[test]
fn message_storage_and_guarded_defaults_are_internal_until_exported() {
    let root = tempfile::tempdir().unwrap();
    let src = root.path().join("src/v1");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("mod.rs"), "mod events; pub use events::*;").unwrap();
    std::fs::write(
        src.join("events.rs"),
        [
            STORAGE_DECLARATION,
            r"#[derive(serde::Serialize)] struct Internal;
impl crate::v1::exact::Payload for Internal { type Storage = Vec<u8>; }
#[derive(serde::Serialize)] struct Body(Internal);
type Request = Body;
message_storage!(Request);
#[derive(serde::Serialize)] struct Nested(Internal);
#[derive(serde::Serialize)] struct Guarded<T = Nested>(T);
impl crate::v1::exact::Payload for Guarded { type Storage = crate::v1::GuardedRecord; }
fn send(value: &Body) { serde_json::to_vec(value); }
fn show(value: &Nested) { toml::to_string(value); }",
        ]
        .join("\n"),
    )
    .unwrap();
    let report = sesame_arch_tests::v1::source_graph::inspect(root.path(), "sesame-types").unwrap();
    let lines: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|finding| finding.rule == "external-payload")
        .map(|finding| finding.line)
        .collect();
    let offset = STORAGE_DECLARATION.lines().count();
    assert_eq!(lines, [offset + 9, offset + 10], "{:?}", report.diagnostics);
}

#[test]
fn only_exclusively_test_wired_sources_are_exempt_from_governance() {
    let root = tempfile::tempdir().unwrap();
    let src = root.path().join("src/v1");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("mod.rs"),
        r#"#[cfg(test)] #[path = "fixture.rs"] mod fixture;
           #[cfg(test)] mod helpers;
           #[cfg(all(test, unix))] mod unix_helpers;
           #[cfg(test)] #[path = "shared.rs"] mod also_tests;
           mod shared;"#,
    )
    .unwrap();
    for file in [
        "fixture.rs",
        "helpers.rs",
        "unix_helpers.rs",
        "shared.rs",
        "orphan.rs",
    ] {
        std::fs::write(src.join(file), "fn work() { Governance::start(); }").unwrap();
    }
    let report = sesame_arch_tests::v1::source_graph::inspect(root.path(), "consumer").unwrap();
    let mut paths: Vec<_> = report.diagnostics.into_iter().map(|d| d.path).collect();
    paths.sort();
    assert_eq!(paths, [src.join("orphan.rs"), src.join("shared.rs")]);
}

#[test]
fn synchronous_wrappers_do_high_level_codec_work_only_inside_the_driver() {
    let source = r"
        use sesame_storage_protocol::v1 as protocol; use sesame_types::v1::exact;
        fn inner(rpc: &protocol::HelperRpc<'_>) { protocol::call(rpc, send, id, request); }
        fn outer(rpc: &protocol::HelperRpc<'_>) { inner(rpc); }
        fn safe(scope: &exact::driver::Scope<'_, Frame>) { wire::reply(scope, bytes); }
        async fn task(scope: &exact::driver::Scope<'_, Frame>, rpc: &protocol::HelperRpc<'_>) {
            outer(rpc);
            scope.run(deadline, |turn| safe(turn)).await;
        }
        impl Session {
            fn dispatch(&self) { self.handle(); }
            fn handle(&self) { wire::request(frame); }
            async fn serve(&self) { self.dispatch(); }
        }
    ";
    assert_eq!(
        codec_findings(source),
        [3, 12].map(|line| ("async-codec".into(), line))
    );
}

#[test]
fn error_classification_stays_with_the_declaring_package() {
    let source = r"
        use sesame_storage_protocol::v1::{RecordError as Rejected};
        fn refused(error: Error) {
            match error {
                Err(Rejected::Invalid) => (),
                Err(sesame_storage_protocol::v1::RecordError::Trailing) => (),
                _ => (),
            }
            use sesame_platform_linux::v1::peer::PeerError;
            if let PeerError::Io { .. } = error {}
            let _ = PeerError::Io { operation, source };
        }
        mod native {
            use sesame_platform_linux::v1::peer::record::RecordError;
            fn inspect(error: RecordError) {
                if let RecordError::Send(_) = error {}
            }
        }
    ";
    for (package, expected) in [
        ("sesame-storage-helper", 3),
        ("sesame-storage-protocol", 1),
        ("sesame-platform-linux", 2),
    ] {
        let findings =
            anti_seams::inspect_source(Path::new("consumer.rs"), package, source).unwrap();
        assert_eq!(findings.len(), expected, "{findings:?}");
        assert!(findings.iter().all(|d| d.rule == "foreign-error-variant"));
    }
}

#[test]
fn patterns_follow_aliases_and_respect_inner_bindings() {
    let source = r"
        use sesame_storage_protocol::v1::RecordError as R;
        use R::Trailing as Suffix;
        type Rejection = R;
        fn check(value: R) {
            if let Suffix = value {}
            matches!(value, | Rejection::Invalid | R::Trailing if enabled());
            {
                use local::RecordError as R;
                if let R::Invalid = value {}
            }
            std::matches!(value, R::Invalid);
            let _ = R::Invalid;
        }
    ";
    let findings =
        anti_seams::inspect_source(Path::new("consumer.rs"), "sesame-cli", source).unwrap();
    let lines: Vec<_> = findings.iter().map(|finding| finding.line).collect();
    assert_eq!(lines, [6, 7, 7, 12]);
}

#[test]
fn comments_and_test_modules_do_not_hide_later_production_code() {
    let source = r#"
        // NSXPCConnection is intentionally prohibited.
        #[cfg(test)] mod tests { fn fixture() { let _ = "sudo"; } }
        fn production() { let _ = "pkexec"; }
    "#;
    let findings =
        anti_seams::inspect_source(Path::new("fixture.rs"), "sesame-storage-helper", source)
            .expect("parse");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "escalation-transport");
}

#[test]
fn serialized_or_publicly_constructible_principal_is_rejected() {
    let source = "#[derive(serde::Deserialize)] pub struct AuthenticatedClient { pub uid: u32 }";
    let findings =
        anti_seams::inspect_source(Path::new("context.rs"), "sesame-storage-helper", source)
            .expect("parse");
    assert_eq!(
        findings
            .iter()
            .filter(|d| d.rule == "authenticated-principal")
            .count(),
        2
    );
}

#[test]
fn principal_has_a_closed_set_of_derives() {
    for attr in [
        "derive(dcbor::CBORBoundedDecodable)",
        "derive(CBORBoundedEncodable)",
        "derive(AliasedCodec)",
        "cfg_attr(unix, derive(serde::Serialize))",
    ] {
        let source = format!("#[{attr}] struct AuthenticatedClient {{ uid: u32 }}");
        let findings =
            anti_seams::inspect_source(Path::new("context.rs"), "sesame-storage-helper", &source)
                .expect("parse");
        assert!(
            findings.iter().any(|d| d.rule == "authenticated-principal"),
            "{attr}"
        );
    }
}

#[test]
fn constructor_visibility_is_checked_structurally() {
    let invalid = "impl AuthenticatedClient { pub fn from_linux_admission() {} }";
    let valid = "impl AuthenticatedClient { pub(crate) fn from_linux_admission() {} }";
    assert!(
        anti_seams::inspect_source(Path::new("context.rs"), "sesame-storage-helper", invalid)
            .expect("parse")
            .iter()
            .any(|d| d.rule == "admission-constructor")
    );
    assert_eq!(
        anti_seams::inspect_source(Path::new("context.rs"), "sesame-storage-helper", valid)
            .expect("parse"),
        []
    );
}

#[test]
fn live_authority_cannot_acquire_a_codec_outside_the_helper_or_via_manual_impl() {
    for source in [
        "impl serde::Serialize for AuthenticatedClient {}",
        "impl std::fmt::Debug for AuthenticatedClient {}",
        "impl std::fmt::Display for AuthenticatedClient {}",
        "impl Drop for AuthenticatedClient {}",
        "impl Drop for (AuthenticatedClient) {}",
        "impl std::fmt::Display for &AuthenticatedClient {}",
        "impl<'a> Decode<'a> for crate::v1::AuthenticatedClient {}",
        "struct AuthenticatedClient { pub(crate) uid: u32 }",
        "enum AuthenticatedClient { Local }",
        "union AuthenticatedClient { uid: u32 }",
        "type AuthenticatedClient = u32;",
    ] {
        let findings =
            anti_seams::inspect_source(Path::new("principal.rs"), "sesame-storage-helper", source)
                .expect("parse");
        assert!(
            findings.iter().any(|d| d.rule == "authenticated-principal"),
            "{source}"
        );
    }
}

#[test]
fn source_inventory_checks_principal_ownership_in_libraries() {
    let fixture = tempfile::tempdir().expect("fixture");
    let src = fixture.path().join("src/v1");
    std::fs::create_dir_all(&src).expect("generation");
    std::fs::write(
        src.join("mod.rs"),
        "pub struct AuthenticatedClient { uid: u32 }",
    )
    .expect("source");
    let report = sesame_arch_tests::v1::source_graph::inspect(fixture.path(), "sesame-types")
        .expect("inspection");
    assert_eq!(report.diagnostics.len(), 1);
    assert_eq!(report.diagnostics[0].rule, "authenticated-principal");
}

#[test]
fn journal_interface_and_label_lookup_are_unavailable_to_mounter() {
    let source = "fn mount() { let _: JournalWriter; unique_volume_named(); }";
    let findings =
        anti_seams::inspect_source(Path::new("mount.rs"), "sesame-storage-mounter", source)
            .expect("parse");
    assert!(findings.iter().any(|d| d.rule == "journal-writer-boundary"));
    assert!(findings.iter().any(|d| d.rule == "mounter-identity"));
}

/// The command line reaches the storage helper where its layout places it:
/// the helper's compiled socket path and install path are findings there,
/// imported or used, and the same names in the helper itself, which binds
/// and installs at them, are none.
#[test]
fn the_command_line_names_no_compiled_helper_location() {
    let client = "use sesame_types::v1::LINUX_HELPER_SOCKET_PATH; \
                  fn connector() -> PathBuf { PathBuf::from(LINUX_HELPER_SOCKET_PATH) }";
    let doctor = "fn installed() -> bool { \
                  Path::new(sesame_types::v1::LINUX_HELPER_INSTALL_PATH).exists() }";
    let placed = "fn connector(layout: &Layout) -> Option<PathBuf> { \
                  layout.storage_helper_socket().map(PathBuf::from) }";
    let located = |package: &str, source: &str| {
        anti_seams::inspect_source(Path::new("storage.rs"), package, source)
            .expect("parse")
            .iter()
            .filter(|d| d.rule == "helper-location")
            .count()
    };
    assert_eq!(located("sesame-cli", client), 2);
    assert_eq!(located("sesame-cli", doctor), 1);
    assert_eq!(located("sesame-cli", placed), 0);
    assert_eq!(located("sesame-storage-helper", client), 0);
}

#[test]
fn runtime_product_identity_and_pathname_mutation_are_rejected() {
    let source =
        "fn run() { std::env::var_os(\"OPEN_SESAME_TEAM_ID\"); std::fs::write(path, bytes); }";
    let findings = anti_seams::inspect_source(Path::new("run.rs"), "sesame-storage-helper", source)
        .expect("parse");
    assert!(
        findings
            .iter()
            .any(|d| d.rule == "runtime-product-identity")
    );
    assert!(findings.iter().any(|d| d.rule == "pathname-mutation"));
}
