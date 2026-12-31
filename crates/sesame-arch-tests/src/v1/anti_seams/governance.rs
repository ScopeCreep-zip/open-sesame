//! Governance checks use resolved imports, including block-local renames.

use super::{Checker, Diagnostic, Name, PayloadCustody, spelling};
use crate::v1::bindings::{Bindings, Part, field};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

mod external;

const CONTRACT: [&str; 5] = ["sesame_types", "v1", "exact", "driver", "Contract"];
const TRANSPORT: [&str; 5] = ["sesame_types", "v1", "exact", "driver", "TransportCeiling"];
const ENVELOPE: [&str; 5] = ["sesame_types", "v1", "exact", "driver", "JsonEnvelope"];

struct Limit {
    contract: Name,
    field: LimitField,
    diagnostic: Diagnostic,
}

enum LimitField {
    Bytes(Option<(Name, Name)>),
    Message(Option<Origin>),
    Overhead,
    Override,
}
const OWNER: [&str; 5] = ["sesame_types", "v1", "exact", "driver", "Governance"];
const SCOPE: [&str; 5] = ["sesame_types", "v1", "exact", "driver", "Scope"];
const RPC: [&str; 3] = ["sesame_storage_protocol", "v1", "HelperRpc"];

// Resolve projections after collecting the entire workspace. The definition
// of a field or a return type may follow every use of it.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::v1) struct Receiver {
    allowance: Vec<Origin>,
    types: Vec<Shape>,
    alternatives: Vec<Self>,
    projections: Vec<Projection>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Origin {
    Literal,
    All(Vec<Vec<Self>>),
    Path(Name),
    Parameter(Name, usize),
    Supplied(std::path::PathBuf, usize, Vec<Self>),
    BackEdge(usize),
    Call(Name),
    Query(Box<Receiver>),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Pointer {
    Shared,
    Boxed,
    Pinned,
    Cow,
}

impl Pointer {
    fn handles(self, step: Option<&Projection>) -> bool {
        let Some(Projection::Method(method)) = step else {
            return false;
        };
        match method.as_str() {
            "clone" | "as_ref" => true,
            "as_mut" => matches!(self, Self::Boxed | Self::Pinned),
            "get_ref" => self == Self::Pinned,
            _ => false,
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Shape {
    Unknown,
    Foreign(Name),
    // Resolve after visiting later declarations, reexports and aliases.
    Prelude(Name, Vec<Vec<Self>>),
    Applied(Name, Vec<Vec<Self>>),
    Pointer(Pointer, Vec<Self>),
    Parameter(usize),
    Cell(Vec<Self>),
    Once(Vec<Self>),
    Weak(Vec<Self>),
    Channel(Vec<Self>),
    Local(Name, Name),
    Named(Name),
    Optional(Vec<Self>),
    Result(Vec<Self>, Vec<Self>),
    Sequence(Vec<Self>),
    Lock(Vec<Self>),
    DirectLock(Vec<Self>),
    ParkingLock(Vec<Self>),
    Map(Vec<Self>, Vec<Self>),
    Closure(Box<Receiver>),
    Array(Vec<Receiver>),
    Tuple(Vec<Receiver>),
}

impl Shape {
    fn prelude_module(name: &str) -> Option<&'static str> {
        match name {
            "Box" => Some("boxed"),
            "Option" => Some("option"),
            "Result" => Some("result"),
            "Vec" => Some("vec"),
            _ => None,
        }
    }

    // A dependency's type alias is opaque unless its projection is known.
    // In particular, a final segment named Result does not identify its Ok type.
    fn wrapper(path: &[String], arguments: &[Vec<Self>]) -> Option<Vec<Self>> {
        let first = arguments.first()?;
        let item = || first.clone();
        let second = || arguments.get(1).cloned().unwrap_or_default();
        let shape = match path.join("::").as_str() {
            "std::sync::Arc" | "std::rc::Rc" | "alloc::sync::Arc" | "alloc::rc::Rc" => {
                Self::Pointer(Pointer::Shared, item())
            }
            "std::boxed::Box" | "alloc::boxed::Box" => Self::Pointer(Pointer::Boxed, item()),
            "std::pin::Pin" | "core::pin::Pin" => Self::Pointer(Pointer::Pinned, item()),
            "std::borrow::Cow" | "alloc::borrow::Cow" => Self::Pointer(Pointer::Cow, item()),
            "std::sync::LazyLock" | "std::cell::LazyCell" | "core::cell::LazyCell" => {
                return Some(item());
            }
            "std::cell::Cell"
            | "std::cell::RefCell"
            | "core::cell::Cell"
            | "core::cell::RefCell" => Self::Cell(item()),
            "std::sync::Weak" | "std::rc::Weak" | "alloc::sync::Weak" | "alloc::rc::Weak" => {
                Self::Weak(item())
            }
            "std::sync::OnceLock"
            | "std::cell::OnceCell"
            | "core::cell::OnceCell"
            | "tokio::sync::OnceCell" => Self::Once(item()),
            "tokio::sync::mpsc::Receiver" | "tokio::sync::mpsc::UnboundedReceiver" => {
                Self::Channel(item())
            }
            "std::sync::Mutex" | "std::sync::RwLock" => Self::Lock(item()),
            "tokio::sync::Mutex" | "tokio::sync::RwLock" => Self::DirectLock(item()),
            "parking_lot::Mutex" | "parking_lot::RwLock" => Self::ParkingLock(item()),
            "std::collections::HashMap"
            | "std::collections::BTreeMap"
            | "alloc::collections::BTreeMap" => Self::Map(item(), second()),
            "std::option::Option" | "core::option::Option" => Self::Optional(item()),
            "std::result::Result"
            | "core::result::Result"
            | "anyhow::Result"
            | "std::io::Result" => Self::Result(item(), second()),
            "std::vec::Vec"
            | "alloc::vec::Vec"
            | "std::collections::VecDeque"
            | "alloc::collections::VecDeque"
            | "std::collections::HashSet"
            | "std::collections::BTreeSet"
            | "alloc::collections::BTreeSet" => Self::Sequence(item()),
            _ => return None,
        };
        Some(vec![shape])
    }

    fn application_depth(arguments: &[Vec<Self>]) -> usize {
        arguments
            .iter()
            .flatten()
            .filter_map(|item| match item {
                Self::Applied(_, args) | Self::Prelude(_, args) => {
                    Some(1 + Self::application_depth(args))
                }
                _ => None,
            })
            .max()
            .unwrap_or(0)
    }

    fn nominal(&self) -> Option<&Name> {
        match self {
            Self::Named(name) | Self::Applied(name, _) => Some(name),
            _ => None,
        }
    }

    fn instantiate(&self, args: &[Vec<Self>]) -> Vec<Self> {
        if let Self::Parameter(index) = self {
            return args
                .get(*index)
                .cloned()
                .unwrap_or_else(|| vec![Self::Unknown]);
        }
        let mut shape = self.clone();
        shape.substitute(args);
        vec![shape]
    }

    fn substitute(&mut self, args: &[Vec<Self>]) {
        fn replace(items: &mut Vec<Shape>, args: &[Vec<Shape>]) {
            for mut item in std::mem::take(items) {
                if let Shape::Parameter(i) = item {
                    items.extend(args.get(i).cloned().unwrap_or_else(|| vec![Shape::Unknown]));
                } else {
                    item.substitute(args);
                    items.push(item);
                }
            }
        }
        match self {
            Self::Pointer(_, items)
            | Self::Optional(items)
            | Self::Sequence(items)
            | Self::Lock(items)
            | Self::DirectLock(items)
            | Self::ParkingLock(items)
            | Self::Cell(items)
            | Self::Once(items)
            | Self::Weak(items)
            | Self::Channel(items) => replace(items, args),
            Self::Map(left, right) | Self::Result(left, right) => {
                replace(left, args);
                replace(right, args);
            }
            Self::Array(fields) | Self::Tuple(fields) => {
                for field in fields {
                    replace(&mut field.types, args);
                }
            }
            Self::Applied(_, arguments) | Self::Prelude(_, arguments) => {
                for argument in arguments {
                    replace(argument, args);
                }
            }
            Self::Closure(output) => replace(&mut output.types, args),
            _ => {}
        }
    }

    fn access(self, method: &str, next: &mut BTreeSet<Self>) {
        match (self, method) {
            (
                Self::Cell(item),
                "borrow" | "borrow_mut" | "get" | "get_mut" | "take" | "into_inner" | "replace",
            )
            | (Self::Once(item), "get_or_init" | "get_mut_or_init") => next.extend(item),
            (Self::Cell(item), "try_borrow" | "try_borrow_mut")
            | (Self::Once(item), "get_or_try_init")
            | (Self::Channel(item), "try_recv") => {
                next.insert(Self::Result(item, Vec::new()));
            }
            (Self::Once(item), "get" | "get_mut" | "take" | "into_inner")
            | (Self::Weak(item), "upgrade")
            | (Self::Channel(item), "recv" | "blocking_recv") => {
                next.insert(Self::Optional(item));
            }
            _ => {}
        }
    }

    fn named(
        mut name: Name,
        arguments: &[Vec<Self>],
        step: &Projection,
        calls: &Calls,
        custody: &PayloadCustody,
        next: &mut BTreeSet<Self>,
    ) {
        let derived_clone = matches!(step, Projection::Method(method) if method == "clone")
            && calls.clones.contains(&name);
        let definitions = match step {
            Projection::Scope => {
                if !custody
                    .resolve_where(&name, |key| key.as_slice() == OWNER)
                    .is_empty()
                {
                    next.insert(Self::Named(SCOPE.map(String::from).into()));
                }
                return;
            }
            Projection::Unit | Projection::Literal => {
                let constructors = match step {
                    Projection::Unit => &calls.units,
                    _ => &calls.named_variants,
                };
                let keys = custody.resolve_where(&name, |key| constructors.contains_key(key));
                if keys.is_empty() && matches!(step, Projection::Literal) {
                    next.insert(Self::Named(name));
                } else {
                    for key in keys {
                        next.extend(constructors[&key].iter().cloned().map(Self::Named));
                    }
                }
                return;
            }
            Projection::Field(field) => {
                name.push(field.clone());
                &calls.fields
            }
            Projection::Method(method) => {
                name.push(method.clone());
                &calls.returns
            }
            Projection::Return => &calls.returns,
            Projection::Element
            | Projection::Index
            | Projection::Error
            | Projection::Map(_)
            | Projection::Zip(_) => return,
        };
        let keys = if matches!(step, Projection::Return) {
            calls.targets(&name, custody)
        } else {
            custody.resolve_where(&name, |key| definitions.contains_key(key))
        };
        for key in keys {
            let Some(results) = definitions.get(&key) else {
                continue;
            };
            for definition in results {
                next.extend(definition.instantiate(arguments));
            }
        }
        if next.is_empty() && derived_clone {
            name.pop();
            next.insert(if arguments.is_empty() {
                Self::Named(name)
            } else {
                Self::Applied(name, arguments.to_vec())
            });
        }
    }

    fn advance(
        self,
        step: &Projection,
        calls: &Calls,
        custody: &PayloadCustody,
        next: &mut BTreeSet<Self>,
    ) {
        match (self, step) {
            (Self::Pointer(kind, items), Projection::Method(method)) => {
                if method == "clone" || (kind == Pointer::Pinned && method != "get_ref") {
                    next.insert(Self::Pointer(kind, items));
                } else {
                    next.extend(items);
                }
            }
            (Self::Foreign(path), _) => {
                next.insert(Self::Foreign(path));
            }
            (Self::Named(name), step) => Self::named(name, &[], step, calls, custody, next),
            (Self::Applied(name, args), step) => {
                Self::named(name, &args, step, calls, custody, next);
            }
            (Self::Sequence(left), Projection::Zip(right)) => {
                next.insert(Self::Sequence(vec![Self::Tuple(vec![
                    Receiver::typed(left),
                    (**right).clone(),
                ])]));
            }
            (Self::Tuple(items), Projection::Field(index)) => {
                if let Some(item) = index.parse::<usize>().ok().and_then(|i| items.get(i)) {
                    next.extend(item.shapes(calls, custody));
                }
            }
            (Self::Closure(result), Projection::Return) => {
                next.extend(result.shapes(calls, custody));
            }
            (container, Projection::Map(output)) => {
                let mapped = output.shapes(calls, custody).into_iter().collect();
                match container {
                    Self::Sequence(_) => next.insert(Self::Sequence(mapped)),
                    Self::Optional(_) => next.insert(Self::Optional(mapped)),
                    Self::Result(_, errors) => next.insert(Self::Result(mapped, errors)),
                    _ => false,
                };
            }
            (Self::Map(keys, values), Projection::Element) => {
                next.insert(Self::pair(keys, values));
            }
            (Self::Map(keys, values), Projection::Method(method)) => {
                match method.as_str() {
                    "get" | "get_mut" | "remove" => next.insert(Self::Optional(values)),
                    "values" | "values_mut" | "into_values" => next.insert(Self::Sequence(values)),
                    "keys" | "into_keys" => next.insert(Self::Sequence(keys)),
                    "iter" | "iter_mut" | "into_iter" => {
                        next.insert(Self::Sequence(vec![Self::pair(keys, values)]))
                    }
                    _ => false,
                };
            }
            (Self::Map(_, item), Projection::Index)
            | (Self::Sequence(item), Projection::Index | Projection::Element)
            | (Self::Optional(item) | Self::Result(item, _), Projection::Element)
            | (Self::Result(_, item), Projection::Error) => next.extend(item),
            (Self::Optional(item) | Self::Result(item, _), Projection::Field(index))
                if index == "0" =>
            {
                next.extend(item);
            }
            (Self::Lock(item), Projection::Method(method))
                if matches!(method.as_str(), "lock" | "read" | "write") =>
            {
                next.insert(Self::Result(item, Vec::new()));
            }
            (Self::ParkingLock(item), Projection::Method(method))
                if matches!(method.as_str(), "try_lock" | "try_read" | "try_write") =>
            {
                next.insert(Self::Optional(item));
            }
            (Self::DirectLock(item) | Self::ParkingLock(item), Projection::Method(method)) => {
                match method.as_str() {
                    "lock" | "read" | "write" | "lock_owned" | "read_owned" | "write_owned" => {
                        next.extend(item);
                    }
                    "try_lock" | "try_read" | "try_write" => {
                        next.insert(Self::Result(item, Vec::new()));
                    }
                    _ => {}
                }
            }
            (wrapped @ (Self::Optional(_) | Self::Result(_, _)), Projection::Method(method)) => {
                wrapped.project_method(method, next);
            }
            (Self::Sequence(item), Projection::Method(method)) => {
                Self::sequence(item, method, next);
            }
            (wrapper, Projection::Method(method)) => wrapper.access(method, next),
            _ => {}
        }
    }

    fn sequence(item: Vec<Self>, method: &str, next: &mut BTreeSet<Self>) {
        match method {
            "get" | "get_mut" | "first" | "first_mut" | "last" | "last_mut" | "next"
            | "next_back" | "nth" | "find" | "front" | "front_mut" | "back" | "back_mut"
            | "pop" | "pop_front" | "pop_back" => {
                next.insert(Self::Optional(item));
            }
            "iter" | "iter_mut" | "into_iter" | "rev" | "filter" | "skip" | "take"
            | "skip_while" | "take_while" | "cloned" | "copied" | "peekable" | "inspect" => {
                next.insert(Self::Sequence(item));
            }
            "enumerate" => {
                next.insert(Self::Sequence(vec![Self::pair(Vec::new(), item)]));
            }
            _ => {}
        }
    }

    fn pair(left: Vec<Self>, right: Vec<Self>) -> Self {
        Self::Tuple(vec![Receiver::typed(left), Receiver::typed(right)])
    }

    fn project_method(self, method: &str, next: &mut BTreeSet<Self>) {
        match (self, method) {
            (
                Self::Optional(item) | Self::Result(item, _),
                "context" | "with_context" | "map_err" | "ok_or" | "ok_or_else",
            ) => {
                next.insert(Self::Result(item, Vec::new()));
            }
            (
                Self::Optional(item) | Self::Result(item, _),
                "unwrap" | "expect" | "unwrap_or_default",
            )
            | (Self::Result(_, item), "unwrap_err" | "expect_err") => next.extend(item),
            (Self::Result(item, _), "ok") | (Self::Result(_, item), "err") => {
                next.insert(Self::Optional(item));
            }
            (wrapped, "as_ref" | "as_mut" | "as_deref" | "as_deref_mut") => {
                next.insert(wrapped);
            }
            _ => {}
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Projection {
    Zip(Box<Receiver>),
    Map(Box<Receiver>),
    Index,
    Error,
    Scope,
    Unit,
    Literal,
    Element,
    Field(String),
    Return,
    Method(String),
}

impl Receiver {
    fn typed(types: Vec<Shape>) -> Self {
        Self {
            types,
            ..Self::default()
        }
    }

    fn direct(name: Name) -> Self {
        Self::typed(vec![Shape::Named(name)])
    }

    fn project(mut self, step: Projection) -> Self {
        self.projections.push(step);
        self
    }

    fn is_type(&self, calls: &Calls, custody: &PayloadCustody, expected: &[&str]) -> bool {
        let shapes = self.shapes(calls, custody);
        !shapes.is_empty()
            && shapes.iter().all(|shape| {
                shape.nominal().is_some_and(|name| {
                    !custody
                        .resolve_where(name, |key| key.as_slice() == expected)
                        .is_empty()
                })
            })
    }

    fn shapes(&self, calls: &Calls, custody: &PayloadCustody) -> BTreeSet<Shape> {
        self.projected(calls, custody, None)
    }

    fn projected(
        &self,
        calls: &Calls,
        custody: &PayloadCustody,
        after: Option<&Projection>,
    ) -> BTreeSet<Shape> {
        let first = self.projections.first().or(after);
        let mut names = calls.expand(&self.types, custody, first);
        for alternative in &self.alternatives {
            names.extend(alternative.projected(calls, custody, first));
        }
        if names.is_empty() {
            names.insert(Shape::Unknown);
        }
        for (index, step) in self.projections.iter().enumerate() {
            let mut next = BTreeSet::new();
            for shape in names {
                let mut projected = BTreeSet::new();
                shape.advance(step, calls, custody, &mut projected);
                if projected.is_empty() {
                    next.insert(Shape::Unknown);
                }
                next.extend(calls.expand(
                    &projected,
                    custody,
                    self.projections.get(index + 1).or(after),
                ));
            }
            names = next;
        }
        names
    }
}

// A synchronous wrapper inherits the execution context of each caller.
// Driver callbacks have no incoming edge from the suspended task.
#[derive(Default)]
pub(in crate::v1) struct Calls {
    external: Vec<external::Use>,
    foreign: BTreeSet<String>,
    dependencies: BTreeMap<String, BTreeSet<String>>,
    implementations: BTreeSet<(Name, Name)>,
    limits: Vec<Limit>,
    constants: BTreeSet<Name>,
    outputs: BTreeMap<Name, Vec<Origin>>,
    inputs: BTreeMap<Name, Vec<Vec<Origin>>>,
    back_edges: Vec<Vec<Origin>>,
    grants: Vec<(Receiver, String, Vec<Origin>, Diagnostic)>,
    functions: BTreeSet<Name>,
    callbacks: Vec<(Name, bool, Receiver, Name)>,
    roots: BTreeMap<Name, BTreeSet<Name>>,
    edges: BTreeMap<Name, BTreeSet<Name>>,
    dispatch: BTreeSet<Name>,
    units: BTreeMap<Name, BTreeSet<Name>>,
    named_variants: BTreeMap<Name, BTreeSet<Name>>,
    clones: BTreeSet<Name>,
    aliases: BTreeMap<Name, BTreeSet<Shape>>,
    fields: BTreeMap<Name, BTreeSet<Shape>>,
    returns: BTreeMap<Name, BTreeSet<Shape>>,
    methods: Vec<Method>,
    candidates: BTreeMap<(String, usize), BTreeSet<Name>>,
    sites: Vec<Site>,
}

struct Method {
    caller: Name,
    asynchronous: bool,
    receiver: Receiver,
    signature: (String, usize),
    arguments: Vec<Vec<Origin>>,
    path: std::path::PathBuf,
    line: usize,
}

type Graph = BTreeMap<Name, BTreeSet<Name>>;

#[derive(Default)]
struct Dispatch {
    roots: Graph,
    edges: Graph,
    uncertain: Graph,
    ambiguous: BTreeMap<Name, Diagnostic>,
}

struct Site {
    caller: Option<Name>,
    asynchronous: bool,
    boundary: Boundary,
    argument: Receiver,
    takes_limit: bool,
    diagnostic: Diagnostic,
}

enum Boundary {
    /// A function of a format owner.
    Codec,
    /// One of the scope's own calls, where the receiver is a scope.
    Scoped(Receiver),
    Record(Receiver, Option<(String, usize)>),
    Exchange,
}

/// The codec calls a scope runs to completion. Each has an `_async` form that
/// yields between slices, which is no site.
fn runs_to_completion(method: &str) -> bool {
    matches!(method, "inspect" | "decode" | "hold")
}

/// The functions of the two format owners that run the codec to completion.
/// What a transport or a protocol builds on them, or on a scope's own calls,
/// is reached through the call graph and named nowhere here.
fn format_owner_call(module: &str, function: &str) -> bool {
    match module {
        "exact" => {
            (function.starts_with("encode") && !function.ends_with("_async"))
                || function == "commitment"
        }
        "archive" => matches!(function, "decode" | "string_fields"),
        _ => false,
    }
}

impl Calls {
    // A glob can export the type in `T::open` without exporting `open`.
    // Resolve the owner before looking up its associated function. Use the
    // same targets for the call graph, return projection and parameter flow.
    fn targets(&self, path: &[String], custody: &PayloadCustody) -> BTreeSet<Name> {
        let mut targets = custody.resolve_where(path, |key| self.functions.contains(key));
        if let Some((method, owner)) = path.split_last() {
            for mut ty in custody.resolve(owner) {
                ty.push(method.clone());
                if self.functions.contains(&ty) {
                    targets.insert(ty);
                }
            }
        }
        targets
    }

    fn arguments(&mut self, target: Name, first: usize, arguments: &[Vec<Origin>]) {
        let inputs = self.inputs.entry(target).or_default();
        for (index, argument) in arguments.iter().enumerate() {
            let position = first + index;
            if inputs.len() <= position {
                inputs.resize_with(position + 1, Vec::new);
            }
            inputs[position].extend_from_slice(argument);
        }
    }

    fn resolve_arguments(&mut self, custody: &PayloadCustody) {
        let direct = std::mem::take(&mut self.inputs);
        for (path, arguments) in direct {
            for target in self.targets(&path, custody) {
                self.arguments(target, 0, &arguments);
            }
        }
        for index in 0..self.methods.len() {
            let call = &self.methods[index];
            if call.arguments.is_empty() {
                continue;
            }
            let owners = call.receiver.shapes(self, custody);
            let arguments = call.arguments.clone();
            let method = call.signature.0.clone();
            for owner in owners.iter().filter_map(Shape::nominal) {
                let mut path = owner.clone();
                path.push(method.clone());
                for target in self.targets(&path, custody) {
                    self.arguments(target, 1, &arguments);
                }
            }
        }
    }

    fn foreign_path(&self, name: &[String]) -> bool {
        name.first().is_some_and(|root| {
            matches!(root.as_str(), "std" | "core" | "alloc") || self.foreign.contains(root)
        })
    }

    pub(in crate::v1) fn dependency(&mut self, owner: &str, package: &str, workspace: bool) {
        let name = package.replace('-', "_");
        if workspace {
            self.dependencies
                .entry(owner.replace('-', "_"))
                .or_default()
                .insert(name);
        } else {
            self.foreign.insert(name);
        }
    }

    fn reachable_packages(&self, owner: &str) -> BTreeSet<String> {
        let mut pending = vec![owner.to_owned()];
        let mut seen = BTreeSet::new();
        while let Some(package) = pending.pop() {
            if seen.insert(package.clone())
                && let Some(children) = self.dependencies.get(&package)
            {
                pending.extend(children.iter().cloned());
            }
        }
        seen
    }

    fn expand<'a>(
        &self,
        shapes: impl IntoIterator<Item = &'a Shape>,
        custody: &PayloadCustody,
        step: Option<&Projection>,
    ) -> BTreeSet<Shape> {
        let mut pending: Vec<_> = shapes
            .into_iter()
            .cloned()
            .map(|shape| (shape, BTreeMap::new()))
            .collect();
        let mut result = BTreeSet::new();
        while let Some((shape, path)) = pending.pop() {
            let (name, args) = match shape {
                // Dereference only when the next projection belongs to the
                // pointee. Keep the alias ancestry through dereferencing.
                Shape::Pointer(kind, items) if !kind.handles(step) => {
                    pending.extend(items.into_iter().map(|item| (item, path.clone())));
                    continue;
                }
                Shape::Array(elements) => {
                    let items: BTreeSet<_> = elements
                        .iter()
                        .flat_map(|element| element.shapes(self, custody))
                        .collect();
                    result.insert(Shape::Sequence(items.into_iter().collect()));
                    continue;
                }
                Shape::Prelude(name, args) => {
                    if custody.resolve(&name).is_empty()
                        && custody
                            .resolve_where(&name, |key| self.aliases.contains_key(key))
                            .is_empty()
                        && let Some(id) = name.last()
                        && let Some(module) = Shape::prelude_module(id)
                    {
                        let standard = vec!["std".into(), module.into(), id.clone()];
                        pending.push((Shape::Applied(standard, args), path));
                        continue;
                    }
                    (name, args)
                }
                Shape::Applied(name, args) => (name, args),
                Shape::Local(local, _) if self.aliases.contains_key(&local) => (local, Vec::new()),
                Shape::Local(_, name) | Shape::Named(name) => (name, Vec::new()),
                Shape::Parameter(_) => {
                    result.insert(Shape::Unknown);
                    continue;
                }
                other => {
                    result.insert(other);
                    continue;
                }
            };
            let aliases = custody.resolve_where(&name, |key| self.aliases.contains_key(key));
            if !aliases.is_empty() {
                // Nested identity applications consume an argument layer.
                // A recursive alias may instead grow its arguments forever.
                let depth = Shape::application_depth(&args);
                for alias in aliases {
                    let mut branch = path.clone();
                    if branch
                        .insert(alias.clone(), depth)
                        .is_some_and(|old| depth >= old)
                    {
                        result.insert(Shape::Unknown);
                        continue;
                    }
                    for definition in &self.aliases[&alias] {
                        for value in definition.instantiate(&args) {
                            pending.push((value, branch.clone()));
                        }
                    }
                }
                continue;
            }
            let mut declarations = custody.resolve(&name);
            if declarations.is_empty() {
                let external = custody.resolve_where(&name, |key| self.foreign_path(key));
                if !external.is_empty() {
                    for target in external {
                        if args.is_empty() {
                            result.insert(Shape::Foreign(target));
                        } else if let Some(items) = Shape::wrapper(&target, &args) {
                            pending.extend(items.into_iter().map(|item| (item, path.clone())));
                        } else {
                            result.insert(Shape::Unknown);
                        }
                    }
                    continue;
                }
                declarations.insert(name);
            }
            result.extend(declarations.into_iter().map(|ty| {
                if args.is_empty() {
                    Shape::Named(ty)
                } else {
                    Shape::Applied(ty, args.clone())
                }
            }));
        }
        result
    }

    fn edge(&mut self, context: &Context, callee: Name) {
        if let Some(caller) = &context.caller {
            let edges = if context.asynchronous {
                &mut self.roots
            } else {
                &mut self.edges
            };
            edges.entry(caller.clone()).or_default().insert(callee);
        }
    }

    fn dispatch_graph(&self, custody: &PayloadCustody) -> Dispatch {
        let mut graph = Dispatch {
            roots: self.roots.clone(),
            edges: self.edges.clone(),
            ..Dispatch::default()
        };
        // A method named `run` interrupts reachability only when its receiver
        // resolves to the driver scope after field and result collection.
        for (caller, asynchronous, receiver, callback) in &self.callbacks {
            if !receiver.is_type(self, custody, &SCOPE) {
                let links = if *asynchronous {
                    &mut graph.roots
                } else {
                    &mut graph.edges
                };
                links
                    .entry(caller.clone())
                    .or_default()
                    .insert(callback.clone());
            }
        }
        let mut packages = BTreeMap::new();
        for (index, call) in self.methods.iter().enumerate() {
            let links = if call.asynchronous {
                &mut graph.roots
            } else {
                &mut graph.edges
            };
            let (method, arity) = &call.signature;
            for shape in call.receiver.shapes(self, custody) {
                match shape {
                    Shape::Named(mut owner) | Shape::Applied(mut owner, _) => {
                        owner.push(method.clone());
                        links.entry(call.caller.clone()).or_default().insert(owner);
                    }
                    Shape::Unknown => {
                        if let Some(candidates) = self.candidates.get(&call.signature) {
                            let root = &call.caller[0];
                            let reachable = packages
                                .entry(root)
                                .or_insert_with(|| self.reachable_packages(root));
                            let targets: BTreeSet<_> = candidates
                                .iter()
                                .filter(|name| reachable.contains(&name[0]))
                                .cloned()
                                .collect();
                            if targets.is_empty() {
                                continue;
                            }
                            let mut via = call.caller.clone();
                            via.push(format!("<unresolved receiver: {method}/{arity} #{index}>"));
                            links
                                .entry(call.caller.clone())
                                .or_default()
                                .insert(via.clone());
                            graph.ambiguous.insert(via.clone(), Diagnostic::new(
                                    &call.path, call.line, "unresolved-codec-dispatch",
                                    format!("resolve {method}/{arity} before assuming a codec path; possible async path: "),
                                ));
                            graph.uncertain.insert(via, targets);
                        }
                    }
                    _ => {}
                }
            }
        }
        graph
    }

    // Only propagate the possibility of codec work backwards. An ambiguous
    // call must never establish reachability of any particular implementation.
    fn possible_paths(
        &self,
        graph: &Dispatch,
        custody: &PayloadCustody,
        sites: &[(&Site, bool)],
    ) -> BTreeSet<Name> {
        let mut reverse = Graph::new();
        for (caller, children) in graph.edges.iter().chain(&graph.uncertain) {
            for child in children {
                if graph.uncertain.contains_key(child) {
                    reverse
                        .entry(child.clone())
                        .or_default()
                        .insert(caller.clone());
                }
                for target in self.targets(child, custody) {
                    reverse.entry(target).or_default().insert(caller.clone());
                }
            }
        }
        let mut pending: Vec<_> = sites
            .iter()
            .filter_map(|(site, _)| site.caller.clone())
            .collect();
        let mut seen = BTreeSet::new();
        while let Some(name) = pending.pop() {
            if seen.insert(name.clone())
                && let Some(parents) = reverse.get(&name)
            {
                pending.extend(parents.iter().cloned());
            }
        }
        seen
    }

    fn witnesses(
        &self,
        custody: &PayloadCustody,
        sites: &[(&Site, bool)],
        diagnostics: &mut Vec<Diagnostic>,
    ) -> BTreeMap<Name, Vec<Name>> {
        let graph = self.dispatch_graph(custody);
        let possible_paths = self.possible_paths(&graph, custody, sites);
        // Ordered seeds and successors make equal-length witnesses stable.
        let mut pending = VecDeque::new();
        for (root, targets) in graph.roots {
            for target in targets {
                pending.push_back((target, vec![root.clone()]));
            }
        }
        let mut reached = BTreeMap::new();
        while let Some((target, prefix)) = pending.pop_front() {
            if let Some(diagnostic) = graph.ambiguous.get(&target) {
                if possible_paths.contains(&target) {
                    let mut finding = diagnostic.clone();
                    finding.detail.push_str(&chain(&prefix));
                    diagnostics.push(finding);
                }
                continue;
            }
            for name in self.targets(&target, custody) {
                if reached.contains_key(&name) {
                    continue;
                }
                let mut path = prefix.clone();
                path.push(name.clone());
                if let Some(children) = graph.edges.get(&name) {
                    pending.extend(children.iter().map(|child| (child.clone(), path.clone())));
                }
                reached.insert(name, path);
            }
        }
        reached
    }

    fn fixed_path(
        &self,
        sources: &[Origin],
        custody: &PayloadCustody,
        active: &mut BTreeSet<Name>,
    ) -> BTreeSet<Option<(std::path::PathBuf, usize)>> {
        // None denotes a fixed value local to the narrowing expression.
        // Only the first call that supplies it replaces that location.
        let mut sites = BTreeSet::new();
        for source in sources {
            match source {
                Origin::Literal => {
                    sites.insert(None);
                }
                Origin::All(inputs) => {
                    let mut operands = BTreeSet::new();
                    for input in inputs {
                        let fixed = self.fixed_path(input, custody, active);
                        if fixed.is_empty() {
                            operands.clear();
                            break;
                        }
                        operands.extend(fixed);
                    }
                    if operands.len() > 1 {
                        operands.remove(&None);
                    }
                    sites.extend(operands);
                }
                Origin::Path(name) => {
                    if !custody
                        .resolve_where(name, |key| self.constants.contains(key))
                        .is_empty()
                    {
                        sites.insert(None);
                    }
                }
                Origin::Query(receiver) => {
                    if receiver.is_type(self, custody, &SCOPE) {
                        sites.insert(None);
                    }
                }
                Origin::Supplied(path, line, values) => {
                    for site in self.fixed_path(values, custody, active) {
                        sites.insert(site.or_else(|| Some((path.clone(), *line))));
                    }
                }
                Origin::BackEdge(index) => {
                    let key = vec![format!("<loop {index}>")];
                    if active.insert(key.clone()) {
                        sites.extend(self.fixed_path(&self.back_edges[*index], custody, active));
                        active.remove(&key);
                    }
                }
                Origin::Parameter(owner, index) => {
                    let mut key = owner.clone();
                    key.push(format!("<argument {index}>"));
                    if !active.insert(key.clone()) {
                        continue;
                    }
                    if let Some(values) =
                        self.inputs.get(owner).and_then(|inputs| inputs.get(*index))
                    {
                        sites.extend(self.fixed_path(values, custody, active));
                    }
                    active.remove(&key);
                }
                Origin::Call(name) => {
                    for target in self.targets(name, custody) {
                        if let Some(values) = self.outputs.get(&target)
                            && active.insert(target.clone())
                        {
                            sites.extend(self.fixed_path(values, custody, active));
                            active.remove(&target);
                        }
                    }
                }
            }
        }
        sites
    }

    fn invalid_limit(&self, custody: &PayloadCustody, limit: &Limit) -> bool {
        let resolves = |path: &Name, expected: &[&str]| {
            !custody
                .resolve_where(path, |name| name.as_slice() == expected)
                .is_empty()
        };
        let implements = |expected: &[&str]| resolves(&limit.contract, expected);
        match &limit.field {
            LimitField::Bytes(projection) => {
                implements(&CONTRACT)
                    && !projection.as_ref().is_some_and(|(subject, source)| {
                        [TRANSPORT, ENVELOPE].iter().any(|expected| {
                            resolves(source, expected)
                                && self.implementations.iter().any(|(declared, target)| {
                                    target == subject && resolves(declared, expected)
                                })
                        })
                    })
            }
            LimitField::Message(origin) => {
                implements(&TRANSPORT)
                    && match origin {
                        Some(Origin::Path(path)) => {
                            let targets = custody.resolve_where(path, |name| {
                                self.constants.contains(name) || self.foreign_path(name)
                            });
                            targets.len() != 1
                                || targets.iter().any(|name| !self.foreign_path(name))
                        }
                        _ => true,
                    }
            }
            LimitField::Overhead => implements(&ENVELOPE),
            LimitField::Override => implements(&TRANSPORT) || implements(&ENVELOPE),
        }
    }

    fn check_limits(&self, custody: &PayloadCustody, diagnostics: &mut Vec<Diagnostic>) {
        for limit in &self.limits {
            if self.invalid_limit(custody, limit) {
                diagnostics.push(limit.diagnostic.clone());
            }
        }
        for (receiver, method, sources, diagnostic) in &self.grants {
            let result = receiver.clone().project(Projection::Method(method.clone()));
            if [SCOPE.as_slice(), RPC.as_slice()]
                .iter()
                .any(|ty| receiver.is_type(self, custody, ty) && result.is_type(self, custody, ty))
            {
                for location in self.fixed_path(sources, custody, &mut BTreeSet::new()) {
                    let mut finding = diagnostic.clone();
                    if let Some((path, line)) = location {
                        finding.path = path;
                        finding.line = line;
                    }
                    diagnostics.push(finding);
                }
            }
        }
    }

    fn possible_record(&self, method: &(String, usize), declared: impl Fn(&Name) -> bool) -> bool {
        self.candidates.get(method).is_none_or(|targets| {
            targets.iter().any(|target| {
                let mut owner = target.clone();
                owner.pop();
                declared(&owner)
            })
        })
    }

    pub(in crate::v1) fn payloads(&self, custody: &PayloadCustody) -> Vec<Name> {
        let mut payloads = Vec::new();
        for (contract, path) in &self.implementations {
            if custody.is_payload(contract) {
                payloads.push(path.clone());
                payloads.extend(custody.resolve(path));
            }
        }
        payloads
    }

    pub(in crate::v1) fn check(
        &mut self,
        custody: &PayloadCustody,
        payloads: &BTreeSet<Name>,
        diagnostics: &mut Vec<Diagnostic>,
    ) {
        self.resolve_arguments(custody);
        self.check_limits(custody, diagnostics);
        let mut sites = Vec::new();
        let is_record =
            |ty: &Name| payloads.contains(ty) || !custody.resolve(ty).is_disjoint(payloads);
        for site in &self.sites {
            let mut takes_limit = site.takes_limit;
            if let Boundary::Scoped(receiver) = &site.boundary
                && !receiver.is_type(self, custody, &SCOPE)
            {
                continue;
            }
            if let Boundary::Record(owner, method) = &site.boundary {
                let owners = owner.shapes(self, custody);
                let declared = owners
                    .iter()
                    .any(|shape| shape.nominal().is_some_and(is_record));
                if !declared && !owners.contains(&Shape::Unknown) {
                    continue;
                }
                // Calls into non-record wrappers are checked at the codec
                // inside the wrapper, through the ordinary method edge.
                if !declared
                    && method
                        .as_ref()
                        .is_some_and(|key| !self.possible_record(key, is_record))
                {
                    continue;
                }
                takes_limit &= declared;
            }
            sites.push((site, takes_limit));
        }
        let reached = self.witnesses(custody, &sites, diagnostics);
        for (site, takes_limit) in sites {
            let required = match site.boundary {
                Boundary::Scoped(_) => None,
                Boundary::Exchange => Some(RPC.as_slice()),
                Boundary::Codec if !takes_limit => None,
                Boundary::Codec | Boundary::Record(..) => Some(SCOPE.as_slice()),
            };
            if required.is_some_and(|ty| !site.argument.is_type(self, custody, ty)) {
                let (rule, detail) = if takes_limit {
                    (
                        "literal-codec-limit",
                        "obtain the byte ceiling from the contract scope",
                    )
                } else {
                    (
                        "unscoped-record",
                        "pass the process scope through the record boundary",
                    )
                };
                diagnostics.push(Diagnostic::new(
                    &site.diagnostic.path,
                    site.diagnostic.line,
                    rule,
                    detail,
                ));
            }
            let mut diagnostic = site.diagnostic.clone();
            if site.asynchronous {
                if let Some(root) = &site.caller {
                    diagnostic.detail.push_str("; async root: ");
                    diagnostic.detail.push_str(&root.join("::"));
                }
            } else if let Some(path) = site.caller.as_ref().and_then(|name| reached.get(name)) {
                diagnostic.detail.push_str("; async path: ");
                diagnostic.detail.push_str(&chain(path));
                if path.iter().any(|name| self.dispatch.contains(name)) {
                    diagnostic.detail.push_str(" (possible trait dispatch)");
                }
            } else {
                continue;
            }
            diagnostics.push(diagnostic);
        }
    }
}

fn chain(path: &[Name]) -> String {
    path.iter()
        .map(|name| name.join("::"))
        .collect::<Vec<_>>()
        .join(" -> ")
}

#[derive(Default)]
pub(super) struct Context {
    pub(super) asynchronous: bool,
    pub(super) output: Option<proc_macro2::LineColumn>,
    generics: syn::Generics,
    caller: Option<Name>,
    bindings: Vec<(String, Receiver)>,
    mapped: BTreeMap<(usize, usize), Receiver>,
}

impl Context {
    fn lookup(&self, id: &syn::Ident) -> Option<&Receiver> {
        let name = spelling(id);
        self.bindings
            .iter()
            .rev()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value)
    }
}

// Only a projection of the implementing type can use its declared grant.
// Resolve the trait and the matching impl after collecting the workspace.
fn limit_source(expression: &syn::Expr) -> Option<syn::Path> {
    let syn::Expr::Path(path) = expression else {
        return None;
    };
    let receiver = path.qself.as_ref()?;
    if !matches!(&*receiver.ty, syn::Type::Path(ty) if ty.path.is_ident("Self"))
        || receiver.position + 1 != path.path.segments.len()
        || receiver.position == 0
    {
        return None;
    }
    let mut source = path.path.clone();
    let field = source.segments.pop()?;
    source.segments.pop_punct();
    (field.ident == "LIMIT").then_some(source)
}

fn numeric(expression: &syn::Expr) -> bool {
    match expression {
        syn::Expr::Lit(value) => matches!(value.lit, syn::Lit::Int(_)),
        syn::Expr::Binary(value) => numeric(&value.left) && numeric(&value.right),
        syn::Expr::Paren(value) => numeric(&value.expr),
        _ => false,
    }
}

impl Bindings for Checker<'_> {
    type Value = Receiver;

    fn repeated(&mut self, visit: impl FnOnce(&mut Self)) {
        // Only bindings alive on entry survive to another iteration. Resolve
        // their cyclic definitions after visiting the body, without revisiting
        // syntax or emitting duplicate diagnostics.
        let first = self.custody.calls.back_edges.len();
        let depth = self.codec.bindings.len();
        for (_, binding) in &mut self.codec.bindings {
            let edges = &mut self.custody.calls.back_edges;
            binding.allowance.push(Origin::BackEdge(edges.len()));
            edges.push(Vec::new());
        }
        visit(self);
        for (index, (_, binding)) in self.codec.bindings[..depth].iter().enumerate() {
            let edges = &mut self.custody.calls.back_edges[first + index];
            if let Some(start) = binding
                .allowance
                .iter()
                .position(|value| matches!(value, Origin::BackEdge(id) if *id == first + index))
            {
                edges.extend_from_slice(&binding.allowance[start + 1..]);
            }
        }
    }

    fn values(&mut self) -> &mut Vec<(String, Receiver)> {
        &mut self.codec.bindings
    }

    fn initialized(&mut self, ty: &syn::Type, expression: &syn::Expr) {
        self.external_input(expression, |check| check.typed(ty, &check.codec.generics));
    }

    fn value(&self, expression: &syn::Expr) -> Receiver {
        let mut receiver = self.receiver(expression);
        receiver.allowance = self.origins(expression);
        receiver
    }

    fn alternatives(alternatives: Vec<Receiver>) -> Receiver {
        Receiver {
            allowance: alternatives
                .iter()
                .flat_map(|value| value.allowance.iter().cloned())
                .collect(),
            alternatives,
            ..Receiver::default()
        }
    }

    fn project(&self, value: &Receiver, part: Part<'_>) -> Receiver {
        match part {
            Part::Typed(ty) => Receiver {
                allowance: value.allowance.clone(),
                ..self.typed(ty, &self.codec.generics)
            },
            Part::Element => value.clone().project(Projection::Element),
            Part::Field(Some(path), member) => match self.resolve(path).join("::").as_str() {
                "Err"
                | "Result::Err"
                | "std::result::Result::Err"
                | "core::result::Result::Err" => value.clone().project(Projection::Error),
                "Ok"
                | "Result::Ok"
                | "std::result::Result::Ok"
                | "core::result::Result::Ok"
                | "Some"
                | "Option::Some"
                | "std::option::Option::Some"
                | "core::option::Option::Some" => value.clone().project(Projection::Field(member)),
                _ => Receiver::direct(self.qualified(path)).project(Projection::Field(member)),
            },
            Part::Field(None, member) => value.clone().project(Projection::Field(member)),
        }
    }
}

impl Checker<'_> {
    pub(super) fn assigned(&mut self, id: &syn::Ident, expression: &syn::Expr) {
        let sources = self.origins(expression);
        let name = spelling(id);
        if let Some((_, binding)) = self
            .codec
            .bindings
            .iter_mut()
            .rev()
            .find(|(key, _)| *key == name)
        {
            // An assignment may be conditional. Keep all reaching alternatives.
            binding.allowance.extend(sources);
        }
    }

    pub(super) fn local_constant(&mut self, id: &syn::Ident) {
        self.codec.bindings.push((
            spelling(id),
            Receiver {
                allowance: vec![Origin::Literal],
                ..Receiver::default()
            },
        ));
    }

    pub(super) fn constant(&mut self, id: &syn::Ident, associated: bool) {
        if !associated && self.codec.caller.is_some() {
            return;
        }
        let mut name = if associated {
            self.subject.as_ref().unwrap_or(&self.module).clone()
        } else {
            self.module.clone()
        };
        name.push(spelling(id));
        self.custody.calls.constants.insert(name);
    }

    pub(super) fn returned(&mut self, expression: &syn::Expr) {
        self.external_input(expression, |check| {
            check
                .codec
                .caller
                .as_ref()
                .and_then(|name| check.custody.calls.returns.get(name))
                .map(|types| Receiver::typed(types.iter().cloned().collect()))
                .unwrap_or_default()
        });
        if let Some(caller) = &self.codec.caller {
            let sources = self.origins(expression);
            self.custody
                .calls
                .outputs
                .entry(caller.clone())
                .or_default()
                .extend(sources);
        }
    }

    // Any fixed return branch can supply a ceiling. Arithmetic and conversions
    // require all operands to be fixed: subtracting framing overhead from a
    // socket grant still depends on the socket.
    fn origins(&self, expression: &syn::Expr) -> Vec<Origin> {
        use syn::Expr;
        let tail = |block: &syn::Block| match block.stmts.last() {
            Some(syn::Stmt::Expr(value, None)) => self.origins(value),
            _ => Vec::new(),
        };
        match expression {
            Expr::Block(value) => tail(&value.block),
            Expr::If(value) => {
                let mut sources = tail(&value.then_branch);
                if let Some((_, other)) = &value.else_branch {
                    sources.extend(self.origins(other));
                }
                sources
            }
            Expr::Match(value) => value
                .arms
                .iter()
                .flat_map(|arm| self.origins(&arm.body))
                .collect(),
            Expr::Lit(lit) if matches!(lit.lit, syn::Lit::Int(_)) => vec![Origin::Literal],
            Expr::Path(value) => value
                .path
                .get_ident()
                .and_then(|id| self.codec.lookup(id))
                .map_or_else(
                    || vec![Origin::Path(self.qualified(&value.path))],
                    |binding| binding.allowance.clone(),
                ),
            Expr::Binary(value) => vec![Origin::All(vec![
                self.origins(&value.left),
                self.origins(&value.right),
            ])],
            Expr::Cast(value) => self.origins(&value.expr),
            Expr::Reference(value) => self.origins(&value.expr),
            Expr::Paren(value) => self.origins(&value.expr),
            Expr::Group(value) => self.origins(&value.expr),
            Expr::Try(value) => self.origins(&value.expr),
            Expr::Unary(value) => self.origins(&value.expr),
            Expr::Call(call) => {
                let mut sources = Vec::new();
                if let Expr::Path(path) = &*call.func {
                    sources.push(Origin::Call(self.qualified(&path.path)));
                }
                sources.push(Origin::All(
                    call.args.iter().map(|arg| self.origins(arg)).collect(),
                ));
                sources
            }
            Expr::MethodCall(call) => {
                let mut sources = self.origins(&call.receiver);
                if call.args.is_empty() {
                    let mut receiver = self.receiver(&call.receiver);
                    receiver.allowance.clear();
                    sources.push(Origin::Query(Box::new(receiver)));
                }
                if call.args.is_empty() {
                    sources
                } else {
                    let mut operands = vec![sources];
                    operands.extend(call.args.iter().map(|arg| self.origins(arg)));
                    vec![Origin::All(operands)]
                }
            }
            _ => Vec::new(),
        }
    }

    fn check_grant(&mut self, receiver: &Receiver, method: &syn::Ident, argument: &syn::Expr) {
        let sources = self.origins(argument);
        if !sources.is_empty() {
            self.custody.calls.grants.push((
                receiver.clone(),
                spelling(method),
                sources,
                Diagnostic::new(
                    self.path,
                    method.span().start().line,
                    "borrowed-codec-limit",
                    "narrow admission only with the transport's grant",
                ),
            ));
        }
    }

    pub(super) fn callback(&mut self, call: &syn::ExprMethodCall, binding: &syn::Pat) -> Context {
        let receiver = self.receiver(&call.receiver);
        let previous = self.detached();
        self.bind(binding, &receiver);
        if let (Some(caller), Some(callback)) = (&previous.caller, &self.codec.caller) {
            self.custody.calls.callbacks.push((
                caller.clone(),
                previous.asynchronous,
                receiver,
                callback.clone(),
            ));
        }
        previous
    }

    /// Enter a closure that does not run in its caller's task. It keeps the
    /// caller's bindings and has no incoming edge of its own.
    pub(super) fn detached(&mut self) -> Context {
        let previous = std::mem::take(&mut self.codec);
        self.codec.bindings.clone_from(&previous.bindings);
        self.codec.generics.clone_from(&previous.generics);
        if let Some(caller) = &previous.caller {
            let functions = &mut self.custody.calls.functions;
            let mut callback = caller.clone();
            callback.push(format!("<callback {}>", functions.len()));
            functions.insert(callback.clone());
            self.codec.caller = Some(callback);
        }
        previous
    }

    /// The closure handed to Tokio's blocking pool: it holds a thread kept
    /// for that, never a worker.
    pub(super) fn blocking_closure<'a>(
        &self,
        call: &'a syn::ExprCall,
    ) -> Option<&'a syn::ExprClosure> {
        let syn::Expr::Path(path) = &*call.func else {
            return None;
        };
        let syn::Expr::Closure(work) = call.args.first()? else {
            return None;
        };
        (self.resolve(&path.path) == ["tokio", "task", "spawn_blocking"]
            && work.asyncness.is_none())
        .then_some(work)
    }

    fn qualified(&self, path: &syn::Path) -> Name {
        let parts = self.resolve(path);
        if let [first, tail @ ..] = parts.as_slice()
            && first == "Self"
            && let Some(owner) = &self.subject
        {
            let mut name = owner.clone();
            name.extend_from_slice(tail);
            return name;
        }
        self.custody.qualify(&self.module, &parts)
    }

    pub(super) fn enter_impl(&mut self, ty: &syn::Type, item: &syn::ItemImpl) {
        if let syn::Type::Path(path) = ty {
            let subject = self.qualified(&path.path);
            if let Some((contract, _)) = &item.trait_ {
                if self.clone_trait(contract) {
                    self.custody.calls.clones.insert(subject.clone());
                }
                let name = self.qualified(contract);
                self.custody
                    .calls
                    .implementations
                    .insert((name.clone(), subject.clone()));
                self.implemented = Some(name);
            }
            self.subject = Some(subject);
        }
    }

    fn typed(&self, ty: &syn::Type, generics: &syn::Generics) -> Receiver {
        Receiver::typed(self.receiver_types(ty, generics))
    }

    fn receiver_types(&self, ty: &syn::Type, generics: &syn::Generics) -> Vec<Shape> {
        let bounds = match ty {
            syn::Type::Reference(reference) => {
                return self.receiver_types(&reference.elem, generics);
            }
            syn::Type::Paren(inner) => return self.receiver_types(&inner.elem, generics),
            syn::Type::Group(inner) => return self.receiver_types(&inner.elem, generics),
            syn::Type::TraitObject(object) => &object.bounds,
            syn::Type::ImplTrait(object) => &object.bounds,
            syn::Type::Path(path) => {
                let Some(param) = generics
                    .type_params()
                    .find(|p| path.path.is_ident(&p.ident))
                else {
                    return self.path_types(&path.path, generics);
                };
                let predicates = generics
                    .where_clause
                    .iter()
                    .flat_map(|clause| &clause.predicates);
                let additional = predicates.filter_map(|predicate| match predicate {
                    syn::WherePredicate::Type(bound) if bound.bounded_ty == *ty => {
                        Some(&bound.bounds)
                    }
                    _ => None,
                });
                let bounds = self.traits(param.bounds.iter().chain(additional.flatten()), generics);
                if bounds.is_empty()
                    && let Some(index) = generics.type_params().position(|p| p.ident == param.ident)
                {
                    return vec![Shape::Parameter(index)];
                }
                return bounds;
            }
            syn::Type::FnPtr(function) => return vec![self.callable(&function.output, generics)],
            syn::Type::Tuple(tuple) => {
                return vec![Shape::Tuple(
                    tuple
                        .elems
                        .iter()
                        .map(|ty| self.typed(ty, generics))
                        .collect(),
                )];
            }
            syn::Type::Slice(slice) => {
                return vec![Shape::Sequence(self.receiver_types(&slice.elem, generics))];
            }
            syn::Type::Array(array) => {
                return vec![Shape::Sequence(self.receiver_types(&array.elem, generics))];
            }
            _ => return Vec::new(),
        };
        self.traits(bounds.iter(), generics)
    }

    fn callable(&self, output: &syn::ReturnType, generics: &syn::Generics) -> Shape {
        let result = match output {
            syn::ReturnType::Type(_, ty) => self.typed(ty, generics),
            syn::ReturnType::Default => Receiver::default(),
        };
        Shape::Closure(Box::new(result))
    }

    fn traits<'a>(
        &self,
        bounds: impl Iterator<Item = &'a syn::TypeParamBound>,
        generics: &syn::Generics,
    ) -> Vec<Shape> {
        bounds
            .filter_map(|bound| match bound {
                syn::TypeParamBound::Trait(bound) => {
                    if let Some(syn::PathArguments::Parenthesized(args)) =
                        bound.path.segments.last().map(|segment| &segment.arguments)
                    {
                        return Some(self.callable(&args.output, generics));
                    }
                    Some(Shape::Named(self.qualified(&bound.path)))
                }
                _ => None,
            })
            .collect()
    }

    pub(super) fn enter_function(
        &mut self,
        signature: &syn::Signature,
        associated: bool,
    ) -> Context {
        let previous = std::mem::take(&mut self.codec);
        let mut generics = signature.generics.clone();
        if associated {
            let method = std::mem::replace(&mut generics.params, self.impl_generics.params.clone());
            generics.params.extend(method);
            if let Some(clause) = &self.impl_generics.where_clause {
                generics
                    .make_where_clause()
                    .predicates
                    .extend(clause.predicates.iter().cloned());
            }
        }
        let name = spelling(&signature.ident);
        let mut caller = self.module.clone();
        if associated && let Some(subject) = &self.subject {
            caller.clone_from(subject);
            self.codec
                .bindings
                .push(("self".into(), Receiver::direct(subject.clone())));
        }
        caller.push(name.clone());
        for (index, input) in signature.inputs.iter().enumerate() {
            if let syn::FnArg::Typed(arg) = input {
                let mut value = self.typed(&arg.ty, &generics);
                value
                    .allowance
                    .push(Origin::Parameter(caller.clone(), index));
                self.bind(&arg.pat, &value);
            }
        }
        if let syn::ReturnType::Type(_, ty) = &signature.output {
            let types = self.receiver_types(ty, &generics);
            self.custody
                .calls
                .returns
                .entry(caller.clone())
                .or_default()
                .extend(types);
        }
        let calls = &mut self.custody.calls;
        calls.functions.insert(caller.clone());
        if associated && signature.receiver().is_some() {
            calls
                .candidates
                .entry((name.clone(), signature.inputs.len() - 1))
                .or_default()
                .insert(caller.clone());
        }
        if associated && let Some(contract) = &self.implemented {
            let mut dispatch = contract.clone();
            dispatch.push(name);
            calls.functions.insert(dispatch.clone());
            calls.dispatch.insert(dispatch.clone());
            calls
                .edges
                .entry(dispatch)
                .or_default()
                .insert(caller.clone());
        }
        self.codec.asynchronous = signature.asyncness.is_some();
        self.codec.generics = generics;
        self.codec.caller = Some(caller);
        previous
    }

    pub(super) fn receiver_alias(&mut self, item: &syn::ItemType) {
        let mut name = self.module.clone();
        name.push(spelling(&item.ident));
        let types = self.receiver_types(&item.ty, &item.generics);
        self.custody
            .calls
            .aliases
            .entry(name)
            .or_default()
            .extend(types);
    }

    fn path_types(&self, path: &syn::Path, generics: &syn::Generics) -> Vec<Shape> {
        if path.is_ident("Self")
            && let Some(subject) = &self.subject_type
        {
            return self.path_types(subject, &self.impl_generics);
        }
        let named = || {
            let resolved = self.qualified(path);
            if let Some(id) = path.get_ident() {
                let mut local = self.module.clone();
                local.push(spelling(id));
                if local != resolved && id != "Self" {
                    return vec![Shape::Local(local, resolved)];
                }
            }
            vec![Shape::Named(resolved)]
        };
        let Some(syn::PathArguments::AngleBracketed(args)) =
            path.segments.last().map(|segment| &segment.arguments)
        else {
            return named();
        };
        let arguments: Vec<_> = args
            .args
            .iter()
            .filter_map(|arg| match arg {
                syn::GenericArgument::Type(ty) => Some(self.receiver_types(ty, generics)),
                _ => None,
            })
            .collect();
        if arguments.is_empty() {
            return named();
        }
        let resolved = self.resolve(path);
        let qualified = self.qualified(path);
        if path.leading_colon.is_none()
            && path.segments.len() == 1
            && let [name] = resolved.as_slice()
            && Shape::prelude_module(name).is_some()
        {
            return vec![Shape::Prelude(qualified, arguments)];
        }
        vec![Shape::Applied(qualified, arguments)]
    }

    fn clone_trait(&self, path: &syn::Path) -> bool {
        matches!(
            self.resolve(path).join("::").as_str(),
            "Clone" | "std::clone::Clone" | "core::clone::Clone"
        )
    }

    fn derived_clone(&mut self, ident: &syn::Ident, attributes: &[syn::Attribute]) {
        for attr in attributes
            .iter()
            .filter(|attr| attr.path().is_ident("derive"))
        {
            let Ok(paths) = attr.parse_args_with(
                syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated,
            ) else {
                continue;
            };
            if paths.iter().any(|path| self.clone_trait(path)) {
                let mut name = self.module.clone();
                name.push(spelling(ident));
                self.custody.calls.clones.insert(name);
            }
        }
    }

    pub(super) fn record_fields(&mut self, item: &syn::ItemStruct) {
        self.custody.declare(&self.module, &item.ident);
        self.derived_clone(&item.ident, &item.attrs);
        self.fields(&item.ident, None, &item.fields, &item.generics);
    }

    pub(super) fn variant_fields(&mut self, item: &syn::ItemEnum) {
        self.custody.declare(&self.module, &item.ident);
        self.derived_clone(&item.ident, &item.attrs);
        for variant in &item.variants {
            if !crate::v1::source_graph::test_only(&variant.attrs) {
                self.fields(
                    &item.ident,
                    Some(&variant.ident),
                    &variant.fields,
                    &item.generics,
                );
            }
        }
    }

    fn fields(
        &mut self,
        owner: &syn::Ident,
        variant: Option<&syn::Ident>,
        fields: &syn::Fields,
        generics: &syn::Generics,
    ) {
        let mut prefix = self.module.clone();
        prefix.push(spelling(owner));
        let subject = prefix.clone();
        prefix.extend(variant.map(spelling));
        // Constructor syntax resolves to its declared owner. A tuple
        // constructor has a return type just like an ordinary function.
        let calls = &mut self.custody.calls;
        match fields {
            syn::Fields::Unit => {
                calls.units.entry(prefix).or_default().insert(subject);
                return;
            }
            syn::Fields::Unnamed(_) => {
                calls.functions.insert(prefix.clone());
                calls
                    .returns
                    .entry(prefix.clone())
                    .or_default()
                    .insert(Shape::Named(subject));
            }
            syn::Fields::Named(_) if variant.is_some() => {
                calls
                    .named_variants
                    .entry(prefix.clone())
                    .or_default()
                    .insert(subject);
            }
            syn::Fields::Named(_) => {}
        }
        for (index, field) in fields.iter().enumerate() {
            if crate::v1::source_graph::test_only(&field.attrs) {
                continue;
            }
            let mut key = prefix.clone();
            key.push(
                field
                    .ident
                    .as_ref()
                    .map_or_else(|| index.to_string(), spelling),
            );
            let types = self.receiver_types(&field.ty, generics);
            self.custody
                .calls
                .fields
                .entry(key)
                .or_default()
                .extend(types);
        }
    }

    fn receiver(&self, expression: &syn::Expr) -> Receiver {
        match expression {
            syn::Expr::Group(value) => self.receiver(&value.expr),
            syn::Expr::Array(array) => Receiver::typed(vec![Shape::Array(
                array.elems.iter().map(|item| self.receiver(item)).collect(),
            )]),
            syn::Expr::Repeat(array) => {
                Receiver::typed(vec![Shape::Array(vec![self.receiver(&array.expr)])])
            }
            syn::Expr::Tuple(tuple) => Receiver {
                types: vec![Shape::Tuple(
                    tuple.elems.iter().map(|expr| self.receiver(expr)).collect(),
                )],
                ..Receiver::default()
            },
            syn::Expr::Reference(value) => self.receiver(&value.expr),
            syn::Expr::Paren(value) => self.receiver(&value.expr),
            syn::Expr::Await(value) => self.receiver(&value.base),
            syn::Expr::Index(value) => self.receiver(&value.expr).project(Projection::Index),
            syn::Expr::Closure(value) => {
                Receiver::typed(vec![Shape::Closure(Box::new(self.receiver(&value.body)))])
            }
            syn::Expr::Block(value) => match value.block.stmts.last() {
                Some(syn::Stmt::Expr(result, None)) => self.receiver(result),
                _ => Receiver::default(),
            },
            syn::Expr::Try(value) => self
                .receiver(&value.expr)
                .project(Projection::Field("0".into())),
            syn::Expr::Unary(value) if matches!(value.op, syn::UnOp::Deref(_)) => {
                self.receiver(&value.expr)
            }
            syn::Expr::Path(value) => {
                if let Some(id) = value.path.get_ident()
                    && let Some(receiver) = self.codec.lookup(id)
                {
                    return receiver.clone();
                }
                Receiver::direct(self.qualified(&value.path)).project(Projection::Unit)
            }
            syn::Expr::Struct(value) => {
                Receiver::direct(self.qualified(&value.path)).project(Projection::Literal)
            }
            syn::Expr::Field(value) => self
                .receiver(&value.base)
                .project(Projection::Field(field(&value.member))),
            syn::Expr::Call(call) => match &*call.func {
                syn::Expr::Path(value) => {
                    if let Some(id) = value.path.get_ident()
                        && let Some(binding) = self.codec.lookup(id)
                    {
                        return binding.clone().project(Projection::Return);
                    }
                    Receiver::direct(self.qualified(&value.path)).project(Projection::Return)
                }
                _ => self.receiver(&call.func).project(Projection::Return),
            },
            syn::Expr::MethodCall(call) if call.method == "scope" && call.args.is_empty() => {
                self.receiver(&call.receiver).project(Projection::Scope)
            }
            syn::Expr::MethodCall(call) => {
                if call.args.len() == 1 && (call.method == "zip" || call.method == "chain") {
                    let left = self.receiver(&call.receiver);
                    let right = self.receiver(&call.args[0]);
                    return if call.method == "chain" {
                        Self::alternatives(vec![left, right])
                    } else {
                        left.project(Projection::Zip(Box::new(
                            right.project(Projection::Element),
                        )))
                    };
                }
                let start = call.method.span().start();
                if let Some(mapped) = self.codec.mapped.get(&(start.line, start.column)) {
                    return mapped.clone();
                }
                self.receiver(&call.receiver)
                    .project(Projection::Method(spelling(&call.method)))
            }
            _ => Receiver::default(),
        }
    }

    pub(super) fn element_callback(&mut self, call: &syn::ExprMethodCall) -> bool {
        use syn::visit::Visit;
        let method = spelling(&call.method);
        if method == "fold"
            && call.args.len() == 2
            && let syn::Expr::Closure(callback) = &call.args[1]
            && callback.inputs.len() == 2
        {
            self.visit_expr(&call.receiver);
            self.visit_expr(&call.args[0]);
            let accumulator = self.receiver(&call.args[0]);
            let element = self.receiver(&call.receiver).project(Projection::Element);
            self.scoped(|check| {
                check.bind(&callback.inputs[0], &accumulator);
                check.bind(&callback.inputs[1], &element);
                check.closure_body(callback);
            });
            let start = call.method.span().start();
            self.codec
                .mapped
                .insert((start.line, start.column), accumulator);
            return true;
        }
        if !matches!(
            method.as_str(),
            "map"
                | "and_then"
                | "filter_map"
                | "filter"
                | "find"
                | "for_each"
                | "any"
                | "all"
                | "inspect"
                | "take_while"
                | "skip_while"
        ) || call.args.len() != 1
        {
            return false;
        }
        let syn::Expr::Closure(callback) = &call.args[0] else {
            return false;
        };
        if callback.inputs.len() != 1 {
            return false;
        }
        self.visit_expr(&call.receiver);
        let input = self.receiver(&call.receiver);
        self.scoped(|check| {
            check.bind(
                &callback.inputs[0],
                &input.clone().project(Projection::Element),
            );
            check.closure_body(callback);
            if method == "and_then" {
                let start = call.method.span().start();
                let result = check.receiver(&callback.body);
                check
                    .codec
                    .mapped
                    .insert((start.line, start.column), result);
            }
            if matches!(method.as_str(), "map" | "filter_map") {
                let mut output = check.receiver(&callback.body);
                if method == "filter_map" {
                    output = output.project(Projection::Field("0".into()));
                }
                let start = call.method.span().start();
                check.codec.mapped.insert(
                    (start.line, start.column),
                    input.project(Projection::Map(Box::new(output))),
                );
            }
        });
        true
    }

    fn supplied(&self, argument: &syn::Expr, line: usize) -> Vec<Origin> {
        let values = self.origins(argument);
        if values.is_empty() {
            return values;
        }
        vec![Origin::Supplied(self.path.into(), line, values)]
    }

    pub(super) fn method_edge(&mut self, call: &syn::ExprMethodCall) {
        let method = spelling(&call.method);
        let receiver = self.receiver(&call.receiver);
        if call.args.len() == 1 {
            self.check_grant(&receiver, &call.method, &call.args[0]);
        }
        if let Some(caller) = &self.codec.caller {
            let line = call.method.span().start().line;
            let arguments = call
                .args
                .iter()
                .map(|arg| self.supplied(arg, line))
                .collect();
            self.custody.calls.methods.push(Method {
                caller: caller.clone(),
                asynchronous: self.codec.asynchronous,
                receiver: receiver.clone(),
                signature: (method.clone(), call.args.len()),
                arguments,
                path: self.path.into(),
                line,
            });
        }
        if runs_to_completion(&method) {
            let boundary = Boundary::Scoped(receiver.clone());
            self.codec_site(call.method.span(), boundary, None, false);
        }
        // `decode` is a scope's call and a record's: the receiver decides.
        if matches!(method.as_str(), "encode" | "decode") {
            self.codec_site(
                call.method.span(),
                Boundary::Record(receiver, Some((method.clone(), call.args.len()))),
                call.args.first(),
                method == "encode" && !call.args.is_empty(),
            );
        }
    }

    fn codec_site(
        &mut self,
        span: proc_macro2::Span,
        boundary: Boundary,
        argument: Option<&syn::Expr>,
        takes_limit: bool,
    ) {
        let argument = argument.map(|arg| self.receiver(arg)).unwrap_or_default();
        self.custody.calls.sites.push(Site {
            caller: self.codec.caller.clone(),
            asynchronous: self.codec.asynchronous,
            boundary,
            argument,
            takes_limit,
            diagnostic: Diagnostic::new(
                self.path,
                span.start().line,
                "async-codec",
                "drive the codec through the shared scope adapter",
            ),
        });
    }

    pub(super) fn starts_governance(&self, path: &syn::Path) -> bool {
        matches!(self.resolve(path).as_slice(), [.., owner, method]
            if owner == "Governance" && method == "start")
    }

    // Only a direct argument of the binary's single entry call can create
    // the process owner. A function pointer or a closure could be reused.
    pub(super) fn entry_owner(&self, file: &syn::File) -> Option<proc_macro2::LineColumn> {
        if !self.path.ends_with("src/main.rs") {
            return None;
        }
        file.items.iter().find_map(|item| {
            let syn::Item::Fn(entry) = item else {
                return None;
            };
            let [syn::Stmt::Expr(syn::Expr::Call(call), _)] = entry.block.stmts.as_slice() else {
                return None;
            };
            if entry.sig.ident != "main" {
                return None;
            }
            call.args.iter().find_map(|arg| {
                if let syn::Expr::Call(create) = arg
                    && let syn::Expr::Path(path) = &*create.func
                    && self.starts_governance(&path.path)
                {
                    Some(path.path.segments[0].ident.span().start())
                } else {
                    None
                }
            })
        })
    }

    pub(super) fn codec_call(&mut self, path: &syn::Path, call: &syn::ExprCall) {
        let resolved = self.resolve(path);
        let mut target = self.qualified(path);
        self.external_call(path, call, &target);
        if !call.args.is_empty() {
            let line = path.segments[0].ident.span().start().line;
            let arguments: Vec<_> = call
                .args
                .iter()
                .map(|arg| self.supplied(arg, line))
                .collect();
            self.custody.calls.arguments(target.clone(), 0, &arguments);
        }
        self.custody.calls.edge(&self.codec, target.clone());
        let [.., module, method] = resolved.as_slice() else {
            return;
        };
        let protocol = matches!(resolved.as_slice(),
            [root, generation, operation] if root == "sesame_storage_protocol"
                && generation == "v1"
                && matches!(operation.as_str(), "call" | "call_holding" | "negotiate"));
        let span = path.segments[0].ident.span();
        if call.args.len() == 2
            && let Some(segment) = path.segments.last()
        {
            let receiver = self.receiver(&call.args[0]);
            self.check_grant(&receiver, &segment.ident, &call.args[1]);
        }
        if format_owner_call(module, method) {
            // The binary codec's scope comes first and holds the ceiling. An
            // allowance in any place, a constant, a conversion or a
            // parameter, leaves no scope there.
            let takes_limit = module == "exact" && call.args.len() >= 2;
            self.codec_site(span, Boundary::Codec, call.args.first(), takes_limit);
            return;
        }
        if protocol {
            self.codec_site(span, Boundary::Exchange, call.args.first(), false);
            return;
        }
        target.pop();
        let owner = Receiver::direct(target);
        if runs_to_completion(method) {
            self.codec_site(span, Boundary::Scoped(owner.clone()), None, false);
        }
        if matches!(method.as_str(), "decode" | "encode") {
            let boundary = Boundary::Record(owner, None);
            self.codec_site(span, boundary, call.args.first(), false);
        }
    }

    pub(super) fn contract_limit(&mut self, item: &syn::ItemImpl) {
        if let Some((contract, _)) = &item.trait_ {
            let owner = self.qualified(contract);
            for field in &item.items {
                if let syn::ImplItem::Const(limit) = field {
                    let field = match spelling(&limit.ident).as_str() {
                        "BYTES" if !numeric(&limit.expr) => {
                            LimitField::Bytes(limit_source(&limit.expr).and_then(|source| {
                                let syn::Type::Path(subject) = &*item.self_ty else {
                                    return None;
                                };
                                Some((self.qualified(&subject.path), self.qualified(&source)))
                            }))
                        }
                        "MESSAGE_BYTES" if !numeric(&limit.expr) => {
                            LimitField::Message(match &limit.expr {
                                syn::Expr::Path(path) if path.qself.is_none() => {
                                    self.origins(&limit.expr).pop()
                                }
                                _ => None,
                            })
                        }
                        "OVERHEAD" if !numeric(&limit.expr) => LimitField::Overhead,
                        "LIMIT" => LimitField::Override,
                        _ => continue,
                    };
                    self.custody.calls.limits.push(Limit {
                        contract: owner.clone(),
                        field,
                        diagnostic: Diagnostic::new(
                            self.path,
                            limit.ident.span().start().line,
                            "borrowed-codec-limit",
                            "declare the byte ceiling here; derive framing constants from it",
                        ),
                    });
                }
            }
        }
    }
}
