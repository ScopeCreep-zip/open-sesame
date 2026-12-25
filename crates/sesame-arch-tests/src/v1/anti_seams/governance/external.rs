//! External codecs can consume a payload directly, without an enclosing
//! Serde record. Resolve the value at the call with the dispatch checker's
//! lexical bindings and the completed workspace declaration graph.

use super::{
    BTreeSet, Calls, Checker, Diagnostic, Name, PayloadCustody, Projection, Receiver, Shape,
};
use crate::v1::source_graph::Direction;
use syn::{Expr, Token, parse::ParseStream, visit::Visit};

// Object and array syntax in json! is not a Rust expression. Keep the
// embedded expressions intact so nested codec calls receive normal checks.
fn json_values(input: ParseStream<'_>, expressions: &mut Vec<Expr>) -> syn::Result<()> {
    if input.peek(syn::token::Brace) {
        let fields;
        syn::braced!(fields in input);
        while !fields.is_empty() {
            expressions.push(fields.parse()?);
            fields.parse::<Token![:]>()?;
            json_values(&fields, expressions)?;
            if !fields.is_empty() {
                fields.parse::<Token![,]>()?;
            }
        }
    } else if input.peek(syn::token::Bracket) {
        let values;
        syn::bracketed!(values in input);
        while !values.is_empty() {
            json_values(&values, expressions)?;
            if !values.is_empty() {
                values.parse::<Token![,]>()?;
            }
        }
    } else {
        expressions.push(input.parse()?);
    }
    Ok(())
}

pub(super) struct Use {
    value: Receiver,
    site: Diagnostic,
    direction: Direction,
}

fn direction(codec: &[String]) -> Option<Direction> {
    let [root, rest @ .., method] = codec else {
        return None;
    };
    if !crate::v1::roles::EXTERNAL_FORMATS.contains(&root.as_str()) {
        return None;
    }
    let input = rest.is_empty() || rest == ["de"] || rest == ["value"];
    let output = rest.is_empty() || rest == ["ser"] || rest == ["value"];
    match (root.as_str(), method.as_str()) {
        (_, "from_str" | "from_slice" | "from_reader" | "from_value")
        | ("plist", "from_bytes" | "from_reader_xml" | "from_file")
        | ("toml_edit", "from_document") => input.then_some(Direction::Input),
        (
            _,
            "to_string" | "to_string_pretty" | "to_writer" | "to_writer_pretty" | "to_vec"
            | "to_vec_pretty" | "to_value",
        )
        | ("plist", "to_writer_xml" | "to_file_xml" | "to_writer_binary" | "to_file_binary")
        | ("toml_edit", "to_document") => output.then_some(Direction::Output),
        _ => None,
    }
}

impl Checker<'_> {
    pub(in crate::v1::anti_seams) fn external_json(&mut self, invocation: &syn::Macro) -> bool {
        let codec = self.qualified(&invocation.path);
        if codec != ["serde_json", "json"] {
            return false;
        }
        let mut expressions = Vec::new();
        if let Err(error) = invocation
            .parse_body_with(|input: ParseStream<'_>| json_values(input, &mut expressions))
        {
            self.report(
                error.span(),
                "external-payload",
                "cannot inspect JSON expression",
            );
        }
        for expression in expressions {
            self.external_use(
                &invocation.path,
                &codec,
                Direction::Output,
                self.receiver(&expression),
            );
            self.visit_expr(&expression);
        }
        true
    }

    fn external_use(
        &mut self,
        path: &syn::Path,
        codec: &[String],
        direction: Direction,
        value: Receiver,
    ) {
        self.custody.calls.external.push(Use {
            value,
            direction,
            site: Diagnostic::new(
                self.path,
                path.segments[0].ident.span().start().line,
                "external-payload",
                codec.join("::"),
            ),
        });
    }

    // A local function item retains its canonical path through assignment.
    // A parameter shadowing an imported codec has no such path.
    fn external_targets(&self, path: &syn::Path, qualified: Name) -> BTreeSet<Name> {
        let Some(binding) = path.get_ident().and_then(|id| self.codec.lookup(id)) else {
            return BTreeSet::from([qualified]);
        };
        let mut targets = BTreeSet::new();
        let mut pending = vec![binding];
        while let Some(value) = pending.pop() {
            match value.projections.as_slice() {
                [] => pending.extend(&value.alternatives),
                [Projection::Unit] => {
                    targets.extend(value.types.iter().filter_map(Shape::nominal).cloned());
                }
                _ => {}
            }
        }
        targets
    }

    pub(super) fn external_call(
        &mut self,
        path: &syn::Path,
        call: &syn::ExprCall,
        codec: &[String],
    ) {
        let Some(segment) = path.segments.last() else {
            return;
        };
        for target in self.external_targets(path, codec.to_vec()) {
            let Some(direction) = direction(&target) else {
                continue;
            };
            // A reader or writer type precedes the representation in generic I/O calls.
            if let syn::PathArguments::AngleBracketed(args) = &segment.arguments
                && let Some(syn::GenericArgument::Type(ty)) = args.args.last()
            {
                self.external_use(
                    path,
                    &target,
                    direction,
                    self.typed(ty, &self.codec.generics),
                );
            }
            if matches!(direction, Direction::Output)
                && let Some(argument) = call.args.last()
            {
                self.external_use(path, &target, direction, self.receiver(argument));
            }
        }
    }

    pub(super) fn external_input(
        &mut self,
        mut expression: &syn::Expr,
        value: impl FnOnce(&Self) -> Receiver,
    ) {
        // The annotation names the entire expression. Only a successful
        // decode contributes to the external schema; map_err preserves Result.
        let mut extracted = false;
        loop {
            expression = match expression {
                syn::Expr::Paren(inner) => &inner.expr,
                syn::Expr::Group(inner) => &inner.expr,
                syn::Expr::Try(inner) => {
                    extracted = true;
                    &inner.expr
                }
                syn::Expr::MethodCall(call) if call.method == "map_err" => &call.receiver,
                syn::Expr::MethodCall(call)
                    if call.method == "unwrap" || call.method == "expect" =>
                {
                    extracted = true;
                    &call.receiver
                }
                syn::Expr::Call(call) => {
                    if let syn::Expr::Path(function) = call.func.as_ref() {
                        let path = &function.path;
                        let mut inputs = self
                            .external_targets(path, self.qualified(path))
                            .into_iter()
                            .filter(|target| matches!(direction(target), Some(Direction::Input)))
                            .peekable();
                        if inputs.peek().is_some() {
                            let receiver = if extracted {
                                value(self)
                            } else {
                                value(self).project(Projection::Element)
                            };
                            for codec in inputs {
                                self.external_use(path, &codec, Direction::Input, receiver.clone());
                            }
                        }
                    }
                    return;
                }
                _ => return,
            };
        }
    }
}

impl Calls {
    // At a serialization boundary all generic arguments contribute, even
    // when a foreign container has no known method or field projections.
    // Walk each alias declaration once without growing recursive arguments.
    fn external_shapes(&self, value: &Receiver, custody: &PayloadCustody) -> BTreeSet<Shape> {
        if !value.projections.is_empty() {
            return value.shapes(self, custody);
        }
        let mut shapes: BTreeSet<_> = value.types.iter().cloned().collect();
        for alternative in &value.alternatives {
            shapes.extend(self.external_shapes(alternative, custody));
        }
        shapes
    }

    pub(in crate::v1) fn external_roots(
        &self,
        custody: &PayloadCustody,
    ) -> BTreeSet<(Name, Diagnostic, Direction)> {
        let mut roots = BTreeSet::new();
        for usage in &self.external {
            let mut pending = self.external_shapes(&usage.value, custody);
            let mut seen = BTreeSet::new();
            while let Some(shape) = pending.pop_first() {
                if !seen.insert(shape.clone()) {
                    continue;
                }
                let subject = match &shape {
                    Shape::Local(local, _) if self.aliases.contains_key(local) => Some(local),
                    Shape::Local(_, name) | Shape::Prelude(name, _) => Some(name),
                    _ => shape.nominal(),
                };
                if let Some(subject) = subject {
                    for name in custody.resolve(subject) {
                        roots.insert((name, usage.site.clone(), usage.direction));
                    }
                }
                match shape {
                    Shape::Applied(_, arguments) | Shape::Prelude(_, arguments) => {
                        pending.extend(arguments.into_iter().flatten());
                    }
                    Shape::Sequence(items) | Shape::Optional(items) | Shape::Pointer(_, items) => {
                        pending.extend(items);
                    }
                    Shape::Map(keys, values) | Shape::Result(keys, values) => {
                        pending.extend(keys);
                        pending.extend(values);
                    }
                    Shape::Array(fields) | Shape::Tuple(fields) => {
                        for field in fields {
                            pending.extend(self.external_shapes(&field, custody));
                        }
                    }
                    _ => {}
                }
            }
        }
        roots
    }
}

#[cfg(test)]
mod tests {
    fn assert_external_lines(source: &str, expected: &[usize]) {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("mod.rs"), source).unwrap();
        let report = crate::v1::source_graph::inspect(root.path(), "sesame-cli").unwrap();
        let mut lines: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|finding| finding.rule == "external-payload")
            .map(|finding| finding.line)
            .collect();
        lines.sort_unstable();
        assert_eq!(lines, expected, "{:?}", report.diagnostics);
    }

    #[test]
    fn manual_serialization_owns_the_report_format() {
        assert_external_lines(
            r"#[derive(serde::Serialize)] struct Wire(u32);
struct Packet(Wire);
impl sesame_types::v1::exact::Payload for Packet { type Storage = Vec<u8>; }
struct Hash(Wire);
impl serde::Serialize for Hash {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0.0)
    }
}
#[derive(serde::Serialize)] struct Plain(Wire);
#[derive(serde::Serialize)] struct Entry { hash: Hash }
fn report(hash: &Hash, entry: &Entry, plain: &Plain) {
    serde_json::to_string(hash);
    serde_json::to_string_pretty(entry);
    serde_json::to_string(plain);
    serde_json::to_string(&hash.0);
}",
            &[15, 16],
        );
    }

    #[test]
    fn manual_serde_projects_only_the_implemented_direction() {
        assert_external_lines(
            r#"use serde::{Deserialize as Read, Serialize as Write};
#[derive(Read, Write)] struct Wire(u32);
struct Packet(Wire);
impl sesame_types::v1::exact::Payload for Packet { type Storage = Vec<u8>; }
#[derive(Write)] struct Mixed(Wire);
impl<'de> Read<'de> for Mixed {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        u32::deserialize(d).map(|n| Mixed(Wire(n)))
    }
}
#[derive(Read)] struct Mirror(Wire);
impl Write for Mirror {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u32(self.0.0)
    }
}
fn exchange(input: &str, mixed: &Mixed, mirror: &Mirror) {
    serde_json::to_string(mixed);
    toml::from_str::<Mixed>(input);
    serde_json::to_string(mirror);
    toml::from_str::<Mirror>(input);
    serde_json::json!({"value": mixed});
    serde_json::json!({"value": mirror});
    let parse = toml::from_str;
    let _: Mirror = parse(input).unwrap();
    let _: Mixed = toml::from_str(input).unwrap();
    let emit = serde_json::to_vec;
    emit(mixed);
}"#,
            &[18, 21, 22, 25, 28],
        );
    }

    #[test]
    fn a_manual_report_cannot_forward_a_payload_through_an_alias() {
        assert_external_lines(
            r"#[derive(serde::Serialize)] struct Wire(u32);
impl sesame_types::v1::exact::Payload for Wire { type Storage = Vec<u8>; }
type Alias = Wire;
struct Forward(Alias);
impl serde::Serialize for Forward {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(&self.0, s)
    }
}
#[derive(serde::Serialize)] struct Report { entry: Forward }
fn show(report: &Report) { serde_json::to_string(report); }",
            &[5, 10, 11],
        );
    }

    #[test]
    fn manual_deserialization_does_not_exempt_the_wire_owner_itself() {
        assert_external_lines(
            r"#[derive(serde::Deserialize)] struct Wire(u32);
struct Config(Wire);
impl<'de> serde::Deserialize<'de> for Config {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        u32::deserialize(d).map(|n| Config(Wire(n)))
    }
}
#[derive(serde::Deserialize)] struct Plain(Wire);
#[derive(serde::Deserialize)] struct Document { setting: Config }
struct Packet(Wire);
impl sesame_types::v1::exact::Payload for Packet { type Storage = Vec<u8>; }
struct Manual(u32);
impl<'de> serde::Deserialize<'de> for Manual {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        u32::deserialize(d).map(Manual)
    }
}
impl sesame_types::v1::exact::Payload for Manual { type Storage = Vec<u8>; }
fn load(s: &str) {
    toml::from_str::<Config>(s);
    toml::from_str::<Document>(s);
    toml::from_str::<Plain>(s);
    toml::from_str::<Manual>(s);
}
use serde::Deserialize;",
            &[22, 23],
        );
    }

    #[test]
    fn only_the_decoded_success_is_a_configuration_type() {
        assert_external_lines(
            r#"#[derive(Debug, serde::Deserialize)] struct Wire(u32);
impl sesame_types::v1::exact::Payload for Wire { type Storage = Vec<u8>; }
#[derive(serde::Deserialize)] struct Config(u32);
type Result<T> = std::result::Result<T, Wire>;
fn load(s: &str) -> Result<Config> { toml::from_str(s).map_err(|_| Wire(1)) }
fn leak(s: &str) -> Result<Wire> { toml::from_str(s).map_err(|_| Wire(1)) }
fn bindings(s: &str) -> std::result::Result<(), toml::de::Error> {
    let _: std::result::Result<Config, _> = toml::from_str(s);
    let _: Config = toml::from_str(s)?;
    let _: Result<Config> = toml::from_str(s).map_err(|_| Wire(2));
    let _: std::result::Result<Wire, _> = toml::from_str(s);
    let _: Wire = toml::from_str(s)?;
    let _: Wire = toml::from_str(s).unwrap();
    let _: Wire = toml::from_str(s).map_err(|_| Wire(3)).expect("wire");
    let _: Result<Config> = toml::from_str(s)?;
    let _: std::result::Result<Result<Config>, _> = toml::from_str(s);
    Ok(())
}"#,
            &[6, 11, 12, 13, 14, 15, 16],
        );
    }

    #[test]
    fn function_values_and_inline_collections_preserve_the_external_boundary() {
        assert_external_lines(
            r"#[derive(serde::Serialize, serde::Deserialize)] struct Wire(u32);
impl sesame_types::v1::exact::Payload for Wire { type Storage = Vec<u8>; }
fn show(value: &Wire) {
    let encode = serde_json::to_string;
    let forwarded = encode;
    forwarded(&[value, value]);
    serde_json::to_vec(&([value; 2], 3));
    let parse = toml::from_str;
    let decoded: Wire = parse(source).unwrap();
    let forwarded = local;
    forwarded(value);
    serde_json::to_vec(&[value.0]);
    let entries = [value; 2];
    serde_json::to_vec(&entries);
    serde_json::to_vec(entries[1]);
}
fn local(_: &Wire) {}",
            &[6, 7, 9, 14, 15],
        );
    }

    #[test]
    fn a_wire_member_cannot_be_its_own_configuration_or_report() {
        assert_external_lines(
            r#"#[derive(serde::Serialize, serde::Deserialize)] enum Choice { Read, Write }
type Setting = Choice;
struct Packet { choices: Vec<Option<Setting>> }
impl sesame_types::v1::exact::Payload for Packet { type Storage = Vec<u8>; }
fn load() { toml::from_str::<Setting>(source); }
fn show(choice: &Choice) { serde_json::to_string(choice); }
fn report(choice: &Choice) { serde_json::to_string(choice.name()); }
#[derive(serde::Serialize)] struct Report { values: Vec<Setting> }
fn expose(report: &Report) { serde_json::to_string(report); }
#[derive(serde::Serialize)] struct Written { #[serde(with = "written")] value: Choice }
fn projected(report: &Written) { serde_json::to_string(report); }
#[derive(serde::Deserialize)] struct Input { items: Vec<Setting> }
#[derive(serde::Deserialize)] #[serde(try_from = "Input")] struct Options;
fn options() { toml::from_str::<Options>(source); }
#[derive(serde::Serialize)] #[serde(into = "Report")] struct Output;
fn output(value: Output) { serde_json::to_vec(&value); }
#[derive(serde::Serialize)] struct Mixed { #[serde(with = "written")] one: Choice, two: Choice }
fn mixed(value: Mixed) { serde_json::to_vec(&value); }
#[cfg_attr(unix, derive(serde::Deserialize), serde(from = "Input"))] struct Platform;
fn platform() { toml::from_str::<Platform>(source); }
#[derive(serde::Deserialize)] #[serde(try_from = "Vec<")] struct Invalid;"#,
            &[5, 6, 9, 14, 16, 18, 20, 21],
        );
    }
}
