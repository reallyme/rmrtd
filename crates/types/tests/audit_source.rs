// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Parse source syntax so strings and comments cannot conceal structural drift.
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use syn::visit::Visit;
use syn::{GenericArgument, Item, PathArguments, ReturnType, Type, UseTree};
use thiserror::Error;

const PRODUCTION_LINE_LIMIT: usize = 500;
const TEST_LINE_LIMIT: usize = 800;
const ACTIONS: &[&str] = &[
    "adapt",
    "allocate",
    "assert",
    "audit",
    "authenticate",
    "bind",
    "build",
    "capture",
    "check",
    "collect",
    "compare",
    "compute",
    "convert",
    "create",
    "decode",
    "decrypt",
    "define",
    "derive",
    "encode",
    "encrypt",
    "establish",
    "exchange",
    "extract",
    "generate",
    "inspect",
    "load",
    "manage",
    "map",
    "normalize",
    "parse",
    "protect",
    "read",
    "recover",
    "report",
    "resolve",
    "select",
    "sign",
    "store",
    "test",
    "validate",
    "verify",
    "wrap",
];

#[derive(Debug, Error)]
enum AuditErrorReason {
    #[error("source directory unavailable")]
    Read,
    #[error("source is not valid Rust syntax")]
    Syntax,
    #[error("source path is not a UTF-8 repository path")]
    Path,
}

#[derive(Debug, PartialEq, Eq)]
enum Rule {
    LineLimit,
    ActionName,
    ModuleImplementation,
    WildcardImport,
    StringError,
    PanicPath,
}

#[derive(Debug)]
struct Finding {
    path: PathBuf,
    rule: Rule,
}

fn sources(directory: &Path, output: &mut Vec<PathBuf>) -> Result<(), AuditErrorReason> {
    for entry in std::fs::read_dir(directory).map_err(|_| AuditErrorReason::Read)? {
        let entry = entry.map_err(|_| AuditErrorReason::Read)?;
        let path = entry.path();
        if path.file_name().is_some_and(|n| n == "target") {
            continue;
        }
        let kind = entry.file_type().map_err(|_| AuditErrorReason::Read)?;
        if kind.is_dir() {
            sources(&path, output)?;
        } else if kind.is_file() && path.extension().is_some_and(|s| s == "rs") {
            output.push(path);
        }
    }
    Ok(())
}

fn test_only(path: &Path) -> bool {
    path.components().any(|c| c.as_os_str() == "tests")
        || path
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|name| {
                name == "tests" || name.starts_with("test_") || name.ends_with("_tests")
            })
}

fn action_name(name: &str) -> bool {
    matches!(name, "lib" | "mod" | "main" | "build")
        || ACTIONS.iter().any(|action| {
            name == *action
                || name
                    .strip_prefix(action)
                    .is_some_and(|tail| tail.starts_with('_'))
        })
}

fn wildcard(tree: &UseTree) -> bool {
    match tree {
        UseTree::Glob(_) => true,
        UseTree::Path(path) => wildcard(&path.tree),
        UseTree::Group(group) => group.items.iter().any(wildcard),
        UseTree::Name(_) | UseTree::Rename(_) => false,
    }
}

fn string_type(ty: &Type) -> bool {
    match ty {
        Type::Reference(reference) => string_type(&reference.elem),
        Type::Path(path) => path.path.segments.iter().any(|segment| {
            matches!(
                segment.ident.to_string().as_str(),
                "String" | "str" | "anyhow" | "eyre"
            ) || match &segment.arguments {
                PathArguments::AngleBracketed(arguments) => arguments.args.iter().any(
                    |argument| matches!(argument, GenericArgument::Type(ty) if string_type(ty)),
                ),
                _ => false,
            }
        }),
        Type::TraitObject(object) => object.bounds.iter().any(|bound| match bound {
            syn::TypeParamBound::Trait(bound) => bound
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "Error"),
            _ => false,
        }),
        Type::Tuple(tuple) => tuple.elems.iter().any(string_type),
        Type::Slice(slice) => string_type(&slice.elem),
        Type::Paren(paren) => string_type(&paren.elem),
        Type::Group(group) => string_type(&group.elem),
        _ => false,
    }
}

fn aliased_string_type(ty: &Type, aliases: &BTreeSet<String>) -> bool {
    struct InspectAlias<'a> {
        aliases: &'a BTreeSet<String>,
        found: bool,
    }
    impl<'ast> Visit<'ast> for InspectAlias<'_> {
        fn visit_type_path(&mut self, path: &'ast syn::TypePath) {
            self.found |= path
                .path
                .segments
                .iter()
                .any(|s| self.aliases.contains(&s.ident.to_string()));
            syn::visit::visit_type_path(self, path);
        }
    }
    let mut visitor = InspectAlias {
        aliases,
        found: false,
    };
    visitor.visit_type(ty);
    string_type(ty) || visitor.found
}

fn string_aliases(syntax: &syn::File) -> BTreeSet<String> {
    #[derive(Default)]
    struct Aliases<'a> {
        definitions: Vec<&'a syn::ItemType>,
    }
    impl<'ast> Visit<'ast> for Aliases<'ast> {
        fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
            self.definitions.push(item);
            syn::visit::visit_item_type(self, item);
        }
    }
    let mut visitor = Aliases::default();
    visitor.visit_file(syntax);
    let mut aliases = BTreeSet::new();
    loop {
        let before = aliases.len();
        for item in &visitor.definitions {
            if aliased_string_type(&item.ty, &aliases) {
                aliases.insert(item.ident.to_string());
            }
        }
        if before == aliases.len() {
            return aliases;
        }
    }
}

fn string_result(ty: &Type, aliases: &BTreeSet<String>) -> bool {
    let Type::Path(path) = ty else { return false };
    path.path.segments.iter().any(|segment| {
        if segment.ident != "Result" {
            return false;
        }
        let PathArguments::AngleBracketed(arguments) = &segment.arguments else {
            return false;
        };
        arguments
            .args
            .iter()
            .filter_map(|argument| match argument {
                GenericArgument::Type(ty) => Some(ty),
                _ => None,
            })
            .nth(1)
            .is_some_and(|ty| aliased_string_type(ty, aliases))
    })
}

#[derive(Default)]
struct Inspect {
    wildcard: bool,
    string_error: bool,
    panic_path: bool,
    test_context: bool,
    string_aliases: BTreeSet<String>,
}

fn test_attribute(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute.path().is_ident("test")
            || attribute.path().is_ident("cfg")
                && matches!(&attribute.meta, syn::Meta::List(list) if list.tokens.to_string() == "test")
    })
}

impl<'ast> Visit<'ast> for Inspect {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        let previous = self.test_context;
        self.test_context |= test_attribute(&item.attrs);
        syn::visit::visit_item_mod(self, item);
        self.test_context = previous;
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        let previous = self.test_context;
        self.test_context |= test_attribute(&item.attrs);
        syn::visit::visit_item_fn(self, item);
        self.test_context = previous;
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if !self.test_context && matches!(call.method.to_string().as_str(), "unwrap" | "expect") {
            self.panic_path = true;
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, item: &'ast syn::Macro) {
        if !self.test_context
            && item.path.segments.last().is_some_and(|name| {
                matches!(
                    name.ident.to_string().as_str(),
                    "panic"
                        | "unreachable"
                        | "todo"
                        | "unimplemented"
                        | "dbg"
                        | "println"
                        | "eprintln"
                )
            })
        {
            self.panic_path = true;
        }
        syn::visit::visit_macro(self, item);
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.wildcard |= wildcard(&item.tree);
        syn::visit::visit_item_use(self, item);
    }

    fn visit_return_type(&mut self, output: &'ast ReturnType) {
        if let ReturnType::Type(_, ty) = output {
            self.string_error |= string_result(ty, &self.string_aliases);
        }
        syn::visit::visit_return_type(self, output);
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        let name = item.ident.to_string();
        if name.ends_with("Error") || name.ends_with("ErrorReason") {
            self.string_error |= item
                .variants
                .iter()
                .flat_map(|v| v.fields.iter())
                .any(|f| aliased_string_type(&f.ty, &self.string_aliases));
        }
        syn::visit::visit_item_enum(self, item);
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        if item.ident.to_string().ends_with("Error") {
            self.string_error |= item
                .fields
                .iter()
                .any(|f| aliased_string_type(&f.ty, &self.string_aliases));
        }
        syn::visit::visit_item_struct(self, item);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        self.string_error |= string_result(&item.ty, &self.string_aliases)
            || item.ident == "Err" && aliased_string_type(&item.ty, &self.string_aliases);
        syn::visit::visit_item_type(self, item);
    }

    fn visit_impl_item_type(&mut self, item: &'ast syn::ImplItemType) {
        self.string_error |=
            item.ident == "Err" && aliased_string_type(&item.ty, &self.string_aliases);
        syn::visit::visit_impl_item_type(self, item);
    }
}

fn inspect(path: &Path, source: &str) -> Result<Vec<Rule>, AuditErrorReason> {
    let syntax = syn::parse_file(source).map_err(|_| AuditErrorReason::Syntax)?;
    let mut rules = Vec::new();
    let name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or(AuditErrorReason::Path)?;
    let limit = if test_only(path) {
        TEST_LINE_LIMIT
    } else {
        PRODUCTION_LINE_LIMIT
    };
    if source.lines().count() > limit {
        rules.push(Rule::LineLimit);
    }
    if !action_name(name) {
        rules.push(Rule::ActionName);
    }
    if matches!(name, "lib" | "mod")
        && syntax.items.iter().any(|item| {
            !matches!(item, Item::Mod(module) if module.content.is_none())
                && !matches!(item, Item::Use(_) | Item::ExternCrate(_))
        })
    {
        rules.push(Rule::ModuleImplementation);
    }
    let mut inspected = Inspect {
        test_context: test_only(path),
        string_aliases: string_aliases(&syntax),
        ..Inspect::default()
    };
    inspected.visit_file(&syntax);
    if inspected.wildcard {
        rules.push(Rule::WildcardImport);
    }
    if inspected.string_error {
        rules.push(Rule::StringError);
    }
    if inspected.panic_path {
        rules.push(Rule::PanicPath);
    }
    Ok(rules)
}

#[test]
fn source_layout_and_errors_follow_repository_policy() -> Result<(), AuditErrorReason> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut paths = Vec::new();
    sources(&root.join("crates"), &mut paths)?;
    sources(&root.join("fuzz/fuzz_targets"), &mut paths)?;
    // The pinned protobuf generation check covers the generated bindings.
    // Authored code everywhere else, including in the proto crate, is audited here.
    let generated = root.join("crates/proto/src/generated");
    paths.retain(|path| !path.starts_with(&generated));
    paths.sort();
    let mut findings = Vec::new();
    for path in paths {
        let source = std::fs::read_to_string(&path).map_err(|_| AuditErrorReason::Read)?;
        for rule in inspect(&path, &source)? {
            findings.push(Finding {
                path: path.clone(),
                rule,
            });
        }
    }
    let diagnostics: Vec<_> = findings.iter().map(|f| (&f.path, &f.rule)).collect();
    assert!(
        diagnostics.is_empty(),
        "source policy violations: {diagnostics:?}"
    );
    Ok(())
}

#[test]
fn syntax_checks_distinguish_values_from_error_payloads() -> Result<(), AuditErrorReason> {
    let source = r#"
        // Result<(), String> is only a comment here.
        fn parse() -> Result<String, ErrorReason> { Ok(String::new()) }
        enum ErrorReason { Invalid }
        const TEXT: &str = "pub use crate::*;";
    "#;
    assert!(inspect(Path::new("parse.rs"), source)?.is_empty());
    for source in [
        "fn parse() -> Result<(), String> { loop {} }",
        "enum ParseError { Invalid(&'static str) }",
        "enum ParseErrorReason { Invalid(Option<String>) }",
        "struct ParseError(Box<dyn std::error::Error>);",
        "type Result<T> = std::result::Result<T, String>;",
        "type Text = String; type Failure = Text; fn parse() -> Result<(), Failure> { loop {} }",
        "type Text = String; enum ParseErrorReason { Invalid(Text) }",
    ] {
        assert!(inspect(Path::new("parse.rs"), source)?.contains(&Rule::StringError));
    }
    Ok(())
}

#[test]
fn module_and_wildcard_rules_inspect_nested_syntax() -> Result<(), AuditErrorReason> {
    assert!(inspect(Path::new("mod.rs"), "mod parse; pub use parse::{A, B};")?.is_empty());
    assert!(inspect(Path::new("lib.rs"), "fn parse() {}")?.contains(&Rule::ModuleImplementation));
    assert!(
        inspect(Path::new("parse.rs"), "pub use crate::{a::{A, *}};")?
            .contains(&Rule::WildcardImport)
    );
    assert!(inspect(Path::new("parse.rs"), "use crate::*;")?.contains(&Rule::WildcardImport));
    assert!(inspect(Path::new("parser.rs"), "")?.contains(&Rule::ActionName));
    Ok(())
}

#[test]
fn production_and_test_limits_count_comments_and_blank_lines() -> Result<(), AuditErrorReason> {
    let five_hundred = "\n".repeat(PRODUCTION_LINE_LIMIT);
    assert!(inspect(Path::new("parse.rs"), &five_hundred)?.is_empty());
    assert!(inspect(Path::new("parse.rs"), &(five_hundred + "\n"))?.contains(&Rule::LineLimit));
    let eight_hundred = "\n".repeat(TEST_LINE_LIMIT);
    assert!(inspect(Path::new("tests/test_parse.rs"), &eight_hundred)?.is_empty());
    assert!(
        inspect(Path::new("tests/test_parse.rs"), &(eight_hundred + "\n"))?
            .contains(&Rule::LineLimit)
    );
    Ok(())
}

#[test]
fn test_context_does_not_weaken_production_failure_rules() -> Result<(), AuditErrorReason> {
    let test = "#[cfg(test)] mod tests { #[test] fn parse() { Some(1).unwrap(); } }";
    assert!(inspect(Path::new("parse.rs"), test)?.is_empty());
    let mixed = "#[cfg(test)] mod tests {} fn parse() { Some(1).unwrap(); }";
    assert!(inspect(Path::new("parse.rs"), mixed)?.contains(&Rule::PanicPath));
    let production = "fn parse() { panic!(\"invalid\"); }";
    assert!(inspect(Path::new("parse.rs"), production)?.contains(&Rule::PanicPath));
    Ok(())
}
