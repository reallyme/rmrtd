// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reject independent application serialization outside schema-owned adapters.
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use syn::visit::Visit;
use syn::{ItemImpl, ItemUse, UseTree};
use thiserror::Error;

const ADAPTERS: &[&str] = &[
    "crates/core/src/metadata/adapt_models.rs",
    "crates/core/src/metadata/adapt_metadata.rs",
    "crates/core/src/metadata/adapt_enums.rs",
    "crates/crypto/src/adapt_summary_contract.rs",
];
const JSON_ENCODER: &str = "crates/proto-codec/src/encode_issuance.rs";
#[derive(Debug, Error)]
enum CheckErrorReason {
    #[error("source input is unavailable")]
    Input,
    #[error("source syntax is invalid")]
    Syntax,
}

#[derive(Default)]
struct Inspector {
    serde_names: BTreeSet<String>,
    json_names: BTreeSet<String>,
    adapter: bool,
    json_encoder: bool,
    message_names: BTreeSet<String>,
    violation: bool,
    test_context: bool,
}

fn identifiers(tokens: proc_macro2::TokenStream, values: &mut BTreeSet<String>) {
    for token in tokens {
        match token {
            proc_macro2::TokenTree::Ident(name) => {
                values.insert(name.to_string());
            }
            proc_macro2::TokenTree::Group(group) => identifiers(group.stream(), values),
            _ => {}
        }
    }
}

fn imports(tree: &UseTree, prefix: &mut Vec<String>, inspector: &mut Inspector) {
    match tree {
        UseTree::Path(path) => {
            prefix.push(path.ident.to_string());
            imports(&path.tree, prefix, inspector);
            prefix.pop();
        }
        UseTree::Group(group) => {
            for item in &group.items {
                imports(item, prefix, inspector);
            }
        }
        UseTree::Name(name) => imported_name(
            prefix,
            &name.ident.to_string(),
            &name.ident.to_string(),
            inspector,
        ),
        UseTree::Rename(rename) => imported_name(
            prefix,
            &rename.ident.to_string(),
            &rename.rename.to_string(),
            inspector,
        ),
        UseTree::Glob(_) => {
            inspector.violation |= prefix
                .iter()
                .any(|part| part == "serde" || part == "serde_json");
        }
    }
}

fn imported_name(prefix: &[String], source: &str, local: &str, inspector: &mut Inspector) {
    if prefix.iter().any(|part| part == "serde") && matches!(source, "Serialize" | "Deserialize") {
        inspector.serde_names.insert(local.to_owned());
    }
    if prefix.iter().any(|part| part == "buffa" || part == "prost") && source == "Message" {
        inspector.message_names.insert(local.to_owned());
    }
    if source == "serde_json" || prefix.iter().any(|part| part == "serde_json") {
        inspector.json_names.insert(local.to_owned());
        inspector.violation |= !inspector.json_encoder;
    }
}

fn is_test(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| attribute.path().is_ident("test") ||
        matches!(&attribute.meta, syn::Meta::List(meta) if meta.path.is_ident("cfg") && meta.tokens.to_string() == "test"))
}

impl<'ast> Visit<'ast> for Inspector {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        let before = self.test_context;
        self.test_context |= is_test(&item.attrs);
        if !self.test_context {
            syn::visit::visit_item_mod(self, item);
        }
        self.test_context = before;
    }
    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        let before = self.test_context;
        self.test_context |= is_test(&item.attrs);
        if !self.test_context {
            syn::visit::visit_item_fn(self, item);
        }
        self.test_context = before;
    }
    fn visit_item_use(&mut self, item: &'ast ItemUse) {
        if !self.test_context {
            imports(&item.tree, &mut Vec::new(), self);
        }
    }
    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        if self.test_context {
            return;
        }
        if let syn::Meta::List(list) = &attribute.meta {
            let mut names = BTreeSet::new();
            identifiers(list.tokens.clone(), &mut names);
            self.violation |= names.iter().any(|name| self.message_names.contains(name));
            self.violation |= names.iter().any(|name| self.serde_names.contains(name))
                && (attribute.path().is_ident("derive") || attribute.path().is_ident("cfg_attr"));
        }
        self.violation |= attribute.path().is_ident("serde");
        syn::visit::visit_attribute(self, attribute);
    }
    fn visit_item_impl(&mut self, item: &'ast ItemImpl) {
        if !self.test_context && !self.adapter {
            self.violation |= item.trait_.as_ref().is_some_and(|(path, _)| {
                path.segments
                    .last()
                    .is_some_and(|name| self.serde_names.contains(&name.ident.to_string()))
            });
        }
        if !self.test_context {
            self.violation |= item.trait_.as_ref().is_some_and(|(path, _)| {
                path.segments
                    .last()
                    .is_some_and(|name| self.message_names.contains(&name.ident.to_string()))
            });
        }
        syn::visit::visit_item_impl(self, item);
    }
    fn visit_path(&mut self, path: &'ast syn::Path) {
        if !self.test_context && !self.json_encoder {
            self.violation |= path.segments.iter().any(|part| {
                part.ident == "serde_json" || self.json_names.contains(&part.ident.to_string())
            });
        }
        syn::visit::visit_path(self, path);
    }
    fn visit_macro(&mut self, item: &'ast syn::Macro) {
        if !self.test_context {
            let mut names = BTreeSet::new();
            identifiers(item.tokens.clone(), &mut names);
            self.violation |= names.iter().any(|name| {
                matches!(
                    name.as_str(),
                    "serialize_struct" | "serialize_map" | "SerializeStruct" | "SerializeMap"
                )
            });
            self.violation |=
                !self.adapter && names.iter().any(|name| self.serde_names.contains(name));
        }
        syn::visit::visit_macro(self, item);
    }
    fn visit_expr_method_call(&mut self, item: &'ast syn::ExprMethodCall) {
        if !self.test_context {
            self.violation |= matches!(
                item.method.to_string().as_str(),
                "serialize_struct" | "serialize_map"
            );
        }
        syn::visit::visit_expr_method_call(self, item);
    }
}

fn violates(source: &str, adapter: bool, json_encoder: bool) -> Result<bool, CheckErrorReason> {
    inspect(source, adapter, json_encoder)
}

fn inspect(source: &str, adapter: bool, json_encoder: bool) -> Result<bool, CheckErrorReason> {
    let syntax = syn::parse_file(source).map_err(|_| CheckErrorReason::Syntax)?;
    let mut inspector = Inspector {
        adapter,
        json_encoder,
        ..Inspector::default()
    };
    inspector.message_names.insert("Message".to_owned());
    inspector
        .serde_names
        .extend(["Serialize".to_owned(), "Deserialize".to_owned()]);
    // Resolve imports before checking derives, including imports declared later.
    for item in &syntax.items {
        if let syn::Item::Use(item) = item {
            imports(&item.tree, &mut Vec::new(), &mut inspector);
        }
    }
    inspector.visit_file(&syntax);
    Ok(inspector.violation)
}

fn sources(directory: &Path, files: &mut Vec<PathBuf>) -> Result<(), CheckErrorReason> {
    for item in std::fs::read_dir(directory).map_err(|_| CheckErrorReason::Input)? {
        let item = item.map_err(|_| CheckErrorReason::Input)?;
        let path = item.path();
        if path
            .file_name()
            .is_some_and(|name| name == "generated" || name == "tests")
        {
            continue;
        }
        if path.is_dir() {
            sources(&path, files)?;
        } else if path.extension().is_some_and(|name| name == "rs")
            && !path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("test_"))
        {
            files.push(path);
        }
    }
    Ok(())
}

#[test]
fn application_serialization_has_one_schema_owner() -> Result<(), CheckErrorReason> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for member in ["core", "crypto", "types", "cbor", "proto-codec", "proto"] {
        sources(&root.join("crates").join(member).join("src"), &mut files)?;
    }
    assert!(
        files.len() > 200,
        "production source inventory must not be empty or partial"
    );
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .map_err(|_| CheckErrorReason::Input)?;
        let relative = relative.to_str().ok_or(CheckErrorReason::Input)?;
        let source = std::fs::read_to_string(&path).map_err(|_| CheckErrorReason::Input)?;
        assert!(
            !inspect(
                &source,
                ADAPTERS.contains(&relative),
                relative == JSON_ENCODER,
            )?,
            "independent application serialization in {relative}"
        );
    }
    Ok(())
}

#[test]
fn ownership_guard_rejects_parallel_contracts_and_aliases() -> Result<(), CheckErrorReason> {
    for source in [
        "#[derive(serde::Serialize)] struct Record { value: u8 }",
        "use serde::Serialize as Encode; #[derive(Encode)] struct Record;",
        "#[cfg_attr(feature = \"json\", derive(serde::Deserialize))] struct Record;",
        "impl serde::Serialize for Record {}",
        "impl !serde::Serialize for Record {}",
        "impl buffa::Message for Record {}",
        "use buffa::Message as WireMessage; impl WireMessage for Record {}",
        "#[derive(prost::Message)] struct Record;",
        "use serde_json::Value as Record;",
        "fn parse() { serde_json::from_slice::<Record>(b\"{}\"); }",
        "macro_rules! record { () => { #[derive(Serialize)] struct Record; }; }",
        "fn encode() { serializer.serialize_map(None); }",
    ] {
        assert!(violates(source, false, false)?);
    }
    assert!(violates(
        "#[derive(Serialize)] struct Record;",
        true,
        false
    )?);
    assert!(!violates(
        "impl serde::Serialize for Record {}",
        true,
        false
    )?);
    assert!(!violates(
        "#[cfg(test)] mod tests { use serde_json::Value; }",
        false,
        false
    )?);
    assert!(!violates(
        "fn encode() { serde_json::to_writer(writer, generated); }",
        false,
        true
    )?);
    Ok(())
}
