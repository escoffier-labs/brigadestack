//! Rust extractor: AST-based symbols, imports, and call edges.

use anyhow::Result;
use tree_sitter::Node as TsNode;

use crate::extractors::common::{LangSpec, extract_with, node_text};
use crate::model::{CallTarget, FileGraph, Import};

/// Bump when Rust extraction output can change for the same file content.
pub const EXTRACTOR_FINGERPRINT: &str = "rust-extractor-v4";

/// Common enum constructors that parse as calls but rarely resolve to a project symbol.
const RUST_SKIP: &[&str] = &["Some", "Ok", "Err", "None", "Box"];

struct RustSpec;

impl LangSpec for RustSpec {
    fn symbol_candidate<'t>(&self, node: TsNode<'t>) -> Option<(&'static str, TsNode<'t>)> {
        let kind = match node.kind() {
            "function_item" => "function",
            "struct_item" => "struct",
            "enum_item" => "enum",
            "union_item" => "struct",
            "trait_item" => "trait",
            "type_item" => "type",
            "mod_item" => "module",
            _ => return None,
        };
        node.child_by_field_name("name").map(|name| (kind, name))
    }

    fn symbol_info(&self, node: TsNode<'_>, source: &[u8]) -> Option<(&'static str, String)> {
        let (mut kind, name_node) = self.symbol_candidate(node)?;
        if node.kind() == "function_item"
            && rust_impl_ancestor(node).is_none()
            && has_rust_test_attribute(node, source)
        {
            kind = "test";
        }
        Some((kind, node_text(name_node, source)))
    }

    fn symbol_container(&self, node: TsNode<'_>, source: &[u8]) -> Option<String> {
        if node.kind() != "function_item" {
            return None;
        }
        let parent = rust_impl_ancestor(node)?;
        parent
            .child_by_field_name("type")
            .or_else(|| rust_impl_type_child(parent))
            .map(|type_node| normalize_rust_type(&node_text(type_node, source)))
            .filter(|name| !name.is_empty())
    }

    fn collect_import(&self, node: TsNode<'_>, source: &[u8], out: &mut Vec<Import>) {
        if node.kind() != "use_declaration" {
            return;
        }
        let Some(arg) = node.child_by_field_name("argument") else {
            return;
        };
        collect_rust_use(&node_text(arg, source), node.start_position().row + 1, out);
    }

    fn call_target(&self, node: TsNode<'_>, source: &[u8]) -> Option<CallTarget> {
        if node.kind() != "call_expression" {
            return None;
        }
        let func = node.child_by_field_name("function")?;
        let target = match func.kind() {
            "identifier" => CallTarget::bare(node_text(func, source)),
            "field_expression" => CallTarget::member(
                node_text(func.child_by_field_name("field")?, source),
                func.child_by_field_name("value")
                    .or_else(|| func.child_by_field_name("object"))
                    .map(|value| node_text(value, source)),
            ),
            "scoped_identifier" => CallTarget::scoped(
                node_text(func.child_by_field_name("name")?, source),
                func.child_by_field_name("path")
                    .or_else(|| func.child_by_field_name("scope"))
                    .map(|path| node_text(path, source)),
            ),
            _ => return None,
        };
        if target.name.is_empty() || RUST_SKIP.contains(&target.name.as_str()) {
            return None;
        }
        Some(target)
    }
}

fn collect_rust_use(text: &str, line: usize, out: &mut Vec<Import>) {
    let text = text.trim().trim_end_matches(';').trim();
    if text.is_empty() {
        return;
    }
    if let Some((prefix, group)) = split_grouped_rust_use(text) {
        for item in group
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
        {
            collect_single_rust_use(&format!("{prefix}::{item}"), line, out);
        }
        return;
    }
    collect_single_rust_use(text, line, out);
}

fn collect_single_rust_use(text: &str, line: usize, out: &mut Vec<Import>) {
    let (path, alias) = match text.rsplit_once(" as ") {
        Some((path, alias)) => (path.trim(), Some(alias.trim().to_string())),
        None => (text, None),
    };
    let Some((module, imported)) = path.rsplit_once("::") else {
        return;
    };
    let imported = imported.trim();
    if module.is_empty() || imported.is_empty() {
        return;
    }
    out.push(Import {
        module: module.to_string(),
        local_name: alias.clone().or_else(|| Some(imported.to_string())),
        imported_name: Some(imported.to_string()),
        alias,
        line,
        module_scope: true,
        conditional: false,
    });
}

fn split_grouped_rust_use(text: &str) -> Option<(&str, &str)> {
    let (prefix, group) = text.split_once('{')?;
    let group = group.rsplit_once('}')?.0.trim();
    let prefix = prefix.trim().trim_end_matches("::");
    if prefix.is_empty() || group.is_empty() {
        None
    } else {
        Some((prefix, group))
    }
}

fn rust_impl_type_child(node: TsNode<'_>) -> Option<TsNode<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).find(|child| {
        matches!(
            child.kind(),
            "type_identifier" | "generic_type" | "scoped_type_identifier"
        )
    })
}

fn rust_impl_ancestor(node: TsNode<'_>) -> Option<TsNode<'_>> {
    let mut current = node.parent();
    while let Some(parent) = current {
        if parent.kind() == "impl_item" {
            return Some(parent);
        }
        current = parent.parent();
    }
    None
}

fn has_rust_test_attribute(node: TsNode<'_>, source: &[u8]) -> bool {
    let mut prev = node.prev_named_sibling();
    while let Some(sib) = prev {
        match sib.kind() {
            "attribute_item" => {
                if is_rust_test_attribute_item(sib, source) {
                    return true;
                }
            }
            "line_comment" | "block_comment" => {}
            _ => break,
        }
        prev = sib.prev_named_sibling();
    }
    false
}

fn is_rust_test_attribute_item(attr_item: TsNode<'_>, source: &[u8]) -> bool {
    let mut cursor = attr_item.walk();
    let Some(attr) = attr_item
        .named_children(&mut cursor)
        .find(|child| child.kind() == "attribute")
    else {
        return false;
    };
    let mut attr_cursor = attr.walk();
    let mut named = attr.named_children(&mut attr_cursor);
    let Some(path_node) = named.next() else {
        return false;
    };
    let path = strip_ascii_whitespace(&node_text(path_node, source));
    if is_rust_test_attr_path(&path) {
        return true;
    }
    if path == "cfg_attr" {
        if let Some(args_node) = attr
            .child_by_field_name("arguments")
            .or_else(|| named.find(|child| child.kind() == "token_tree"))
        {
            return cfg_attr_has_test(&node_text(args_node, source));
        }
    }
    false
}

fn is_rust_test_attr_path(path: &str) -> bool {
    path == "test" || path.ends_with("::test")
}

fn strip_ascii_whitespace(text: &str) -> String {
    text.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

fn cfg_attr_has_test(token_tree: &str) -> bool {
    let inner = token_tree
        .trim()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or("");
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut part_index = 0usize;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if part_index > 0 && cfg_attr_entry_is_test(&inner[start..idx]) {
                    return true;
                }
                part_index += 1;
                start = idx + 1;
            }
            _ => {}
        }
    }
    part_index > 0 && cfg_attr_entry_is_test(&inner[start..])
}

fn cfg_attr_entry_is_test(entry: &str) -> bool {
    let trimmed = entry.trim();
    let head = trimmed.split('(').next().unwrap_or("").trim();
    is_rust_test_attr_path(&strip_ascii_whitespace(head))
}

fn normalize_rust_type(text: &str) -> String {
    text.trim()
        .trim_start_matches('&')
        .trim_start_matches("mut ")
        .trim_start_matches('*')
        .trim_start_matches("const ")
        .trim_start_matches("mut ")
        .split('<')
        .next()
        .unwrap_or("")
        .rsplit("::")
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

pub fn extract_rust(path: &str, content: &str, content_hash: &str) -> Result<FileGraph> {
    extract_with(
        &RustSpec,
        path,
        content,
        content_hash,
        tree_sitter_rust::LANGUAGE.into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_finds_symbols_imports_and_calls() {
        let g = extract_rust(
            "src/x.rs",
            r#"
use std::collections::HashMap;

struct Runner;

fn helper() -> i32 {
    1
}

fn run() -> i32 {
    helper()
}
"#,
            "hash",
        )
        .unwrap();
        let names: Vec<&str> = g.symbols.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&"Runner"));
        assert!(names.contains(&"helper"));
        assert!(names.contains(&"run"));
        assert!(
            g.imports
                .iter()
                .any(|import| import.imported_name.as_deref() == Some("HashMap"))
        );
        assert!(g.calls.iter().any(|c| c.target_name == "helper"));
    }

    #[test]
    fn rust_method_and_scoped_calls_resolve() {
        let g = extract_rust(
            "src/x.rs",
            r#"
fn run() {
    let m = HashMap::new();
    m.insert(1);
}
"#,
            "hash",
        )
        .unwrap();
        let targets: Vec<&str> = g.calls.iter().map(|c| c.target_name.as_str()).collect();
        assert!(targets.contains(&"new")); // scoped_identifier HashMap::new -> new
        assert!(targets.contains(&"insert")); // field_expression m.insert -> insert
    }

    #[test]
    fn rust_preserves_use_aliases_and_scoped_qualifiers() {
        let g = extract_rust(
            "src/x.rs",
            r#"
use crate::factory::build as make;
use crate::codec::{encode as enc};

struct Runner;

impl Runner {
    fn new() -> Runner { Runner }
}

fn run() {
    make();
    enc();
    Runner::new();
}
"#,
            "hash",
        )
        .unwrap();

        let make_import = g
            .imports
            .iter()
            .find(|import| import.local_name.as_deref() == Some("make"))
            .expect("aliased use import");
        assert_eq!(make_import.module, "crate::factory");
        assert_eq!(make_import.imported_name.as_deref(), Some("build"));
        assert_eq!(make_import.alias.as_deref(), Some("make"));

        let grouped_import = g
            .imports
            .iter()
            .find(|import| import.local_name.as_deref() == Some("enc"))
            .expect("grouped aliased use import");
        assert_eq!(grouped_import.module, "crate::codec");
        assert_eq!(grouped_import.imported_name.as_deref(), Some("encode"));
        assert_eq!(grouped_import.alias.as_deref(), Some("enc"));

        let scoped = g
            .calls
            .iter()
            .find(|call| call.target_name == "new")
            .expect("scoped call");
        assert_eq!(scoped.qualifier.as_deref(), Some("Runner"));

        let method = g
            .symbols
            .iter()
            .find(|symbol| symbol.name == "new")
            .expect("impl method");
        assert_eq!(method.container.as_deref(), Some("Runner"));
        assert_eq!(method.qualified_name, "Runner.new");
    }

    #[test]
    fn rust_classifies_test_attributes_and_ignores_non_test_attrs() {
        let g = extract_rust(
            "tests/attrs.rs",
            r#"
#[test]
fn plain_test() {}

#[tokio::test(flavor = "multi_thread")]
async fn tokio_test() {}

#[ignore]
/// Doc comment between attribute and fn.
#[core::prelude::v1::test]
fn core_test() {}

#[cfg_attr(feature = "extra", test)]
fn conditional_test() {}

#[cfg(test)]
fn cfg_helper() {}

#[allow(dead_code)]
fn plain_helper() {}

struct S;
impl S {
    fn method(&self) {}
}
"#,
            "hash",
        )
        .unwrap();

        let kind_of = |name: &str| {
            g.symbols
                .iter()
                .find(|s| s.name == name)
                .map(|s| s.kind.as_str())
                .unwrap_or_else(|| panic!("missing symbol {name}"))
        };
        assert_eq!(kind_of("plain_test"), "test");
        assert_eq!(kind_of("tokio_test"), "test");
        assert_eq!(kind_of("core_test"), "test");
        assert_eq!(kind_of("conditional_test"), "test");
        assert_eq!(kind_of("cfg_helper"), "function");
        assert_eq!(kind_of("plain_helper"), "function");
        assert_eq!(kind_of("method"), "function");
    }
}
