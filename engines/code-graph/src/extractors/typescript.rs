//! TypeScript/JavaScript extractor: AST-based symbols, imports, and call edges.

use anyhow::Result;
use tree_sitter::{Language, Node as TsNode};

use crate::extractors::astro::rewrite_astro_default_imports;
use crate::extractors::common::{LangSpec, extract_with, node_text, string_literal_text};
use crate::model::{CallTarget, FileGraph, Import};
use crate::query::affected::is_test_file;

/// Bump when TypeScript or JavaScript extraction output can change for the same file content.
pub const EXTRACTOR_FINGERPRINT: &str = "typescript-extractor-v4";

/// Ubiquitous globals/methods that would only ever produce noise edges.
const JS_SKIP: &[&str] = &[
    "console",
    "log",
    "map",
    "filter",
    "reduce",
    "then",
    "catch",
    "setTimeout",
    "Promise",
    "require",
];

struct TypeScriptSpec {
    is_test_file: bool,
}

impl LangSpec for TypeScriptSpec {
    fn module_scope_calls(&self) -> bool {
        true
    }

    fn symbol_candidate<'t>(&self, node: TsNode<'t>) -> Option<(&'static str, TsNode<'t>)> {
        match node.kind() {
            "class_declaration" => node.child_by_field_name("name").map(|name| ("class", name)),
            "function_declaration" => node
                .child_by_field_name("name")
                .map(|name| ("function", name)),
            "method_definition" => node
                .child_by_field_name("name")
                .map(|name| ("method", name)),
            "variable_declarator" => {
                let value = node.child_by_field_name("value")?;
                if matches!(
                    value.kind(),
                    "arrow_function" | "function" | "function_expression"
                ) {
                    node.child_by_field_name("name")
                        .map(|name| ("function", name))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn symbol_info(&self, node: TsNode<'_>, source: &[u8]) -> Option<(&'static str, String)> {
        if self.is_test_file {
            if let Some(reg) = ts_test_registration(node, source) {
                return Some(reg);
            }
        }
        self.symbol_candidate(node)
            .map(|(kind, name_node)| (kind, node_text(name_node, source)))
    }

    fn collect_import(&self, node: TsNode<'_>, source: &[u8], out: &mut Vec<Import>) {
        let line = node.start_position().row + 1;
        match node.kind() {
            "import_statement" => {
                let Some(src) = node.child_by_field_name("source") else {
                    return;
                };
                let Some(module) = string_literal_text(src, source) else {
                    return;
                };
                if module.is_empty() {
                    return;
                }
                let before = out.len();
                collect_ts_import_bindings(node, src, &module, line, source, out);
                if before == out.len() {
                    out.push(Import {
                        module,
                        local_name: None,
                        imported_name: None,
                        alias: None,
                        line,
                        module_scope: true,
                        conditional: false,
                    });
                }
            }
            "call_expression" => {
                // CommonJS: require("module")
                let Some(func) = node.child_by_field_name("function") else {
                    return;
                };
                if func.kind() != "identifier" || node_text(func, source) != "require" {
                    return;
                }
                let Some(args) = node.child_by_field_name("arguments") else {
                    return;
                };
                let mut cursor = args.walk();
                for arg in args.named_children(&mut cursor) {
                    if arg.kind() == "string" {
                        let Some(module) = string_literal_text(arg, source) else {
                            break;
                        };
                        if module.is_empty() {
                            break;
                        }
                        let local_name = node
                            .parent()
                            .filter(|parent| parent.kind() == "variable_declarator")
                            .and_then(|parent| parent.child_by_field_name("name"))
                            .map(|name| node_text(name, source));
                        out.push(Import {
                            module,
                            local_name,
                            imported_name: None,
                            alias: None,
                            line,
                            module_scope: true,
                            conditional: false,
                        });
                        break;
                    }
                }
            }
            _ => {}
        }
    }

    fn call_target(&self, node: TsNode<'_>, source: &[u8]) -> Option<CallTarget> {
        if node.kind() != "call_expression" {
            return None;
        }
        if self.is_test_file && ts_test_registration(node, source).is_some() {
            return None;
        }
        let func = node.child_by_field_name("function")?;
        let target = match func.kind() {
            "identifier" => CallTarget::bare(node_text(func, source)),
            "member_expression" => CallTarget::member(
                node_text(func.child_by_field_name("property")?, source),
                func.child_by_field_name("object")
                    .map(|object| node_text(object, source)),
            ),
            _ => return None,
        };
        if target.name.is_empty() || JS_SKIP.contains(&target.name.as_str()) {
            return None;
        }
        Some(target)
    }

    fn collect_extra_calls(
        &self,
        node: TsNode<'_>,
        source: &[u8],
        imports: &[Import],
        out: &mut Vec<CallTarget>,
    ) {
        if node.kind() == "call_expression" {
            if self.is_test_file {
                collect_test_callback_ref_calls(node, source, out);
            }
            collect_astro_component_arg_calls(node, source, imports, out);
        } else if matches!(
            node.kind(),
            "jsx_self_closing_element" | "jsx_opening_element"
        ) {
            collect_astro_jsx_calls(node, source, imports, out);
        }
    }
}

fn is_astro_imported_local(name: &str, imports: &[Import]) -> bool {
    imports.iter().any(|import| {
        import.module.to_ascii_lowercase().ends_with(".astro")
            && import.local_name.as_deref() == Some(name)
    })
}

fn collect_astro_component_arg_calls(
    node: TsNode<'_>,
    source: &[u8],
    imports: &[Import],
    out: &mut Vec<CallTarget>,
) {
    let Some(args) = call_argument_nodes(node) else {
        return;
    };
    for arg in args {
        if arg.kind() == "identifier" {
            let name = node_text(arg, source);
            if !name.is_empty() && is_astro_imported_local(&name, imports) {
                out.push(CallTarget::bare(name));
            }
        }
    }
}

fn collect_astro_jsx_calls(
    node: TsNode<'_>,
    source: &[u8],
    imports: &[Import],
    out: &mut Vec<CallTarget>,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    if name_node.kind() == "identifier" {
        let name = node_text(name_node, source);
        if !name.is_empty() && is_astro_imported_local(&name, imports) {
            out.push(CallTarget::bare(name));
        }
    }
}

fn call_argument_nodes<'t>(node: TsNode<'t>) -> Option<Vec<TsNode<'t>>> {
    let args_node = node.child_by_field_name("arguments")?;
    let mut cursor = args_node.walk();
    Some(
        args_node
            .named_children(&mut cursor)
            .filter(|arg| !arg.is_extra() && arg.kind() != "comment")
            .collect(),
    )
}

fn root_callee_identifier<'t>(mut node: TsNode<'t>) -> Option<TsNode<'t>> {
    loop {
        match node.kind() {
            "identifier" => return Some(node),
            "member_expression" => node = node.child_by_field_name("object")?,
            "call_expression" => node = node.child_by_field_name("function")?,
            _ => return None,
        }
    }
}

fn collect_test_callback_ref_calls(node: TsNode<'_>, source: &[u8], out: &mut Vec<CallTarget>) {
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let is_hook = match func.kind() {
        "identifier" => matches!(
            node_text(func, source).as_str(),
            "beforeEach" | "afterEach" | "beforeAll" | "afterAll"
        ),
        "member_expression" => func
            .child_by_field_name("object")
            .filter(|obj| obj.kind() == "identifier")
            .zip(func.child_by_field_name("property"))
            .is_some_and(|(obj, prop)| {
                matches!(node_text(obj, source).as_str(), "test" | "it")
                    && matches!(
                        node_text(prop, source).as_str(),
                        "beforeEach" | "afterEach" | "beforeAll" | "afterAll"
                    )
            }),
        _ => false,
    };
    let is_test_or_suite = !is_hook
        && root_callee_identifier(func).is_some_and(|root| {
            matches!(node_text(root, source).as_str(), "test" | "it" | "describe")
        });
    if !is_hook && !is_test_or_suite {
        return;
    }
    let Some(args) = call_argument_nodes(node) else {
        return;
    };
    let callback_arg = if is_hook {
        args.first().copied()
    } else {
        // For test/it/describe:
        // - 2 args: (title, callback)
        // - 3 args: (title, optionsObject, callback) or (title, callback, timeout)
        match args.len() {
            2 => Some(args[1]),
            3 if args[1].kind() == "object" => Some(args[2]),
            3 => Some(args[1]),
            _ => None,
        }
    };
    let Some(arg) = callback_arg else {
        return;
    };
    if is_inline_callback(arg) {
        return;
    }
    if let Some(target) = expr_call_target(arg, source) {
        if !target.name.is_empty() && !JS_SKIP.contains(&target.name.as_str()) {
            out.push(target);
        }
    }
}

fn expr_call_target(node: TsNode<'_>, source: &[u8]) -> Option<CallTarget> {
    match node.kind() {
        "identifier" => Some(CallTarget::bare(node_text(node, source))),
        "member_expression" => Some(CallTarget::member(
            node_text(node.child_by_field_name("property")?, source),
            node.child_by_field_name("object")
                .map(|object| node_text(object, source)),
        )),
        _ => None,
    }
}

fn collect_ts_import_bindings(
    node: TsNode<'_>,
    source_node: TsNode<'_>,
    module: &str,
    line: usize,
    source: &[u8],
    out: &mut Vec<Import>,
) {
    if node == source_node {
        return;
    }
    match node.kind() {
        "import_specifier" => {
            let imported = node
                .child_by_field_name("name")
                .map(|name| node_text(name, source))
                .unwrap_or_default();
            if imported.is_empty() {
                return;
            }
            let alias = node
                .child_by_field_name("alias")
                .map(|alias| node_text(alias, source));
            out.push(Import {
                module: module.to_string(),
                local_name: alias.clone().or_else(|| Some(imported.clone())),
                imported_name: Some(imported),
                alias,
                line,
                module_scope: true,
                conditional: false,
            });
        }
        "namespace_import" => {
            if let Some(name) = node.child_by_field_name("name") {
                let local = node_text(name, source);
                if !local.is_empty() {
                    out.push(Import {
                        module: module.to_string(),
                        local_name: Some(local.clone()),
                        imported_name: None,
                        alias: Some(local),
                        line,
                        module_scope: true,
                        conditional: false,
                    });
                }
            }
        }
        "identifier" => {
            if node
                .parent()
                .is_some_and(|parent| parent.kind() == "import_clause")
            {
                let local = node_text(node, source);
                if !local.is_empty() {
                    out.push(Import {
                        module: module.to_string(),
                        local_name: Some(local),
                        imported_name: Some("default".to_string()),
                        alias: None,
                        line,
                        module_scope: true,
                        conditional: false,
                    });
                }
            }
        }
        _ => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                collect_ts_import_bindings(child, source_node, module, line, source, out);
            }
        }
    }
}

fn ts_test_registration(node: TsNode<'_>, source: &[u8]) -> Option<(&'static str, String)> {
    let (kind, title) = ts_test_registration_shape(node, source)?;
    if !is_static_test_registration_position(node, source) {
        return None;
    }
    Some((kind, title))
}

fn ts_test_registration_shape(node: TsNode<'_>, source: &[u8]) -> Option<(&'static str, String)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let func = node.child_by_field_name("function")?;
    let kind = match func.kind() {
        "identifier" => match node_text(func, source).as_str() {
            "test" | "it" => "test",
            "describe" => "suite",
            _ => return None,
        },
        "member_expression" => {
            let obj = func.child_by_field_name("object")?;
            let prop = func.child_by_field_name("property")?;
            if obj.kind() != "identifier" {
                return None;
            }
            let obj_name = node_text(obj, source);
            let prop_name = node_text(prop, source);
            match (obj_name.as_str(), prop_name.as_str()) {
                (
                    "test" | "it",
                    "only" | "skip" | "concurrent" | "sequential" | "todo" | "fails",
                ) => "test",
                ("describe", "only" | "skip" | "concurrent" | "sequential") => "suite",
                _ => return None,
            }
        }
        _ => return None,
    };

    let args = call_argument_nodes(node)?;
    let title = static_ts_string_literal(*args.first()?, source)?;
    if title.is_empty() {
        return None;
    }
    let has_inline_callback = match args.len() {
        2 => is_inline_callback(args[1]),
        3 => args[1].kind() == "object" && is_inline_callback(args[2]),
        _ => false,
    };
    if !has_inline_callback {
        return None;
    }
    Some((kind, title))
}

fn is_static_test_registration_position(node: TsNode<'_>, source: &[u8]) -> bool {
    let mut stmt = match node.parent() {
        Some(parent) if parent.kind() == "await_expression" => parent.parent(),
        other => other,
    };
    let Some(expr_stmt) = stmt.take().filter(|p| p.kind() == "expression_statement") else {
        return false;
    };
    let Some(container) = expr_stmt.parent() else {
        return false;
    };
    if container.kind() == "program" {
        return true;
    }
    if container.kind() != "statement_block" {
        return false;
    }
    let Some(cb) = container.parent().filter(|p| is_inline_callback(*p)) else {
        return false;
    };
    let Some(args) = cb.parent().filter(|p| p.kind() == "arguments") else {
        return false;
    };
    let Some(outer_call) = args.parent().filter(|p| p.kind() == "call_expression") else {
        return false;
    };
    matches!(ts_test_registration(outer_call, source), Some(("suite", _)))
}

fn is_inline_callback(node: TsNode<'_>) -> bool {
    matches!(
        node.kind(),
        "arrow_function" | "function_expression" | "function"
    )
}

fn static_ts_string_literal(node: TsNode<'_>, source: &[u8]) -> Option<String> {
    match node.kind() {
        "string" => {
            let mut cursor = node.walk();
            let mut text = String::new();
            for child in node.named_children(&mut cursor) {
                if child.kind() != "string_fragment" {
                    return None;
                }
                text.push_str(&node_text(child, source));
            }
            if !text.is_empty() {
                return Some(text);
            }
            let raw = node_text(node, source);
            raw.strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .map(str::to_string)
        }
        "template_string" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() != "string_fragment" {
                    return None;
                }
            }
            let raw = node_text(node, source);
            raw.strip_prefix('`')
                .and_then(|s| s.strip_suffix('`'))
                .map(str::to_string)
        }
        _ => None,
    }
}

pub fn extract_typescript(path: &str, content: &str, content_hash: &str) -> Result<FileGraph> {
    let language = if path.ends_with(".tsx") {
        tree_sitter_typescript::LANGUAGE_TSX.into()
    } else if path.ends_with(".ts") {
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
    } else {
        tree_sitter_javascript::LANGUAGE.into()
    };
    let mut graph =
        extract_typescript_as(path, content, content_hash, language, is_test_file(path))?;
    rewrite_astro_default_imports(&mut graph.imports);
    Ok(graph)
}

pub(crate) fn extract_typescript_as(
    path: &str,
    content: &str,
    content_hash: &str,
    language: Language,
    is_test: bool,
) -> Result<FileGraph> {
    extract_with(
        &TypeScriptSpec {
            is_test_file: is_test,
        },
        path,
        content,
        content_hash,
        language,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph(path: &str, source: &str) -> FileGraph {
        extract_typescript(path, source, "hash").unwrap()
    }

    #[test]
    fn typescript_extractor_finds_common_symbol_shapes() {
        let g = graph(
            "src/demo.ts",
            r#"
import { x } from "./x";

export class Runner {}
export function start() {
  helper();
}
const helper = () => x();
"#,
        );
        let names: Vec<&str> = g.symbols.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&"Runner"));
        assert!(names.contains(&"start"));
        assert!(names.contains(&"helper"));
        assert_eq!(g.imports[0].module, "./x");
        assert!(g.calls.iter().any(|c| c.target_name == "helper"));
    }

    #[test]
    fn ts_import_named_and_bare() {
        let g = graph(
            "src/demo.ts",
            r#"
import { a } from "./named";
import "./side-effect";
"#,
        );
        let modules: Vec<&str> = g
            .imports
            .iter()
            .map(|import| import.module.as_str())
            .collect();
        assert!(modules.contains(&"./named"));
        assert!(modules.contains(&"./side-effect"));
    }

    #[test]
    fn ts_require_form() {
        let g = graph("src/demo.js", r#"const fs = require("fs");"#);
        let modules: Vec<&str> = g
            .imports
            .iter()
            .map(|import| import.module.as_str())
            .collect();
        assert!(modules.contains(&"fs"));
    }

    #[test]
    fn ts_preserves_named_import_aliases_and_member_qualifiers() {
        let g = graph(
            "src/demo.ts",
            r#"
import { parse as parseCsv } from "./csv";
import * as codec from "./codec";

function run() {
  parseCsv();
  codec.encode();
}
"#,
        );
        let parse_import = g
            .imports
            .iter()
            .find(|import| import.local_name.as_deref() == Some("parseCsv"))
            .expect("aliased named import");
        assert_eq!(parse_import.module, "./csv");
        assert_eq!(parse_import.imported_name.as_deref(), Some("parse"));
        assert_eq!(parse_import.alias.as_deref(), Some("parseCsv"));

        let encode = g
            .calls
            .iter()
            .find(|call| call.target_name == "encode")
            .expect("member call");
        assert_eq!(encode.qualifier.as_deref(), Some("codec"));
    }

    #[test]
    fn ts_member_call_resolves_property() {
        let g = graph(
            "src/demo.ts",
            r#"
function start() {
  this.svc.run();
  helper();
}
"#,
        );
        let targets: Vec<&str> = g.calls.iter().map(|c| c.target_name.as_str()).collect();
        assert!(targets.contains(&"run"));
        assert!(targets.contains(&"helper"));
    }

    #[test]
    fn ts_arrow_caller_attribution() {
        let g = graph(
            "src/demo.ts",
            r#"
const helper = () => work();
"#,
        );
        let helper = g
            .symbols
            .iter()
            .find(|s| s.name == "helper")
            .expect("helper symbol");
        let call = g
            .calls
            .iter()
            .find(|c| c.target_name == "work")
            .expect("work call");
        assert_eq!(call.source_id, helper.id);
    }

    #[test]
    fn ts_extracts_static_test_callbacks_and_leaves_dynamic_ones_unclassified() {
        let g = graph(
            "tests/math.test.ts",
            r#"
import { add, sub } from "../src/math";
import Card from "../src/Card.astro";

test("adds numbers", () => {
  add(1, 2);
});

it(`subtracts`, { timeout: 1000 }, function () {
  sub(3, 1);
});

describe("Suite", () => {
  test.only("nested card", async () => {
    Card();
  });
});

const dynName = "dynamic";
test(dynName, () => {
  add(9, 9);
});
"#,
        );
        let tests: Vec<&str> = g
            .symbols
            .iter()
            .filter(|s| s.kind == "test")
            .map(|s| s.qualified_name.as_str())
            .collect();
        assert_eq!(
            tests,
            vec!["adds numbers", "subtracts", "Suite.nested card"]
        );

        // Dynamic test callback call falls back to <module> rather than guessing a nodeid.
        let module_sym = g
            .symbols
            .iter()
            .find(|s| s.kind == "module" && s.name == "<module>")
            .expect("module symbol for dynamic test call");
        assert!(
            g.calls
                .iter()
                .any(|c| c.source_id == module_sym.id && c.target_name == "add")
        );

        // Default .astro import from TS targets the component stem.
        let card_import = g
            .imports
            .iter()
            .find(|i| i.local_name.as_deref() == Some("Card"))
            .expect("Card import");
        assert_eq!(card_import.imported_name.as_deref(), Some("Card"));
    }

    #[test]
    fn ts_non_test_file_does_not_classify_test_calls_as_test_symbols() {
        let g = graph(
            "src/runner.ts",
            r#"
test("not a test file", () => {
  work();
});
"#,
        );
        assert!(g.symbols.iter().all(|s| s.kind != "test"));
    }

    #[test]
    fn ts_escaped_titles_fail_closed_and_comments_do_not_drop_args() {
        let g = graph(
            "tests/edge_cases.test.ts",
            r#"
import { work, setup, runShared } from "../src/helpers";

test('doesn\'t throw', () => {
  work();
});

describe("user\"s", () => {
  test("inside escaped suite", () => {
    work();
  });
});

test(`escaped \`backtick\``, () => {
  work();
});

test(`escaped \${interp}`, () => {
  work();
});

test("with comment", /* note */ () => {
  work();
});

beforeEach(/* reason */ setup);
test("timeout ref", runShared, 5000);
test.each([1, 2])("case %i", runShared);
test.only.concurrent("chained ref", runShared);
"#,
        );
        let tests: Vec<&str> = g
            .symbols
            .iter()
            .filter(|s| s.kind == "test")
            .map(|s| s.qualified_name.as_str())
            .collect();
        assert_eq!(
            tests,
            vec!["with comment"],
            "escaped string/template titles must not emit truncated test symbols"
        );

        let module_sym = g
            .symbols
            .iter()
            .find(|s| s.kind == "module" && s.name == "<module>")
            .expect("module symbol for fail-closed calls");
        let module_targets: Vec<&str> = g
            .calls
            .iter()
            .filter(|c| c.source_id == module_sym.id)
            .map(|c| c.target_name.as_str())
            .collect();
        assert!(
            module_targets.contains(&"setup"),
            "commented beforeEach(setup) must emit setup call: {module_targets:?}"
        );
        assert_eq!(
            module_targets
                .iter()
                .filter(|&&name| name == "runShared")
                .count(),
            3,
            "3-arg timeout, test.each, and chained modifier refs must all emit runShared: {module_targets:?}"
        );
    }
}
