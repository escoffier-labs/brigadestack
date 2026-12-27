//! Integration tests for pinned source citation repair (`citations::repair`)
//! and hub-mode fused search (`hub_search`).

use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

use brigade_memory::citations::{self, Citation};
use brigade_memory::hub_search::{
    self, HubSettings, HubTransport, RRF_K, TransportError, content_hash, hub_identity,
    load_workspace_hub_settings, search_payload, valid_card_id, valid_scope,
};
use brigade_memory::search::search_cards_with_options;
use serde_json::{Value, json};
use tempfile::TempDir;

type MockReply = Result<(u16, Option<Value>), TransportError>;

struct ScriptedTransport {
    replies: Mutex<VecDeque<MockReply>>,
    seen: Mutex<Vec<(String, String, Value)>>,
}

impl ScriptedTransport {
    fn new(replies: Vec<MockReply>) -> Self {
        Self {
            replies: Mutex::new(replies.into()),
            seen: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<(String, String, Value)> {
        self.seen.lock().unwrap().clone()
    }
}

impl HubTransport for ScriptedTransport {
    fn post_json(
        &self,
        url: &str,
        token: &str,
        body: &Value,
        _timeout: Duration,
    ) -> Result<(u16, Option<Value>), TransportError> {
        self.seen
            .lock()
            .unwrap()
            .push((url.to_string(), token.to_string(), body.clone()));
        self.replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(TransportError::Unreachable))
    }
}

fn fake_token() -> String {
    "a".repeat(40)
}

fn write_card(root: &Path, name: &str, text: &str) {
    let dir = root.join("memory/cards");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(name), text).unwrap();
}

fn write_hub_config(root: &Path, toml: &str) {
    let dir = root.join(".brigade");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("memory-care.toml"), toml).unwrap();
}

fn git_cmd(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn seed_git_repo(dir: &Path, files: &[(&str, &str)]) -> String {
    git_cmd(dir, &["init", "-q"]);
    for (rel, body) in files {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }
    git_cmd(dir, &["add", "."]);
    git_cmd(dir, &["commit", "-q", "-m", "seed"]);
    git_cmd(dir, &["rev-parse", "HEAD"])
}

fn write_replica(root: &Path, hub_url: &str, heads: Value) {
    let replica_dir = root.join(".brigade/memory/hub/replica");
    fs::create_dir_all(&replica_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for rel in [
            ".brigade/memory",
            ".brigade/memory/hub",
            ".brigade/memory/hub/replica",
        ] {
            fs::set_permissions(root.join(rel), fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    let meta = json!({
        "hub": hub_identity(hub_url),
        "seq": 1,
        "principal": "node-test",
        "read_scopes": ["repo:a/b", "fleet"],
    });
    let meta_path = replica_dir.join("meta.json");
    let heads_path = replica_dir.join("heads.json");
    fs::write(&meta_path, serde_json::to_string(&meta).unwrap()).unwrap();
    fs::write(&heads_path, serde_json::to_string(&heads).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&meta_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&heads_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn citations_repair_resolves_top_level_and_class_symbols_and_rejects_ambiguous() {
    let tmp = TempDir::new().unwrap();
    let source = "\
import os

def alpha(x: int) -> int:
    return x + 1

async def beta():
    return 2

class Engine:
    def run(self):
        return 3

    async def stop(self):
        return 4

def dup():
    return 1

def dup():
    return 2

if True:
    def conditional_fn():
        return 9
";
    let rev = seed_git_repo(tmp.path(), &[("src/pkg/mod.py", source)]);
    write_card(
        tmp.path(),
        "alpha.md",
        "---\nid: card-alpha\ntitle: Alpha engine\nsummary: widget lookup\n---\n\nwidget alpha\n",
    );
    write_card(
        tmp.path(),
        "method.md",
        "---\nid: card-method\ntitle: Engine run\nsummary: widget lookup\n---\n\nwidget method\n",
    );
    write_card(
        tmp.path(),
        "dup.md",
        "---\nid: card-dup\ntitle: Dup fn\nsummary: widget lookup\n---\n\nwidget dup\n",
    );
    write_card(
        tmp.path(),
        "cond.md",
        "---\nid: card-cond\ntitle: Cond fn\nsummary: widget lookup\n---\n\nwidget cond\n",
    );

    let manifest = tmp.path().join("citations.json");
    fs::write(
        &manifest,
        serde_json::to_string(&json!({
            "revision": rev,
            "paths": ["src/pkg/mod.py"],
            "hints": [
                {"card_id": "card-alpha", "path": "src/pkg/mod.py", "symbol": "alpha"},
                {"card_id": "card-method", "path": "src/pkg/mod.py", "symbol": "Engine.run"},
                {"card_id": "card-dup", "path": "src/pkg/mod.py", "symbol": "dup"},
                {"card_id": "card-cond", "path": "src/pkg/mod.py", "symbol": "conditional_fn"},
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let payload =
        search_cards_with_options(tmp.path(), "widget", 20, None, false, Some(&manifest)).unwrap();
    assert_eq!(payload.match_count, 4);

    let by_id = |id: &str| {
        payload
            .matches
            .iter()
            .find(|m| m.card_id == id)
            .unwrap()
            .citation
            .clone()
    };
    assert_eq!(
        by_id("card-alpha"),
        Some(Citation {
            revision: rev.clone(),
            path: "src/pkg/mod.py".into(),
            symbol: "alpha".into(),
            line: 3,
        })
    );
    assert_eq!(
        by_id("card-method"),
        Some(Citation {
            revision: rev.clone(),
            path: "src/pkg/mod.py".into(),
            symbol: "Engine.run".into(),
            line: 10,
        })
    );
    assert_eq!(by_id("card-dup"), None);
    assert_eq!(by_id("card-cond"), None);

    let text = payload.to_text();
    assert!(
        text.contains(&format!("{rev}:src/pkg/mod.py:3 (alpha)")),
        "unexpected text:\n{text}"
    );
    assert!(
        text.contains(&format!("{rev}:src/pkg/mod.py:10 (Engine.run)")),
        "unexpected text:\n{text}"
    );
}

#[test]
fn citations_repair_skips_duplicate_card_ids_and_fails_closed_on_bad_manifest() {
    let tmp = TempDir::new().unwrap();
    let rev = seed_git_repo(tmp.path(), &[("src/a.py", "def helper():\n    pass\n")]);
    write_card(
        tmp.path(),
        "one.md",
        "---\nid: shared-id\ntitle: First\nsummary: zebra\n---\n\nzebra\n",
    );
    write_card(
        tmp.path(),
        "two.md",
        "---\nid: shared-id\ntitle: Second\nsummary: zebra\n---\n\nzebra\n",
    );

    let manifest = tmp.path().join("manifest.json");
    fs::write(
        &manifest,
        serde_json::to_string(&json!({
            "revision": rev,
            "paths": ["src/a.py"],
            "hints": [
                {"card_id": "shared-id", "path": "src/a.py", "symbol": "helper"}
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let payload =
        search_cards_with_options(tmp.path(), "zebra", 10, None, false, Some(&manifest)).unwrap();
    assert_eq!(payload.match_count, 2);
    assert!(payload.matches.iter().all(|m| m.citation.is_none()));

    // Duplicate JSON keys in manifest are refused without breaking search.
    let dup_manifest = tmp.path().join("dup.json");
    fs::write(
        &dup_manifest,
        format!(
            "{{\"revision\":\"{rev}\",\"citations\":{{\"shared-id\":{{\"path\":\"src/a.py\",\"symbol\":\"helper\"}},\"shared-id\":{{\"path\":\"src/a.py\",\"symbol\":\"helper\"}}}}}}"
        ),
    )
    .unwrap();
    assert!(citations::load_manifest(&dup_manifest).is_none());
}

#[test]
fn hub_config_validation_and_scope_card_id_rules() {
    assert!(valid_scope("fleet"));
    assert!(valid_scope("repo:escoffier-labs/brigadestack"));
    assert!(valid_scope("collection:ops"));
    assert!(valid_scope("principal:solomon"));
    assert!(!valid_scope("repo:"));
    assert!(!valid_scope("repo:foo*bar"));
    assert!(!valid_scope("unknown:x"));

    assert!(valid_card_id("card-1_a.b"));
    assert!(!valid_card_id("Card-1"));
    assert!(!valid_card_id("-bad"));
    assert!(!valid_card_id(""));

    let tmp = TempDir::new().unwrap();
    // No config -> off
    assert!(!hub_search::enabled(tmp.path()));
    let default_cfg = load_workspace_hub_settings(tmp.path()).unwrap();
    assert_eq!(default_cfg.mode, "off");

    // mode = off -> disabled
    write_hub_config(tmp.path(), "[hub]\nmode = \"off\"\n");
    assert!(!hub_search::enabled(tmp.path()));

    // mode = read without scope -> error
    write_hub_config(tmp.path(), "[hub]\nmode = \"read\"\n");
    assert!(hub_search::enabled(tmp.path()));
    let err = load_workspace_hub_settings(tmp.path()).unwrap_err();
    assert!(
        err.to_string().contains("needs a scope or read_scopes"),
        "unexpected error: {err}"
    );

    // mode = sync with valid scope + deduped read_scopes
    write_hub_config(
        tmp.path(),
        "[hub]\nmode = \"sync\"\nscope = \"repo:a/b\"\nread_scopes = [\"fleet\", \"repo:a/b\", \"fleet\"]\nreplica_max_mb = 25\n",
    );
    let cfg = load_workspace_hub_settings(tmp.path()).unwrap();
    assert_eq!(cfg.mode, "sync");
    assert_eq!(cfg.scope.as_deref(), Some("repo:a/b"));
    assert_eq!(cfg.read_scopes, vec!["fleet", "repo:a/b"]);
    assert_eq!(cfg.replica_max_bytes, 25 * 1024 * 1024);
}

#[test]
fn hub_search_fuses_hub_and_local_with_rrf_and_deduplicates_by_content_hash() {
    let tmp = TempDir::new().unwrap();
    let local_text = "---\nid: shared-card\ntitle: Shared Policy\nsummary: failover checklist\ntags: [ops]\n---\n\nFailover checklist body.\n";
    write_card(tmp.path(), "shared.md", local_text);
    write_card(
        tmp.path(),
        "local-only.md",
        "---\nid: local-only\ntitle: Local Failover\nsummary: failover local note\n---\n\nLocal failover body.\n",
    );
    let shared_hash = content_hash(local_text);

    let transport = ScriptedTransport::new(vec![Ok((
        200,
        Some(json!({
            "matches": [
                {
                    "scope": "repo:a/b",
                    "card_id": "shared-card",
                    "content_hash": shared_hash,
                    "title": "Shared Policy",
                    "summary": "failover checklist",
                    "tags": ["ops"],
                    "score": 9.5
                },
                {
                    "scope": "fleet",
                    "card_id": "hub-only",
                    "content_hash": "deadbeef",
                    "title": "Hub Failover",
                    "summary": "fleet failover",
                    "tags": ["fleet"],
                    "score": 7.0
                }
            ]
        })),
    ))]);

    let settings = HubSettings {
        mode: "read".into(),
        scope: Some("repo:a/b".into()),
        read_scopes: vec!["repo:a/b".into(), "fleet".into()],
        hub_url: "http://127.0.0.1:9999".into(),
        token: fake_token(),
        ..HubSettings::default()
    };

    let payload = search_payload(
        tmp.path(),
        "failover",
        20,
        "explicit",
        &settings,
        &transport,
    )
    .unwrap();
    let v = &payload.value;
    assert_eq!(v["retrieval"]["hub"], "ok");
    assert_eq!(v["retrieval"]["degraded"], false);
    assert!(v["retrieval"].get("fallback").is_none());
    assert_eq!(v["match_count"], 3);

    // shared-card appeared at rank 1 in hub and rank 2 in local -> highest RRF score (1/61 + 1/62)
    let first = &v["matches"][0];
    assert_eq!(first["card_id"], "shared-card");
    assert_eq!(first["source"], "hub");
    assert_eq!(first["ranks"], json!({"hub": 1, "local": 2}));
    let expected_rrf =
        (((1.0 / (RRF_K + 1.0)) + (1.0 / (RRF_K + 2.0))) * 1_000_000.0).round() / 1_000_000.0;
    assert_eq!(first["score"].as_f64(), Some(expected_rrf));
    assert_eq!(first["path"], "cards/shared-card.md");

    // Hub-only match keeps synthetic hub:<scope>/<card_id> path
    let hub_only = v["matches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["card_id"] == "hub-only")
        .unwrap();
    assert_eq!(hub_only["path"], "cards/hub-only.md");
    assert_eq!(hub_only["scope"], "fleet");
    assert_eq!(hub_only["source"], "hub");

    // Verify JSON shape & text formatting
    let parsed: Value = serde_json::from_str(&payload.to_json_text()).unwrap();
    assert_eq!(parsed["retrieval"]["hub"], "ok");
    assert_eq!(parsed["retrieval"]["degraded"], false);
    assert_eq!(parsed["matches"][0]["source"], "hub");
    let txt = payload.to_text();
    assert!(
        txt.contains("memory search: failover (3 match(es)"),
        "unexpected text:\n{txt}"
    );
    assert!(
        txt.contains("- cards/shared-card.md  [hub]  Shared Policy"),
        "unexpected text:\n{txt}"
    );
}

#[test]
fn hub_search_unavailable_falls_back_to_replica_and_refusal_never_uses_replica() {
    let tmp = TempDir::new().unwrap();
    let hub_url = "http://127.0.0.1:9999";
    write_card(
        tmp.path(),
        "local.md",
        "---\nid: local-card\ntitle: Local Card\nsummary: deployment\n---\n\ndeployment local\n",
    );
    write_replica(
        tmp.path(),
        hub_url,
        json!({
            "fleet/replica-card": {
                "scope": "fleet",
                "card_id": "replica-card",
                "content_hash": "abc123",
                "text": "---\nid: replica-card\ntitle: Replica Card\nsummary: deployment\n---\n\ndeployment replica\n"
            }
        }),
    );

    let settings = HubSettings {
        mode: "read".into(),
        scope: Some("repo:a/b".into()),
        read_scopes: vec!["repo:a/b".into(), "fleet".into()],
        hub_url: hub_url.into(),
        token: fake_token(),
        ..HubSettings::default()
    };

    // 503 unavailable -> local + replica fallback
    let t_unavail = ScriptedTransport::new(vec![Ok((503, None))]);
    let p_unavail = search_payload(
        tmp.path(),
        "deployment",
        20,
        "explicit",
        &settings,
        &t_unavail,
    )
    .unwrap();
    let vu = &p_unavail.value;
    assert_eq!(vu["retrieval"]["hub"], "unavailable");
    assert_eq!(vu["retrieval"]["degraded"], true);
    assert_eq!(vu["retrieval"]["reason"], "hub-busy");
    assert_eq!(vu["retrieval"]["fallback"], json!(["local", "replica"]));
    assert!(
        vu["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["card_id"] == "replica-card" && m["source"] == "replica")
    );

    // 401 refusal -> local ONLY (never replica!)
    let t_refused = ScriptedTransport::new(vec![Ok((
        401,
        Some(json!({"code": "unauthorized", "error": "invalid token"})),
    ))]);
    let p_refused = search_payload(
        tmp.path(),
        "deployment",
        20,
        "explicit",
        &settings,
        &t_refused,
    )
    .unwrap();
    let vr = &p_refused.value;
    assert_eq!(vr["retrieval"]["hub"], "refused");
    assert_eq!(vr["retrieval"]["degraded"], true);
    assert_eq!(vr["retrieval"]["reason"], "unauthorized");
    assert_eq!(vr["retrieval"]["status"], 401);
    assert_eq!(vr["retrieval"]["fallback"], json!(["local"]));
    assert!(
        vr["matches"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m["card_id"] != "replica-card")
    );
}

#[test]
fn hub_search_partial_grant_probes_per_scope_and_caches_refused_scope() {
    let tmp = TempDir::new().unwrap();
    let hub_url = "http://127.0.0.1:9999";
    write_card(
        tmp.path(),
        "local.md",
        "---\nid: local-card\ntitle: Local\nsummary: probe\n---\n\nprobe local\n",
    );

    let settings = HubSettings {
        mode: "read".into(),
        scope: Some("repo:a/b".into()),
        read_scopes: vec!["repo:a/b".into(), "fleet".into()],
        hub_url: hub_url.into(),
        token: fake_token(),
        ..HubSettings::default()
    };

    // Initial multi-scope call -> 403 memory_grant_missing
    // Probe 1 (repo:a/b) -> 200 ok
    // Probe 2 (fleet) -> 403 memory_grant_missing
    let t1 = ScriptedTransport::new(vec![
        Ok((
            403,
            Some(json!({"code": "memory_grant_missing", "error": "missing grant"})),
        )),
        Ok((
            200,
            Some(json!({
                "matches": [{
                    "scope": "repo:a/b",
                    "card_id": "granted-card",
                    "content_hash": "111",
                    "title": "Granted",
                    "summary": "probe",
                    "score": 5.0
                }]
            })),
        )),
        Ok((
            403,
            Some(json!({"code": "memory_grant_missing", "error": "no fleet grant"})),
        )),
    ]);

    let p1 = search_payload(tmp.path(), "probe", 20, "explicit", &settings, &t1).unwrap();
    let v1 = &p1.value;
    assert_eq!(v1["retrieval"]["hub"], "ok");
    assert_eq!(v1["retrieval"]["degraded"], false);
    assert_eq!(v1["retrieval"]["skipped_scopes"], json!(["fleet"]));
    assert!(
        v1["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["card_id"] == "granted-card")
    );
    assert_eq!(t1.calls().len(), 3);

    // Second call skips cached refused scope `fleet` and only sends `["repo:a/b"]`!
    let t2 = ScriptedTransport::new(vec![Ok((200, Some(json!({"matches": []}))))]);
    let p2 = search_payload(tmp.path(), "probe", 20, "explicit", &settings, &t2).unwrap();
    assert_eq!(t2.calls().len(), 1);
    assert_eq!(t2.calls()[0].2["scopes"], json!(["repo:a/b"]));
    assert_eq!(p2.value["retrieval"]["skipped_scopes"], json!(["fleet"]));
}

#[test]
fn citations_python_declarations_handles_pep695_generics_and_rejects_incomplete_defs() {
    use brigade_memory::citations::python_declarations;

    // PEP 695 generic functions and classes (Python 3.12+) must parse cleanly
    // without wiping out other declarations in the file.
    let generic_src = b"\
def identity[T](x: T) -> T:
    return x

class Box[T]:
    def get[U](self, default: U) -> T | U:
        return default

def plain():
    return 1
";
    let decls = python_declarations(generic_src);
    assert_eq!(decls.get("identity"), Some(&1));
    assert_eq!(decls.get("Box"), Some(&4));
    assert_eq!(decls.get("Box.get"), Some(&5));
    assert_eq!(decls.get("plain"), Some(&8));

    // Incomplete definitions (missing body at EOF or before dedent) must fail closed.
    let eof_incomplete = b"def ok():\n    return 1\n\ndef run():\n";
    assert!(python_declarations(eof_incomplete).is_empty());

    let dedent_incomplete = b"def run():\ndef other():\n    return 2\n";
    assert!(python_declarations(dedent_incomplete).is_empty());

    // Empty PEP 695 type parameter list is a SyntaxError in Python and must fail closed.
    let empty_type_params = b"def identity[]():\n    return 1\n";
    assert!(python_declarations(empty_type_params).is_empty());

    // Form-feed before indentation resets column count per Python's lexer.
    let form_feed = b"def paged():\n\x0c    return 1\n";
    assert_eq!(python_declarations(form_feed).get("paged"), Some(&1));

    // Triple-quoted string inside PEP 695 type parameters must not leave quote state open.
    let triple_in_generic =
        b"def gen[T: \"\"\"doc\"\"\"](x: T) -> T:\n    return x\n\ndef after():\n    return 2\n";
    let g_decls = python_declarations(triple_in_generic);
    assert_eq!(g_decls.get("gen"), Some(&1));
    assert_eq!(g_decls.get("after"), Some(&4));

    // Empty nested block inside a function body is an IndentationError in Python and must fail closed.
    let nested_empty = b"def good():\n    if True:\ndef bad():\n    return 1\n";
    assert!(python_declarations(nested_empty).is_empty());

    // Inline compound declaration under a control header is a SyntaxError in Python and must fail closed.
    let inline_compound = b"def ok():\n    return 1\nif True: def bad(): pass\n";
    assert!(python_declarations(inline_compound).is_empty());

    // Inline compound declaration inside a function body is also a SyntaxError and must fail closed.
    let inline_in_func = b"def f():\n    if True: def g(): pass\n";
    assert!(python_declarations(inline_in_func).is_empty());
}

#[cfg(unix)]
#[test]
fn hub_search_rejects_symlinked_replica_directory_and_private_files() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    write_card(
        tmp.path(),
        "local.md",
        "---\nid: local-1\ntitle: Local\nsummary: symlink guard\n---\n\nsymlink guard\n",
    );
    let outside = TempDir::new().unwrap();
    let hub_dir = tmp.path().join(".brigade/memory/hub");
    fs::create_dir_all(&hub_dir).unwrap();
    symlink(outside.path(), hub_dir.join("replica")).unwrap();

    let settings = HubSettings {
        mode: "read".into(),
        scope: Some("repo:a/b".into()),
        read_scopes: vec!["repo:a/b".into()],
        hub_url: "http://127.0.0.1:9999".into(),
        token: fake_token(),
        ..HubSettings::default()
    };
    let transport = ScriptedTransport::new(vec![Ok((503, Some(json!({"error": "busy"}))))]);
    let err =
        search_payload(tmp.path(), "symlink", 20, "explicit", &settings, &transport).unwrap_err();
    assert!(
        matches!(err, brigade_memory::hub_search::HubSearchError::Store(_)),
        "got: {err:?}"
    );

    // Replace replica with a real directory whose heads snapshot is a symlink:
    // replica_snapshot_missing must also fail closed on symlinked heads-<digest>.json.
    fs::remove_file(hub_dir.join("replica")).unwrap();
    let replica_dir = hub_dir.join("replica");
    fs::create_dir_all(&replica_dir).unwrap();
    let digest = "a".repeat(64);
    fs::write(
        replica_dir.join("meta.json"),
        json!({"hub": "http://127.0.0.1:9999", "seq": 1, "heads_sha256": digest}).to_string(),
    )
    .unwrap();
    let outside_heads = outside.path().join("outside-heads.json");
    fs::write(&outside_heads, "{}").unwrap();
    symlink(
        &outside_heads,
        replica_dir.join(format!("heads-{digest}.json")),
    )
    .unwrap();
    let snap_err = brigade_memory::hub_search::replica_snapshot_missing(tmp.path()).unwrap_err();
    assert!(
        matches!(
            snap_err,
            brigade_memory::hub_search::HubSearchError::Store(_)
        ),
        "got: {snap_err:?}"
    );
}

#[test]
fn fuse_rounds_midpoint_scores_like_python() {
    use brigade_memory::hub_search::fuse;
    use serde_json::Map;

    let make_item = |id: &str| -> Map<String, serde_json::Value> {
        let mut m = Map::new();
        m.insert("card_id".into(), json!(id));
        m.insert("title".into(), json!(id));
        m
    };

    // Card ranked 20th remotely and 68th locally has exact binary64 RRF
    // 1/80 + 1/128 = 0.02031250000000000069..., which Python round(x, 6)
    // rounds to 0.020313 (not 0.020312 from pre-scaled round_ties_even).
    let mut hub_hits: Vec<Map<String, serde_json::Value>> =
        (1..20).map(|i| make_item(&format!("h-{i}"))).collect();
    let mut target_hub = make_item("shared-card");
    target_hub.insert("scope".into(), json!("repo:a/b"));
    target_hub.insert("content_hash".into(), json!("hash-shared"));
    hub_hits.push(target_hub);

    let mut local_hits: Vec<Map<String, serde_json::Value>> =
        (1..68).map(|i| make_item(&format!("l-{i}"))).collect();
    let mut target_local = Map::new();
    target_local.insert("id".into(), json!("shared-card"));
    target_local.insert("card_id".into(), json!("shared-card"));
    target_local.insert("content_hash".into(), json!("hash-shared"));
    target_local.insert("title".into(), json!("shared-card"));
    local_hits.push(target_local);

    let mut by_source = std::collections::BTreeMap::new();
    by_source.insert("hub", hub_hits);
    by_source.insert("local", local_hits);

    let fused = fuse(&by_source, 100, Some("repo:a/b"));
    let shared = fused
        .iter()
        .find(|m| m.get("card_id").and_then(|v| v.as_str()) == Some("shared-card"))
        .expect("shared card present");
    assert_eq!(shared.get("score").and_then(|v| v.as_f64()), Some(0.020313));
}
