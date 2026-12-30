//! `brigade search` and `brigade tokens` parity, driven by stub tools and a
//! loopback listener. Nothing here reaches an installed tool or a live service.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use brigade_cli::EXIT_NOT_PORTED;
use brigade_cli::commands::search::{LEGACY_CODE_GRAPH_DOC, LEGACY_CODE_GRAPH_TOOL};
use serde_json::{Value, json};
use tempfile::TempDir;

const CANONICAL: &str = "brigade-code-graph";
const FAKE_KEY: &str = "fixture-key-value-0001";

struct Fixture {
    root: TempDir,
}

impl Fixture {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        for dir in ["bin", "home", "repo"] {
            std::fs::create_dir(root.path().join(dir)).unwrap();
        }
        Self { root }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn repo(&self) -> PathBuf {
        self.path("repo").canonicalize().unwrap()
    }

    fn stub(&self, name: &str, body: &str) -> PathBuf {
        let path = self.path("bin").join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn write_index(&self, relative: &str) -> PathBuf {
        let db = self.repo().join(relative);
        std::fs::create_dir_all(db.parent().unwrap()).unwrap();
        std::fs::write(&db, "x").unwrap();
        db
    }

    /// The only tools a command can see are this fixture's stubs. The code
    /// graph override also hides an engine built beside the test binary.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_brigade"));
        command
            .env_clear()
            .env("PATH", self.path("bin"))
            .env("HOME", self.path("home"))
            .env("BRIGADE_CODE_GRAPH_BIN", self.path("bin").join(CANONICAL))
            .current_dir(self.repo())
            .args(args);
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }
}

fn text(raw: &[u8]) -> String {
    String::from_utf8(raw.to_vec()).unwrap()
}

fn payload(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|err| panic!("{err}: {}", text(&output.stderr)))
}

/// Answer one request with `response` and return what the client sent.
fn serve_once(response: String) -> (String, JoinHandle<String>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut seen = Vec::new();
        let mut chunk = [0u8; 1024];
        while !seen.ends_with(b"\r\n\r\n") {
            let read = stream.read(&mut chunk).unwrap();
            assert!(read > 0, "client closed before finishing its request");
            seen.extend_from_slice(&chunk[..read]);
        }
        stream.write_all(response.as_bytes()).unwrap();
        String::from_utf8(seen).unwrap()
    });
    (url, handle)
}

fn http(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

#[test]
fn search_reports_missing_tools_with_legacy_keys() {
    let fixture = Fixture::new();
    let output = fixture.run(&["search", "status", "--json"]);
    assert_eq!(output.status.code(), Some(0));
    let status = payload(&output);
    assert_eq!(status["installed"], false);
    assert_eq!(status["health"], "missing");
    assert_eq!(
        status["docs"][LEGACY_CODE_GRAPH_TOOL],
        LEGACY_CODE_GRAPH_DOC
    );
    assert_eq!(
        status["tools"][LEGACY_CODE_GRAPH_TOOL],
        status["tools"][CANONICAL]
    );
    assert_eq!(status["tools"][CANONICAL]["binary"], Value::Null);
    assert_eq!(
        fixture.run(&["search", "doctor"]).status.code(),
        Some(0),
        "missing tools are advisory"
    );
}

#[test]
fn search_finds_the_engine_index_and_repeats_its_row() {
    let fixture = Fixture::new();
    fixture.stub(
        CANONICAL,
        r#"[ "$1 $2 $3" = "doctor --json --db" ] && echo '{"ok": true}'"#,
    );
    let db = fixture.write_index(".brigade/code-graph/code-graph.db");

    let output = fixture.run(&["search", "doctor", "--json"]);
    assert_eq!(output.status.code(), Some(0));
    let doctor = payload(&output);
    assert_eq!(doctor["command"], "search doctor");
    assert_eq!(doctor["health"], "ok");
    let row = &doctor["tools"][CANONICAL];
    assert_eq!(row["db_present"], true);
    assert_eq!(row["db_path"], db.to_str().unwrap());
    assert_eq!(row["doctor"]["stdout_json"], json!({"ok": true}));
    assert_eq!(&doctor["tools"][LEGACY_CODE_GRAPH_TOOL], row);

    for verb in ["status", "doctor"] {
        let shown = text(&fixture.run(&["search", verb]).stdout);
        assert!(shown.contains(&format!("- {CANONICAL}: ")), "{shown}");
        assert!(!shown.contains(LEGACY_CODE_GRAPH_TOOL), "{shown}");
    }
}

#[test]
fn search_index_override_is_relative_to_the_target() {
    let fixture = Fixture::new();
    fixture.stub(CANONICAL, "echo '{}'");
    let db = fixture.write_index("elsewhere/index.db");
    let output = fixture
        .command(&["search", "status", "--json"])
        .env("BRIGADE_CODE_GRAPH_DB", "elsewhere/index.db")
        .output()
        .unwrap();
    let row = payload(&output)["tools"][CANONICAL].clone();
    assert_eq!(row["db_path"], db.to_str().unwrap());
    assert_eq!(row["health"], "ok");
}

/// The engine's own view: healthy only for the index and directory it was given.
#[test]
fn search_checks_the_target_from_another_directory() {
    for (override_db, index) in [
        (None, ".brigade/code-graph/code-graph.db"),
        (Some("custom/index.db"), "custom/index.db"),
    ] {
        let fixture = Fixture::new();
        fixture.stub(
            CANONICAL,
            concat!(
                "[ \"$1 $2 $3\" = \"doctor --json --db\" ] || exit 9\n",
                "printf '{\"cwd\":\"%s\",\"db\":\"%s\"}' \"$PWD\" \"$4\"\n",
                "read -r state < \"$4\" && [ \"$state\" = healthy ]",
            ),
        );
        let parent = fixture.root.path().canonicalize().unwrap();
        let target_db = fixture.write_index(index);
        let parent_db = parent.join(index);
        std::fs::create_dir_all(parent_db.parent().unwrap()).unwrap();

        for (target_state, parent_state, health, exit) in [
            ("healthy\n", None, "ok", 0),
            ("healthy\n", Some("stale\n"), "ok", 0),
            ("stale\n", Some("healthy\n"), "fail", 1),
        ] {
            std::fs::write(&target_db, target_state).unwrap();
            let _ = std::fs::remove_file(&parent_db);
            if let Some(state) = parent_state {
                std::fs::write(&parent_db, state).unwrap();
            }
            for verb in ["status", "doctor"] {
                let mut command =
                    fixture.command(&["search", verb, "--target", "./repo", "--json"]);
                command
                    .current_dir(&parent)
                    .env("BRIGADE_CODE_GRAPH_BIN", format!("./bin/{CANONICAL}"));
                if let Some(value) = override_db {
                    command.env("BRIGADE_CODE_GRAPH_DB", value);
                }
                let output = command.output().unwrap();
                let expected_exit = if verb == "doctor" { exit } else { 0 };
                assert_eq!(output.status.code(), Some(expected_exit));
                let shown = payload(&output);
                assert_eq!(shown["health"], health, "{verb} {index}");
                let row = &shown["tools"][CANONICAL];
                assert_eq!(row["db_path"], target_db.to_str().unwrap());
                assert_eq!(
                    row["doctor"]["stdout_json"],
                    json!({"cwd": fixture.repo(), "db": target_db})
                );
                let program = row["doctor"]["command"][0].as_str().unwrap();
                assert!(Path::new(program).is_absolute(), "{program}");
            }
        }
    }
}

#[test]
fn search_offers_no_sync_for_a_missing_target() {
    let fixture = Fixture::new();
    fixture.stub(CANONICAL, "exit 0");
    let missing = fixture.repo().join("mistyped");
    let shown = payload(&fixture.run(&[
        "search",
        "status",
        "--json",
        "--target",
        missing.to_str().unwrap(),
    ]));
    assert_eq!(shown["health"], "unwired");
    assert_eq!(
        shown["summary"],
        format!(
            "{CANONICAL} installed; target is not a directory: {}",
            missing.display()
        )
    );
    assert!(!shown["next_commands"].to_string().contains("--db"));
}

/// The plan's sync command must hand a target with spaces to the engine as one argument.
#[test]
fn search_sync_plan_text_keeps_a_spaced_target_whole() {
    let fixture = Fixture::new();
    let target = fixture.repo().join("caller's $HOME dir/my repo");
    std::fs::create_dir_all(&target).unwrap();
    let stub = fixture.stub(CANONICAL, "printf '%s\\n' \"$#\" \"$@\"");
    let engine = target.join("eng ine");
    std::fs::rename(stub, &engine).unwrap();
    let plan = |extra: &[&str]| {
        let mut args = vec![
            "search",
            "sync",
            "plan",
            "--target",
            target.to_str().unwrap(),
        ];
        args.extend(extra);
        let output = fixture
            .command(&args)
            .env("BRIGADE_CODE_GRAPH_BIN", &engine)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0));
        output
    };

    let written = payload(&plan(&["--write", "--json"]));
    assert_eq!(
        written["commands"][0],
        json!([engine.to_str().unwrap(), "sync", target.to_str().unwrap()])
    );
    let saved = std::fs::read_to_string(written["plan_path"].as_str().unwrap()).unwrap();
    let printed = String::from_utf8(plan(&[]).stdout).unwrap();
    for text in [saved, printed] {
        let command = text
            .split("```sh\n")
            .nth(1)
            .unwrap()
            .lines()
            .next()
            .unwrap();
        let ran = Command::new("/bin/sh")
            .args(["-c", command])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8(ran.stdout).unwrap(),
            format!("2\nsync\n{}\n", target.display()),
            "{command}"
        );
    }
}

/// Running the printed hint from the caller's directory must repair the target.
#[test]
fn search_sync_hint_repairs_the_target_from_another_directory() {
    for override_kind in ["default", "relative", "absolute"] {
        for state in [None, Some("stale\n")] {
            let fixture = Fixture::new();
            let caller = fixture.repo().join("caller's $HOME dir");
            let target = caller.join("my repo");
            let index = match override_kind {
                "default" => ".brigade/code-graph/code-graph.db",
                _ => "custom dir/index.db",
            };
            let db = target.join(index);
            std::fs::create_dir_all(db.parent().unwrap()).unwrap();
            std::fs::create_dir(caller.join("bin")).unwrap();
            std::fs::write(caller.join("source"), "caller\n").unwrap();
            std::fs::write(target.join("source"), "target\n").unwrap();
            if let Some(state) = state {
                std::fs::write(&db, state).unwrap();
            }
            // Like the engine, `sync` indexes the root it is given into the database it is given.
            let engine = fixture.stub(
                CANONICAL,
                concat!(
                    "case \"$1\" in\n",
                    "doctor) read -r state < \"$4\" && [ \"$state\" = target ] ;;\n",
                    "sync) root=${2:-.}; [ \"$3\" = --db ] && db=$4; read -r seen < \"$root/source\"\n",
                    "  printf '%s\\n' \"$seen\" > \"${db:-$BRIGADE_CODE_GRAPH_DB}\" ;;\n",
                    "esac",
                ),
            );
            std::fs::rename(engine, caller.join("bin").join(CANONICAL)).unwrap();

            let status = || {
                let mut command =
                    fixture.command(&["search", "status", "--target", "my repo", "--json"]);
                command
                    .current_dir(&caller)
                    .env("BRIGADE_CODE_GRAPH_BIN", format!("bin/{CANONICAL}"));
                match override_kind {
                    "relative" => command.env("BRIGADE_CODE_GRAPH_DB", index),
                    "absolute" => command.env("BRIGADE_CODE_GRAPH_DB", &db),
                    _ => &mut command,
                };
                payload(&command.output().unwrap())
            };
            let shown = status();
            let expected = if state.is_some() { "fail" } else { "unwired" };
            assert_eq!(shown["health"], expected, "{override_kind}");
            let hint = shown["next_commands"][1].as_str().unwrap();
            let recheck = shown["next_commands"][2].as_str().unwrap();
            assert!(recheck.starts_with("brigade search doctor --target "));
            assert!(recheck.ends_with("/my repo'"), "{recheck}");
            if state.is_none() {
                let summary = shown["summary"].as_str().unwrap();
                assert!(summary.contains(&format!("run `{hint}`")), "{summary}");
            }
            let ran = Command::new("/bin/sh")
                .args(["-c", hint])
                .current_dir(&caller)
                .env("BRIGADE_CODE_GRAPH_DB", &db)
                .status()
                .unwrap();
            assert!(ran.success(), "{hint}");
            assert_eq!(std::fs::read_to_string(&db).unwrap(), "target\n");
            assert_eq!(status()["health"], "ok");
        }
    }
}

#[test]
fn search_doctor_health_sets_the_exit_code() {
    let fixture = Fixture::new();
    fixture.stub(CANONICAL, "echo broken; exit 4");
    let unwired = fixture.run(&["search", "doctor", "--json"]);
    assert_eq!(unwired.status.code(), Some(0));
    assert_eq!(payload(&unwired)["health"], "unwired");

    fixture.write_index(".brigade/code-graph/code-graph.db");
    let failed = fixture.run(&["search", "doctor", "--json"]);
    assert_eq!(failed.status.code(), Some(1));
    let failed = payload(&failed);
    assert_eq!(failed["health"], "fail");
    assert_eq!(failed["tools"][CANONICAL]["doctor"]["exit_code"], 4);
    assert_eq!(
        failed["tools"][CANONICAL]["doctor"]["stdout_unparsed"],
        "broken\n"
    );
}

#[test]
fn api_probe_sends_the_key_to_loopback_and_never_prints_it() {
    let fixture = Fixture::new();
    fixture.stub("code-search-api", "exit 9");
    let (url, server) = serve_once(http(
        "200 OK",
        &format!(r#"{{"status":"ok","version":"{FAKE_KEY}","chunks":3,"embedded":2}}"#),
    ));
    let output = fixture
        .command(&["search", "status", "--json"])
        .env("CODE_SEARCH_API_URL", format!("{url}/base/"))
        .env("CODE_SEARCH_API_KEY", FAKE_KEY)
        .output()
        .unwrap();
    let request = server.join().unwrap();
    assert!(request.starts_with("GET /base/api/health "), "{request}");
    assert!(request.contains(&format!("X-API-Key: {FAKE_KEY}\r\n")));

    let row = payload(&output)["tools"]["code-search-api"].clone();
    assert_eq!(row["health"], "ok");
    assert_eq!(row["doctor_status"], "OK");
    assert_eq!(
        row["summary"],
        "version=[REDACTED], chunks=3, embedded=2, summarized=0"
    );
    assert!(!text(&output.stdout).contains(FAKE_KEY));
}

#[test]
fn api_probe_accepts_a_query_or_fragment_after_the_host() {
    for (user, suffix, target) in [
        ("", "?a=b", "/?a=b/api/health"),
        ("user:pass@", "?email=x@y", "/?email=x@y/api/health"),
        ("", "#part", "/"),
    ] {
        let fixture = Fixture::new();
        fixture.stub("code-search-api", "exit 9");
        let (url, server) = serve_once(http("200 OK", r#"{"status":"ok"}"#));
        let url = url.replace("http://", &format!("http://{user}")) + suffix;
        let output = fixture
            .command(&["search", "status", "--json"])
            .env("CODE_SEARCH_API_URL", &url)
            .output()
            .unwrap();
        let row = payload(&output)["tools"]["code-search-api"].clone();
        assert_eq!(row["health"], "ok", "{url}: {row}");
        let request = server.join().unwrap();
        assert!(
            request.starts_with(&format!("GET {target} HTTP/1.0\r\n")),
            "{request}"
        );
    }
}

#[test]
fn api_probe_failures_warn_without_url_credentials() {
    let cases = [
        (http("503 Unavailable", ""), "(HTTP Error 503)"),
        (http("200 OK", "<html>"), "service returned non-JSON health"),
        (http("200 OK", "[]"), "unexpected health payload"),
        (
            http("200 OK", r#"{"status":"down"}"#),
            "version=?, chunks=0",
        ),
        ("garbage".to_string(), "(incomplete HTTP response)"),
    ];
    for (response, expected) in cases {
        let fixture = Fixture::new();
        fixture.stub("code-search-api", "exit 9");
        let (url, server) = serve_once(response);
        let url = url.replace("http://", &format!("http://user:{FAKE_KEY}@"));
        let output = fixture
            .command(&["search", "doctor", "--json"])
            .env("CODE_SEARCH_API_URL", url)
            .output()
            .unwrap();
        server.join().unwrap();
        assert_eq!(output.status.code(), Some(0));
        let doctor = payload(&output);
        assert_eq!(doctor["health"], "warn");
        let summary = doctor["tools"]["code-search-api"]["summary"]
            .as_str()
            .unwrap();
        assert!(summary.contains(expected), "{summary}");
        assert!(!text(&output.stdout).contains(FAKE_KEY), "{summary}");
    }
}

#[test]
fn api_probe_gives_up_on_a_silent_service() {
    let fixture = Fixture::new();
    fixture.stub("code-search-api", "exit 9");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    for scheme in ["http", "https"] {
        let started = Instant::now();
        let output = fixture
            .command(&["search", "status", "--json"])
            .env("CODE_SEARCH_API_URL", format!("{scheme}://{address}"))
            .output()
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(20));
        let status = payload(&output);
        assert_eq!(status["health"], "warn", "{scheme}");
        let summary = status["tools"]["code-search-api"]["summary"]
            .as_str()
            .unwrap();
        assert!(summary.ends_with("(timed out)"), "{summary}");
    }
}

#[test]
fn sync_plan_is_review_only_and_each_write_is_kept() {
    let fixture = Fixture::new();
    fixture.stub(CANONICAL, "echo ran > \"$HOME/ran\"");
    let mut plans = Vec::new();
    for _ in 0..2 {
        let output = fixture.run(&["search", "sync", "plan", "--write", "--json"]);
        assert_eq!(output.status.code(), Some(0));
        plans.push(payload(&output));
    }
    assert_ne!(plans[0]["plan_path"], plans[1]["plan_path"]);
    let plan = &plans[0];
    assert_eq!(plan["installed"][CANONICAL], true);
    assert_eq!(plan["installed"][LEGACY_CODE_GRAPH_TOOL], true);
    assert_eq!(plan["docs"][LEGACY_CODE_GRAPH_TOOL], LEGACY_CODE_GRAPH_DOC);
    let written = std::fs::read(plan["receipt_path"].as_str().unwrap()).unwrap();
    assert_eq!(&serde_json::from_slice::<Value>(&written).unwrap(), plan);
    assert!(!fixture.path("home/ran").exists());
}

#[test]
fn search_aliases_forward_arguments_and_exit_codes() {
    let fixture = Fixture::new();
    fixture.stub(
        CANONICAL,
        "echo \"$PWD|$*\"\necho 'Usage: brigade-code-graph x' >&2\nexit 7",
    );
    let other = fixture.path("home").canonicalize().unwrap();
    for verb in ["sync", "context", "impact"] {
        let output = fixture.run(&[
            "search",
            verb,
            "--target",
            other.to_str().unwrap(),
            "--json",
            "--",
            "--target",
            "kept",
        ]);
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(
            text(&output.stdout),
            format!("{}|{verb} --json -- --target kept\n", other.display())
        );
        assert_eq!(text(&output.stderr), "Usage: brigade code x\n");
    }
}

#[test]
fn search_alias_errors_match_python() {
    let fixture = Fixture::new();
    let check = |output: Output, code: i32, expected: &str| {
        assert_eq!(output.status.code(), Some(code));
        let stderr = text(&output.stderr);
        assert!(stderr.contains(expected), "{stderr}");
    };
    check(
        fixture.run(&["search", "context", "--target"]),
        2,
        "--target requires a directory",
    );
    check(
        fixture.run(&["search", "impact", "--target=absent"]),
        2,
        "--target is not a directory: absent",
    );
    check(fixture.run(&["search", "context", "x"]), 127, CANONICAL);
    for invalid in ["0", "-1", "inf", "nan", "1e300", "soon", ""] {
        check(
            fixture
                .command(&["search", "sync"])
                .env("BRIGADE_CODE_SYNC_TIMEOUT_SECONDS", invalid)
                .output()
                .unwrap(),
            2,
            "must be a positive finite number of seconds",
        );
    }
}

#[test]
fn search_sync_stops_at_the_configured_timeout() {
    let fixture = Fixture::new();
    fixture.stub(CANONICAL, "echo partial\nexec /bin/sleep 60");
    let started = Instant::now();
    let output = fixture
        .command(&["search", "sync"])
        .env("BRIGADE_CODE_SYNC_TIMEOUT_SECONDS", "1.5")
        .output()
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(30));
    assert_eq!(output.status.code(), Some(124));
    assert_eq!(text(&output.stdout), "partial\n");
    assert_eq!(text(&output.stderr), "timeout after 1.5s\n");
}

#[test]
fn tokens_maps_hook_status_to_health_and_exit_code() {
    for (body, health, exit) in [
        (r#"echo '{"status":"ok"}'"#, "ok", 0),
        (r#"echo '{"status":"warn"}'"#, "warn", 0),
        (r#"echo '{"status":"disabled"}'"#, "unwired", 0),
        (r#"echo '{"status":"broken"}'"#, "fail", 1),
        ("echo '{}'", "warn", 0),
        ("exit 5", "incomplete", 1),
    ] {
        let fixture = Fixture::new();
        fixture.stub("token-glace", body);
        let output = fixture.run(&["tokens", "doctor", "--json"]);
        assert_eq!(output.status.code(), Some(exit), "{body}");
        let doctor = payload(&output);
        assert_eq!(doctor["health"], health, "{body}");
        assert_eq!(doctor["command"], "tokens doctor");
        assert_eq!(
            doctor["tools"]["token-glace"]["doctor"]["command"]
                .as_array()
                .unwrap()[1..],
            ["doctor", "hooks", "--format", "json"]
        );
    }
}

#[test]
fn tokens_usage_summary_follows_python_fallbacks() {
    for (body, health, summary) in [
        (
            r#"echo '{"total_cost_usd":1.25}'"#,
            "ok",
            "usage-tracker export ok, cost=1.25",
        ),
        (
            r#"echo '{"total_cost_usd":0,"api_spend_usd":"2.50"}'"#,
            "ok",
            "usage-tracker export ok, cost=2.50",
        ),
        (
            r#"echo '{"total_cost_usd":0,"totalCostUsd":0}'"#,
            "ok",
            "usage-tracker export ok, cost=0",
        ),
        (
            r#"echo '{"total_cost_usd":0}'"#,
            "ok",
            "usage-tracker export ok",
        ),
        (
            "echo plain",
            "ok",
            "usage-tracker export ok (non-JSON summary)",
        ),
        (
            r#"[ "$*" = "export --help" ]"#,
            "warn",
            "usage-tracker installed; export --summary-json failed (see summary_probe)",
        ),
        (
            "exit 3",
            "incomplete",
            "usage-tracker not runnable (exit 3)",
        ),
        (
            "kill -9 $$",
            "incomplete",
            "usage-tracker not runnable (exit -9)",
        ),
    ] {
        let fixture = Fixture::new();
        fixture.stub("usage-tracker", body);
        let output = fixture.run(&["tokens", "status", "--json"]);
        assert_eq!(output.status.code(), Some(0));
        let row = payload(&output)["tools"]["usage-tracker"].clone();
        assert_eq!(row["health"], health, "{body}");
        assert_eq!(row["summary"], summary, "{body}");
    }
}

#[test]
fn tokens_output_redacts_credentials_from_tools() {
    let fixture = Fixture::new();
    fixture.stub(
        "token-glace",
        "echo \"{\\\"status\\\":\\\"$SAMPLE_API_KEY\\\",\\\"auth_token\\\":\\\"plain-field-value\\\",\\\"total_tokens\\\":7}\"",
    );
    fixture.stub(
        "usage-tracker",
        "echo \"Authorization: Bearer header-value-1 $SAMPLE_API_KEY\" >&2\necho 'password=assigned-value'\nexit 1",
    );
    for args in [
        vec!["tokens", "status"],
        vec!["tokens", "status", "--json"],
        vec!["tokens", "doctor"],
        vec!["tokens", "doctor", "--json"],
    ] {
        let output = fixture
            .command(&args)
            .env("SAMPLE_API_KEY", FAKE_KEY)
            .output()
            .unwrap();
        let shown = text(&output.stdout) + &text(&output.stderr);
        for secret in [
            FAKE_KEY,
            "plain-field-value",
            "header-value-1",
            "assigned-value",
        ] {
            assert!(!shown.contains(secret), "{args:?}: {shown}");
        }
        assert!(shown.contains("[REDACTED]"));
        if args.contains(&"--json") {
            let row = &payload(&output)["tools"]["token-glace"];
            assert_eq!(row["doctor"]["stdout_json"]["total_tokens"], 7);
        }
    }
}

#[test]
fn a_probe_does_not_wait_for_a_background_descendant() {
    let fixture = Fixture::new();
    fixture.stub("token-glace", "/bin/sleep 25 &\necho '{\"status\":\"ok\"}'");
    let started = Instant::now();
    let output = fixture.run(&["tokens", "status", "--json"]);
    assert!(started.elapsed() < Duration::from_secs(20));
    assert_eq!(payload(&output)["health"], "ok");
}

#[test]
fn a_timed_out_probe_takes_its_descendants_with_it() {
    let fixture = Fixture::new();
    // A `kill` on PATH must be neither required nor run.
    fixture.stub("kill", "echo ran > \"$HOME/path-kill\"");
    fixture.stub(
        "usage-tracker",
        concat!(
            "[ \"$2\" = --help ] || exit 1\n",
            "i=0\n",
            "while [ $i -lt 300 ]; do echo x >> \"$HOME/beat\"; /bin/sleep 0.1; i=$((i+1)); done &\n",
            "exec /bin/sleep 60",
        ),
    );
    let output = fixture.run(&["tokens", "status", "--json"]);
    let row = payload(&output)["tools"]["usage-tracker"].clone();
    assert_eq!(row["summary"], "usage-tracker not runnable (exit 124)");
    let beats = || std::fs::metadata(fixture.path("home/beat")).unwrap().len();
    let after_exit = beats();
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(beats(), after_exit, "a descendant outlived the timeout");
    assert!(!fixture.path("home/path-kill").exists());
}

#[test]
fn tokens_wire_plan_writes_under_the_target_without_running_tools() {
    let fixture = Fixture::new();
    for tool in ["token-glace", "usage-tracker"] {
        fixture.stub(tool, "echo ran > \"$HOME/ran\"");
    }
    let repo = fixture.repo();
    let preview = fixture.run(&["tokens", "wire", "plan"]);
    assert!(text(&preview.stdout).starts_with("# tokens wire plan\n"));
    assert!(!repo.join(".brigade").exists());

    let output = fixture.run(&["tokens", "wire", "plan", "--write"]);
    assert_eq!(output.status.code(), Some(0));
    let shown = text(&output.stdout);
    let path = Path::new(
        shown
            .trim_end()
            .strip_prefix("wrote tokens wire plan: ")
            .unwrap(),
    );
    assert!(path.starts_with(repo.join(".brigade/tokens/plans")));
    let plan = std::fs::read_to_string(path).unwrap();
    assert!(plan.contains("token-glace install claude-code"));
    assert!(path.with_file_name("plan.json").is_file());
    assert!(!fixture.path("home/ran").exists());
}

#[test]
fn unknown_subcommands_fail() {
    let fixture = Fixture::new();
    for args in [["tokens", "wire", "bogus"], ["search", "sync", "plan"]] {
        let mut args = args.to_vec();
        if args[0] == "search" {
            args.push("--bogus");
        }
        assert_eq!(fixture.run(&args).status.code(), Some(2), "{args:?}");
    }
    for args in [["search", "bogus"], ["tokens", "bogus"]] {
        assert_eq!(
            fixture.run(&args).status.code(),
            Some(i32::from(EXIT_NOT_PORTED))
        );
    }
}
