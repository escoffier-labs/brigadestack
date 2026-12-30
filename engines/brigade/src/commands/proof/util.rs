//! Shared helpers for `brigade proof`: Python-style rendering, PCRE2 search,
//! bounded subprocesses, and private temp directories.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use brigade_guard::Regex;
use brigade_memory::fsio;
use brigade_memory::pyjson::{self, Style};
use brigade_memory::pytime;
use serde_json::Value as JsonValue;

use crate::CommandOutcome;
use crate::commands::work_verify_push_gate_hook::py_repr;

/// Linux refuses a path with more links than this.
const MAX_LINKS: usize = 40;
const GIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Key order of the dicts the Python proof adapters build. A receipt that was
/// just built prints in this order; one read back from disk prints sorted.
const BUILD_KEY_ORDER: &[&str] = &[
    "rule",
    "path",
    "kind",
    "source",
    "value",
    "auto_unwind",
    "original",
    "replacement",
    "expression",
    "name",
    "observed",
    "version",
    "location",
    "allowed",
    "matched_paths",
    "reason",
];

/// Collected stdout/stderr lines of one command.
#[derive(Default)]
pub(super) struct Report {
    out: Vec<String>,
    err: Vec<String>,
}

impl Report {
    pub fn out(&mut self, line: impl Into<String>) {
        self.out.push(line.into());
    }

    pub fn err(&mut self, line: impl Into<String>) {
        self.err.push(line.into());
    }

    pub fn fail(mut self, message: &str) -> CommandOutcome {
        self.err(format!("error: {message}"));
        self.finish(2)
    }

    pub fn finish(self, exit_code: u8) -> CommandOutcome {
        let join = |lines: Vec<String>| (!lines.is_empty()).then(|| lines.join("\n"));
        CommandOutcome {
            exit_code,
            stdout: join(self.out),
            stderr: join(self.err),
        }
    }
}

/// `repr(value)`. `build_order` selects the adapter key order over sorted keys.
pub(super) fn repr(value: &JsonValue, build_order: bool) -> String {
    match value {
        JsonValue::Null => "None".into(),
        JsonValue::Bool(true) => "True".into(),
        JsonValue::Bool(false) => "False".into(),
        JsonValue::Number(_) => pyjson::dumps(value, Style::Compact),
        JsonValue::String(text) => py_repr(text),
        JsonValue::Array(items) => {
            let items: Vec<String> = items.iter().map(|item| repr(item, build_order)).collect();
            format!("[{}]", items.join(", "))
        }
        JsonValue::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            if build_order {
                keys.sort_by_key(|key| {
                    BUILD_KEY_ORDER
                        .iter()
                        .position(|known| known == key)
                        .unwrap_or(BUILD_KEY_ORDER.len())
                });
            }
            let items: Vec<String> = keys
                .into_iter()
                .map(|key| format!("{}: {}", py_repr(key), repr(&map[key], build_order)))
                .collect();
            format!("{{{}}}", items.join(", "))
        }
    }
}

/// `str(value)`.
pub(super) fn py_str(value: Option<&JsonValue>) -> String {
    match value {
        None => "None".into(),
        Some(JsonValue::String(text)) => text.clone(),
        Some(other) => repr(other, false),
    }
}

pub(super) fn repr_list<S: AsRef<str>>(items: &[S]) -> String {
    let items: Vec<String> = items.iter().map(|item| py_repr(item.as_ref())).collect();
    format!("[{}]", items.join(", "))
}

pub(super) fn repr_opt(value: Option<&str>) -> String {
    value.map_or_else(|| "None".into(), py_repr)
}

thread_local! {
    static PATTERNS: RefCell<HashMap<String, Rc<Regex>>> = RefCell::default();
}

const MATCH_LIMIT: &str = "proof pattern exceeded the PCRE2 match limit";

/// Compile a proof pattern with Python's Unicode `\s`, `\w` and `\b`.
fn regex(pattern: &str) -> Rc<Regex> {
    PATTERNS.with_borrow_mut(|cache| {
        if let Some(found) = cache.get(pattern) {
            return Rc::clone(found);
        }
        let compiled = Rc::new(
            Regex::new(&format!("(*UTF)(*UCP){pattern}")).expect("proof patterns are valid"),
        );
        cache.insert(pattern.to_string(), Rc::clone(&compiled));
        compiled
    })
}

/// First match span. A PCRE2 resource error aborts the command: treating it as
/// "no match" would hide an audit finding.
pub(super) fn search(pattern: &str, text: &str) -> Option<(usize, usize)> {
    regex(pattern)
        .find(text.as_bytes())
        .expect(MATCH_LIMIT)
        .map(|found| (found.start(), found.end()))
}

pub(super) fn is_match(pattern: &str, text: &str) -> bool {
    search(pattern, text).is_some()
}

/// Every match span.
pub(super) fn find_all(pattern: &str, text: &str) -> Vec<(usize, usize)> {
    regex(pattern)
        .find_iter(text.as_bytes())
        .map(|found| {
            let found = found.expect(MATCH_LIMIT);
            (found.start(), found.end())
        })
        .collect()
}

/// Every match as its groups' text; an unmatched group is `None`.
pub(super) fn captures(pattern: &str, text: &str) -> Vec<(usize, Vec<Option<String>>)> {
    regex(pattern)
        .captures_iter(text.as_bytes())
        .map(|caps| {
            let caps = caps.expect(MATCH_LIMIT);
            let start = caps.get(0).map_or(0, |group| group.start());
            let groups = (0..caps.len())
                .map(|index| {
                    caps.get(index)
                        .map(|group| text[group.start()..group.end()].to_string())
                })
                .collect();
            (start, groups)
        })
        .collect()
}

pub(super) fn first_group(pattern: &str, text: &str) -> Option<String> {
    regex(pattern)
        .captures(text.as_bytes())
        .expect(MATCH_LIMIT)
        .and_then(|caps| caps.get(1))
        .map(|group| text[group.start()..group.end()].to_string())
}

pub(super) fn line_of(text: &str, offset: usize) -> usize {
    text.as_bytes()[..offset]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count()
        + 1
}

pub(super) fn collapse(text: &str) -> String {
    brigade_memory::pytext::py_split(text).join(" ")
}

pub(super) fn round3(seconds: f64) -> f64 {
    (seconds * 1000.0).round() / 1000.0
}

pub(super) fn run_stamp() -> String {
    pytime::compact_stamp_from_seconds(pytime::now_seconds())
}

/// `strftime("%Y-%m-%dT%H:%M:%SZ")` for the current UTC second.
pub(super) fn timestamp_seconds() -> String {
    pytime::iso_offset_from_seconds(pytime::now_seconds()).replace("+00:00", "Z")
}

/// `YYYY-MM-DDTHH:MM:SS.ffffffZ` for the current UTC instant.
pub(super) fn timestamp_micros() -> String {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() as f64;
    let micros = dur.subsec_micros();
    let base = pytime::iso_offset_from_seconds(secs);
    let prefix = base.strip_suffix("+00:00").unwrap_or(&base);
    format!("{prefix}.{micros:06}Z")
}

pub(super) fn random_hex6() -> Result<String, String> {
    fsio::random_hex(3).map_err(|err| format!("cannot generate a proof run id: {err}"))
}

pub(super) fn posix(path: &Path) -> String {
    let text = path.to_string_lossy();
    if cfg!(windows) {
        text.replace('\\', "/")
    } else {
        text.into_owned()
    }
}

pub(super) fn rel_posix(path: &Path, root: &Path) -> String {
    posix(path.strip_prefix(root).unwrap_or(path))
}

/// `str(OSError)`: `[Errno 2] No such file or directory: 'cargo'`.
pub(super) fn os_error(err: &std::io::Error, name: &str) -> String {
    match err.raw_os_error() {
        Some(code) => {
            let text = err.to_string();
            let text = text
                .rsplit_once(" (os error")
                .map_or(text.as_str(), |(head, _)| head);
            format!("[Errno {code}] {text}: {}", py_repr(name))
        }
        None => err.to_string(),
    }
}

pub(super) fn write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| os_error(&err, &parent.display().to_string()))?;
    }
    std::fs::write(path, bytes).map_err(|err| os_error(&err, &path.display().to_string()))
}

/// Follow every link in an absolute path, including a link whose target does
/// not exist. `None` for a link loop.
fn follow_links(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    let mut pending: Vec<PathBuf> = vec![path.to_path_buf()];
    let mut links = 0;
    while let Some(next) = pending.pop() {
        let mut parts = next.components();
        let Some(part) = parts.next() else { continue };
        pending.push(parts.as_path().to_path_buf());
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Prefix(_) | Component::RootDir => out.push(part),
            Component::Normal(name) => {
                let step = out.join(name);
                match std::fs::read_link(&step) {
                    Ok(_) if links == MAX_LINKS => return None,
                    Ok(target) => {
                        links += 1;
                        pending.push(target);
                    }
                    Err(_) => out = step,
                }
            }
        }
    }
    Some(out)
}

/// Whether `path` resolves inside `root`, which must already be resolved.
/// `fsio::resolve` keeps the name of a dangling link, so it cannot decide this.
pub(super) fn resolves_inside(path: &Path, root: &Path) -> bool {
    if path.exists() {
        return fsio::resolve(path).starts_with(root);
    }
    follow_links(path).is_some_and(|found| found.starts_with(root))
}

/// A private temp directory, removed on drop unless it is kept.
pub(super) struct TempDir {
    pub path: PathBuf,
    pub keep: bool,
}

impl TempDir {
    pub fn new(prefix: &str) -> Result<TempDir, String> {
        let suffix = fsio::random_hex(8).map_err(|err| err.to_string())?;
        let path = std::env::temp_dir().join(format!("{prefix}{suffix}"));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&path)
            .map_err(|err| os_error(&err, &path.display().to_string()))?;
        Ok(TempDir { path, keep: false })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

#[derive(Debug)]
pub(super) struct Completed {
    pub code: i64,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug)]
pub(super) enum RunError {
    NotFound(String),
    Os(String),
    Timeout {
        stdout: String,
        stderr: String,
        message: String,
    },
    /// Output that is not UTF-8. Checker verdicts are never read from it.
    Decode(String),
}

impl RunError {
    pub fn message(&self) -> &str {
        match self {
            RunError::NotFound(text)
            | RunError::Os(text)
            | RunError::Timeout { message: text, .. }
            | RunError::Decode(text) => text,
        }
    }
}

fn exit_code(status: ExitStatus) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return -i64::from(signal);
        }
    }
    status.code().map_or(-1, i64::from)
}

fn drain(pipe: Option<impl Read + Send + 'static>, done: &Arc<AtomicUsize>) -> Arc<Mutex<Vec<u8>>> {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let (sink, done) = (Arc::clone(&buffer), Arc::clone(done));
    std::thread::spawn(move || {
        if let Some(mut pipe) = pipe {
            let mut chunk = [0u8; 16 * 1024];
            while let Ok(count) = pipe.read(&mut chunk) {
                if count == 0 {
                    break;
                }
                if let Ok(mut sink) = sink.lock() {
                    sink.extend_from_slice(&chunk[..count]);
                }
            }
        }
        done.fetch_add(1, Ordering::SeqCst);
    });
    buffer
}

fn wait(child: &mut Child, done: &AtomicUsize, timeout: Duration) -> std::io::Result<Option<i64>> {
    let started = Instant::now();
    let mut code = None;
    loop {
        if code.is_none() {
            code = child.try_wait()?.map(exit_code);
        }
        if code.is_some() && done.load(Ordering::SeqCst) == 2 {
            return Ok(code);
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            // Grandchildren may still hold the pipes; keep what has arrived.
            let grace = Instant::now();
            while done.load(Ordering::SeqCst) < 2 && grace.elapsed() < Duration::from_millis(500) {
                std::thread::sleep(Duration::from_millis(5));
            }
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// `str(UnicodeDecodeError)` for strict UTF-8.
pub(super) fn decode_error(bytes: &[u8], err: std::str::Utf8Error) -> String {
    let start = err.valid_up_to();
    let length = err.error_len().unwrap_or(bytes.len() - start);
    let reason = match err.error_len() {
        None => "unexpected end of data",
        Some(1) if !(0xc2..=0xf4).contains(&bytes[start]) => "invalid start byte",
        Some(_) => "invalid continuation byte",
    };
    let place = if length == 1 {
        format!("byte 0x{:02x} in position {start}", bytes[start])
    } else {
        format!("bytes in position {start}-{}", start + length - 1)
    };
    format!("'utf-8' codec can't decode {place}: {reason}")
}

pub(super) struct RawCompleted {
    pub code: i64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

fn run_process_raw(
    argv: &[String],
    cwd: &Path,
    timeout: Duration,
    configure: impl FnOnce(&mut Command),
) -> Result<RawCompleted, RunError> {
    let program = argv.first().map(String::as_str).unwrap_or_default();
    let spawn_error = |err: std::io::Error| {
        let text = os_error(&err, program);
        if err.kind() == std::io::ErrorKind::NotFound {
            RunError::NotFound(text)
        } else {
            RunError::Os(text)
        }
    };
    let mut command = Command::new(program);
    command
        .args(&argv[1.min(argv.len())..])
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure(&mut command);
    let mut child = command.spawn().map_err(spawn_error)?;
    let done = Arc::new(AtomicUsize::new(0));
    let stdout = drain(child.stdout.take(), &done);
    let stderr = drain(child.stderr.take(), &done);
    let code = wait(&mut child, &done, timeout).map_err(spawn_error)?;
    let take = |buffer: &Mutex<Vec<u8>>| {
        buffer
            .lock()
            .map(|mut bytes| std::mem::take(&mut *bytes))
            .unwrap_or_default()
    };
    let (stdout, stderr) = (take(&stdout), take(&stderr));
    let Some(code) = code else {
        return Err(RunError::Timeout {
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            message: format!(
                "Command '{}' timed out after {} seconds",
                repr_list(argv),
                brigade_memory::pytext::py_float_repr(timeout.as_secs_f64())
            ),
        });
    };
    Ok(RawCompleted {
        code,
        stdout,
        stderr,
    })
}

/// `subprocess.run(argv, stdin=DEVNULL, text=True, shell=False, timeout=...)`.
pub(super) fn run_process(
    argv: &[String],
    cwd: &Path,
    timeout: Duration,
    configure: impl FnOnce(&mut Command),
) -> Result<Completed, RunError> {
    let raw = run_process_raw(argv, cwd, timeout, configure)?;
    let decode = |bytes: Vec<u8>| {
        String::from_utf8(bytes)
            .map(|text| fsio::universal_newlines(&text))
            .map_err(|err| RunError::Decode(decode_error(err.as_bytes(), err.utf8_error())))
    };
    Ok(Completed {
        code: raw.code,
        stdout: decode(raw.stdout)?,
        stderr: decode(raw.stderr)?,
    })
}

/// Runs checker commands with a filtered environment.
pub(super) struct Runner {
    pub blocked: fn(&str) -> bool,
    pub extra: Vec<(String, OsString)>,
}

impl Runner {
    pub fn run(&self, argv: &[&str], timeout: Duration, cwd: &Path) -> Result<Completed, RunError> {
        let argv: Vec<String> = argv.iter().map(|arg| (*arg).to_string()).collect();
        self.run_owned(&argv, timeout, cwd)
    }

    pub fn run_owned(
        &self,
        argv: &[String],
        timeout: Duration,
        cwd: &Path,
    ) -> Result<Completed, RunError> {
        run_process(argv, cwd, timeout, |command| {
            for (key, _) in std::env::vars_os() {
                if (self.blocked)(&key.to_string_lossy()) {
                    command.env_remove(&key);
                }
            }
            command.envs(self.extra.iter().map(|(key, value)| (key, value)));
        })
    }
}

/// `runguard._git`. A git that cannot run reports exit code 127.
pub(super) fn git(target: &Path, args: &[&str]) -> Completed {
    let mut argv = vec!["git".to_string()];
    argv.extend(args.iter().map(|arg| (*arg).to_string()));
    run_process(&argv, target, GIT_TIMEOUT, |_| {}).unwrap_or_else(|err| Completed {
        code: 127,
        stdout: String::new(),
        stderr: err.message().to_string(),
    })
}

/// Raw-bytes variant of `git` preserving `GIT_TIMEOUT` and `Stdio::null()`.
pub(super) fn git_bytes(target: &Path, args: &[&str]) -> RawCompleted {
    let mut argv = vec!["git".to_string()];
    argv.extend(args.iter().map(|arg| (*arg).to_string()));
    run_process_raw(&argv, target, GIT_TIMEOUT, |_| {}).unwrap_or_else(|err| RawCompleted {
        code: 127,
        stdout: Vec::new(),
        stderr: err.message().as_bytes().to_vec(),
    })
}
