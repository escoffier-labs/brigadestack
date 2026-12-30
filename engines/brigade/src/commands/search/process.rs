//! Bounded child processes for the station probes and the code graph aliases.

use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value as JsonValue, json};

use super::redact::{redact_json, redact_text};

pub(crate) const PROBE_TIMEOUT_SECS: f64 = 30.0;
const PROBE_CAPTURE_BYTES: usize = 1_048_576;
const PROBE_TEXT_CHARS: usize = 500;
const TIMEOUT_EXIT_CODE: i32 = 124;
/// How long a descendant may hold the pipes open after the child itself exits.
const PIPE_DRAIN: Duration = Duration::from_secs(2);

pub(crate) struct Captured {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Captured {
    fn failed(code: i32, message: String) -> Self {
        Self {
            code,
            stdout: Vec::new(),
            stderr: message.into_bytes(),
        }
    }
}

struct PipeReader {
    buffer: Arc<Mutex<Vec<u8>>>,
    handle: JoinHandle<()>,
}

impl PipeReader {
    fn spawn(mut pipe: impl Read + Send + 'static, capture_limit: usize) -> Self {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&buffer);
        let handle = std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            loop {
                let read = match pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(read) => read,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                };
                // Keep draining past the limit so the child never blocks on a full pipe.
                if let Ok(mut held) = sink.lock() {
                    let room = capture_limit.saturating_sub(held.len());
                    held.extend_from_slice(&chunk[..read.min(room)]);
                }
            }
        });
        Self { buffer, handle }
    }

    fn collect(self, deadline: Instant) -> Vec<u8> {
        while !self.handle.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.buffer
            .lock()
            .map(|held| held.clone())
            .unwrap_or_default()
    }
}

fn exit_code(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return -signal;
        }
    }
    status.code().unwrap_or(1)
}

fn launch_failure(program: &Path, err: &std::io::Error) -> Captured {
    let name = program
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "command".to_string());
    match err.kind() {
        std::io::ErrorKind::NotFound => Captured::failed(127, format!("command not found: {name}")),
        std::io::ErrorKind::PermissionDenied => {
            Captured::failed(126, format!("command permission denied: {name}"))
        }
        _ => Captured::failed(126, format!("command launch failed: {name}")),
    }
}

/// Kill the child's group while the child is unreaped, so its id cannot be recycled.
fn stop(child: &mut Child, own_group: bool) {
    #[cfg(unix)]
    if own_group {
        // The shell's builtin `kill` needs neither `PATH` nor an installed kill program.
        // dash requires the `--`, and BusyBox rejects it.
        let _ = Command::new("/bin/sh")
            .args([
                "-c",
                "kill -s KILL -- \"-$1\" || kill -s KILL \"-$1\"",
                "sh",
                &child.id().to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(unix))]
    let _ = own_group;
    let _ = child.kill();
    let _ = child.wait();
}

/// The instant `timeout_secs` from now, or `None` when the clock cannot hold it.
pub(crate) fn deadline_after(timeout_secs: f64) -> Option<Instant> {
    Duration::try_from_secs_f64(timeout_secs)
        .ok()
        .and_then(|timeout| Instant::now().checked_add(timeout))
}

fn run(mut command: Command, timeout_secs: f64, capture_limit: usize, own_group: bool) -> Captured {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    if own_group {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => return launch_failure(Path::new(command.get_program()), &err),
    };
    let stdout = child
        .stdout
        .take()
        .map(|pipe| PipeReader::spawn(pipe, capture_limit));
    let stderr = child
        .stderr
        .take()
        .map(|pipe| PipeReader::spawn(pipe, capture_limit));
    let deadline = deadline_after(timeout_secs);
    let mut timed_out = false;
    let code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break exit_code(status),
            Ok(None) if deadline.is_some_and(|deadline| Instant::now() >= deadline) => {
                stop(&mut child, own_group);
                timed_out = true;
                break TIMEOUT_EXIT_CODE;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => {
                stop(&mut child, own_group);
                break 1;
            }
        }
    };
    let drain_deadline = Instant::now() + PIPE_DRAIN;
    let stdout = stdout.map_or_else(Vec::new, |reader| reader.collect(drain_deadline));
    let mut stderr = stderr.map_or_else(Vec::new, |reader| reader.collect(drain_deadline));
    if timed_out {
        if !stderr.is_empty() {
            stderr.push(b'\n');
        }
        stderr.extend_from_slice(format!("timeout after {timeout_secs:?}s").as_bytes());
    }
    Captured {
        code,
        stdout,
        stderr,
    }
}

/// Run a read-only probe in its own process group with a capped capture.
pub(crate) fn run_probe(program: &Path, args: &[&str], timeout_secs: f64) -> Captured {
    let mut command = Command::new(program);
    command.args(args);
    run(command, timeout_secs, PROBE_CAPTURE_BYTES, true)
}

/// Run an operator-requested engine command. It stays in the terminal's process
/// group so Ctrl-C reaches it.
pub(crate) fn run_foreground(command: Command, timeout_secs: f64) -> Captured {
    run(command, timeout_secs, usize::MAX, false)
}

/// Run a probe and report it as JSON with credentials redacted.
pub(crate) fn run_json_probe(program: &Path, args: &[&str]) -> JsonValue {
    let mut command = Command::new(program);
    command.args(args);
    json_probe(command)
}

/// Run `command` as given, working directory included, like [`run_json_probe`].
pub(crate) fn json_probe(command: Command) -> JsonValue {
    let argv: Vec<String> = std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(|part| part.to_string_lossy().into_owned())
        .collect();
    let result = run(command, PROBE_TIMEOUT_SECS, PROBE_CAPTURE_BYTES, true);
    let clip = |raw: &[u8]| {
        redact_text(&String::from_utf8_lossy(raw))
            .chars()
            .take(PROBE_TEXT_CHARS)
            .collect::<String>()
    };
    let parsed = serde_json::from_slice::<JsonValue>(&result.stdout)
        .ok()
        .filter(JsonValue::is_object)
        .map(|value| redact_json(&value));
    let unparsed = parsed.is_none().then(|| clip(&result.stdout));
    json!({
        "command": argv,
        "exit_code": result.code,
        "stdout_json": parsed,
        "stdout_unparsed": unparsed,
        "stderr": clip(&result.stderr),
    })
}
