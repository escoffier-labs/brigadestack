//! Real POSIX signal and process-group/session isolation tests for
//! `brigade-verify gate run`.

#![cfg(unix)]

use std::io::Read;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_brigade-verify"))
}

fn python_exe() -> Option<String> {
    for candidate in ["python3", "python"] {
        let Ok(out) = Command::new(candidate)
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
        else {
            continue;
        };
        if out.status.success() {
            let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !path.is_empty() {
                return Some(path);
            }
        }
    }
    None
}

fn is_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    // SAFETY: kill with signal 0 only checks process existence.
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    matches!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    )
}

fn wait_dead(pid: i32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !is_alive(pid) {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    !is_alive(pid)
}

fn wait_for_json(path: &Path, timeout: Duration) -> Value {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(val) = serde_json::from_str(&text) {
                return val;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for {}", path.display());
}

fn spawn_engine_new_session(root: &Path, argv: Vec<String>, timeout_s: u64) -> Child {
    let command_json = json!({ "argv": argv }).to_string();
    let mut cmd = Command::new(binary());
    cmd.args([
        "gate",
        "run",
        "--root",
        &root.to_string_lossy(),
        "--timeout-s",
        &timeout_s.to_string(),
        "--command-json",
        &command_json,
    ]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Mirror Python verify_engine.run_engine's start_new_session=True.
    // SAFETY: setsid is async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.spawn().expect("spawn brigade-verify")
}

fn wait_with_timeout(child: &mut Child, timeout: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("try_wait") {
            return status;
        }
        thread::sleep(Duration::from_millis(15));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("brigade-verify did not exit within {timeout:?}");
}

#[test]
fn gate_run_launches_command_in_own_process_group_under_engine_session() {
    let Some(py) = python_exe() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let info_path = dir.path().join("proc-info.json");
    let script = format!(
        "import json, os; from pathlib import Path; \
         Path({:?}).write_text(json.dumps({{'pid': os.getpid(), 'ppid': os.getppid(), \
         'pgid': os.getpgrp(), 'sid': os.getsid(0)}}))",
        info_path.to_string_lossy()
    );
    let mut engine =
        spawn_engine_new_session(dir.path(), vec![py, "-S".into(), "-c".into(), script], 30);
    let engine_pid = i32::try_from(engine.id()).unwrap();
    let status = wait_with_timeout(&mut engine, Duration::from_secs(10));
    assert!(status.success(), "engine failed: {status:?}");

    let info: Value = serde_json::from_str(&std::fs::read_to_string(&info_path).unwrap()).unwrap();
    let child_pid = info["pid"].as_i64().unwrap() as i32;
    let child_ppid = info["ppid"].as_i64().unwrap() as i32;
    let child_pgid = info["pgid"].as_i64().unwrap() as i32;
    let child_sid = info["sid"].as_i64().unwrap() as i32;

    assert_eq!(child_ppid, engine_pid, "command parent must be engine");
    assert_eq!(child_sid, engine_pid, "engine must be session leader");
    assert_eq!(
        child_pgid, child_pid,
        "command must lead its own process group"
    );
    assert_ne!(
        child_pgid, engine_pid,
        "command process group must differ from engine"
    );
}

#[test]
fn gate_run_signals_kill_command_and_detached_grandchild_and_close_pipes() {
    let Some(py) = python_exe() else {
        return;
    };
    for signum in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("ready.json");
        let tmp = dir.path().join("ready.tmp");
        let script = format!(
            "import json, os, signal, subprocess, sys, time; from pathlib import Path; \
             signal.signal(signal.SIGTERM, signal.SIG_IGN); \
             p = subprocess.Popen([sys.executable, '-S', '-c', 'import time; time.sleep(60)'], start_new_session=True); \
             Path({:?}).write_text(json.dumps({{'child': os.getpid(), 'grandchild': p.pid}})); \
             Path({:?}).replace({:?}); \
             time.sleep(60)",
            tmp.to_string_lossy(),
            tmp.to_string_lossy(),
            ready.to_string_lossy()
        );
        let mut engine = spawn_engine_new_session(
            dir.path(),
            vec![py.clone(), "-S".into(), "-c".into(), script],
            60,
        );
        let engine_pid = i32::try_from(engine.id()).unwrap();
        let mut stdout = engine.stdout.take().unwrap();
        let mut stderr = engine.stderr.take().unwrap();

        let pids = wait_for_json(&ready, Duration::from_secs(10));
        let child_pid = pids["child"].as_i64().unwrap() as i32;
        let grandchild_pid = pids["grandchild"].as_i64().unwrap() as i32;
        assert!(
            is_alive(child_pid),
            "child should be alive before signal {signum}"
        );
        assert!(
            is_alive(grandchild_pid),
            "grandchild should be alive before signal {signum}"
        );

        // SAFETY: sending a standard termination signal to our spawned engine.
        let rc = unsafe { libc::kill(engine_pid, signum) };
        assert_eq!(rc, 0, "failed to signal engine with {signum}");

        let status = wait_with_timeout(&mut engine, Duration::from_secs(5));
        assert_eq!(
            status.signal(),
            Some(signum),
            "engine should terminate by signal {signum}, got {status:?}"
        );

        // Verify pipes close promptly (no orphaned pipe holders).
        let drain_out = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf);
        });
        let drain_err = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf);
        });
        assert!(
            wait_dead(child_pid, Duration::from_secs(3)),
            "child {child_pid} survived signal {signum}"
        );
        assert!(
            wait_dead(grandchild_pid, Duration::from_secs(3)),
            "detached grandchild {grandchild_pid} survived signal {signum}"
        );
        drain_out.join().expect("stdout pipe did not close");
        drain_err.join().expect("stderr pipe did not close");
    }
}

#[test]
fn gate_run_burst_signals_preserve_first_signal_and_clean_tree() {
    let Some(py) = python_exe() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let ready = dir.path().join("ready.json");
    let tmp = dir.path().join("ready.tmp");
    let script = format!(
        "import json, os, signal, subprocess, sys, time; from pathlib import Path; \
         signal.signal(signal.SIGTERM, signal.SIG_IGN); \
         p = subprocess.Popen([sys.executable, '-S', '-c', 'import time; time.sleep(60)'], start_new_session=True); \
         Path({:?}).write_text(json.dumps({{'child': os.getpid(), 'grandchild': p.pid}})); \
         Path({:?}).replace({:?}); \
         time.sleep(60)",
        tmp.to_string_lossy(),
        tmp.to_string_lossy(),
        ready.to_string_lossy()
    );
    let mut engine =
        spawn_engine_new_session(dir.path(), vec![py, "-S".into(), "-c".into(), script], 60);
    let engine_pid = i32::try_from(engine.id()).unwrap();
    let pids = wait_for_json(&ready, Duration::from_secs(10));
    let child_pid = pids["child"].as_i64().unwrap() as i32;
    let grandchild_pid = pids["grandchild"].as_i64().unwrap() as i32;

    // SAFETY: sending burst termination signals to our spawned engine.
    unsafe {
        assert_eq!(libc::kill(engine_pid, libc::SIGINT), 0);
        let _ = libc::kill(engine_pid, libc::SIGTERM);
        let _ = libc::kill(engine_pid, libc::SIGHUP);
    }

    let status = wait_with_timeout(&mut engine, Duration::from_secs(5));
    assert!(
        matches!(
            status.signal(),
            Some(libc::SIGINT | libc::SIGTERM | libc::SIGHUP)
        ),
        "burst should terminate engine by one of the delivered signals, got {status:?}"
    );
    assert!(
        wait_dead(child_pid, Duration::from_secs(3)),
        "child survived burst"
    );
    assert!(
        wait_dead(grandchild_pid, Duration::from_secs(3)),
        "detached grandchild survived burst"
    );
}

#[test]
fn gate_run_signal_during_output_pipe_drain_cleans_pipe_holder() {
    let Some(py) = python_exe() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let ready = dir.path().join("ready.json");
    let tmp = dir.path().join("ready.tmp");
    // Command spawns a background grandchild in the same process group that
    // inherits stdout/stderr pipes, then the command exits immediately so the
    // engine enters collect_reader while the child PID is still unreaped.
    let script = format!(
        "import json, subprocess, sys; from pathlib import Path; \
         p = subprocess.Popen([sys.executable, '-S', '-c', 'import time; time.sleep(60)']); \
         Path({:?}).write_text(json.dumps({{'grandchild': p.pid}})); \
         Path({:?}).replace({:?})",
        tmp.to_string_lossy(),
        tmp.to_string_lossy(),
        ready.to_string_lossy()
    );
    let mut engine =
        spawn_engine_new_session(dir.path(), vec![py, "-S".into(), "-c".into(), script], 60);
    let engine_pid = i32::try_from(engine.id()).unwrap();
    let pids = wait_for_json(&ready, Duration::from_secs(10));
    let grandchild_pid = pids["grandchild"].as_i64().unwrap() as i32;
    assert!(is_alive(grandchild_pid), "grandchild should be alive");

    // Let the command exit so the engine enters collect_reader's 3s grace wait.
    thread::sleep(Duration::from_millis(150));
    let sent_at = Instant::now();
    // SAFETY: sending SIGTERM to our spawned engine.
    assert_eq!(unsafe { libc::kill(engine_pid, libc::SIGTERM) }, 0);

    let status = wait_with_timeout(&mut engine, Duration::from_secs(2));
    assert!(
        sent_at.elapsed() < Duration::from_millis(1500),
        "signal during pipe drain took too long: {:?}",
        sent_at.elapsed()
    );
    assert_eq!(
        status.signal(),
        Some(libc::SIGTERM),
        "engine should terminate by SIGTERM, got {status:?}"
    );
    assert!(
        wait_dead(grandchild_pid, Duration::from_secs(3)),
        "detached pipe-holding grandchild survived SIGTERM during pipe drain"
    );
}
