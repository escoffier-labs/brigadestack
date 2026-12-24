//! Shared native engine binary resolution and subprocess passthrough helpers.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::CommandOutcome;
use crate::commands::expand_user;

/// Exit code returned when a required native engine binary cannot be resolved or launched.
pub const EXIT_MISSING_BINARY: u8 = 127;

fn exe_filename(bin_name: &str) -> String {
    if cfg!(windows) && !bin_name.ends_with(".exe") {
        format!("{bin_name}.exe")
    } else {
        bin_name.to_string()
    }
}

pub(crate) fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

fn find_in_path(name: &OsStr) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let name_str = name.to_string_lossy();
    let candidate_name = exe_filename(&name_str);
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(&candidate_name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
        if cfg!(windows) {
            let bare = dir.join(name);
            if is_executable(&bare) {
                return Some(bare);
            }
        }
    }
    None
}

fn sibling_in_parents(base: &Path, filename: &str) -> Option<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(parent) = base.parent() {
        dirs.push(parent.to_path_buf());
    }
    if let Ok(resolved) = base.canonicalize() {
        if let Some(parent) = resolved.parent() {
            if !dirs.iter().any(|d| d == parent) {
                dirs.push(parent.to_path_buf());
            }
        }
    }
    for dir in dirs {
        let candidate = dir.join(filename);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn managed_data_root() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let local = std::env::var_os("LOCALAPPDATA")?;
        if local.is_empty() {
            return None;
        }
        Some(PathBuf::from(local))
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        if home.is_empty() {
            return None;
        }
        Some(
            PathBuf::from(home)
                .join("Library")
                .join("Application Support"),
        )
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return Some(PathBuf::from(xdg));
            }
        }
        let home = std::env::var_os("HOME")?;
        if home.is_empty() {
            return None;
        }
        Some(PathBuf::from(home).join(".local").join("share"))
    }
}

fn find_in_managed_bin(filename: &str) -> Option<PathBuf> {
    let candidate = managed_data_root()?
        .join("brigade")
        .join("bin")
        .join(filename);
    if is_executable(&candidate) {
        Some(candidate)
    } else {
        None
    }
}

/// Resolve a managed native engine binary in order:
/// 1. Explicit environment variable override (`env_var`) — fails closed if set and invalid.
/// 2. Sibling of any provided `extra_sibling_bases` (e.g. `brigade-evidence` for gitlog).
/// 3. Sibling of the currently running `brigade` executable.
/// 4. Managed `brigade setup` bin directory (`<data_root>/brigade/bin/<bin_name>`).
/// 5. Executable lookup on `PATH`.
pub fn resolve_engine_bin(
    bin_name: &str,
    env_var: &str,
    extra_sibling_bases: &[&Path],
) -> Result<PathBuf, String> {
    if let Some(raw) = std::env::var_os(env_var) {
        let trimmed = raw.to_string_lossy();
        let trimmed = trimmed.trim();
        if trimmed.is_empty() {
            return Err(format!(
                "error: {env_var} is set but empty; point it at an executable {bin_name} binary or unset it"
            ));
        }
        let expanded = expand_user(Path::new(trimmed));
        if is_executable(&expanded) {
            return Ok(expanded);
        }
        let has_sep = trimmed.contains('/') || trimmed.contains('\\');
        if !has_sep {
            if let Some(found) = find_in_path(OsStr::new(trimmed)) {
                return Ok(found);
            }
        }
        return Err(format!(
            "error: {env_var} points to missing or non-executable {bin_name} binary: {}",
            expanded.display()
        ));
    }

    let filename = exe_filename(bin_name);
    for base in extra_sibling_bases {
        if let Some(found) = sibling_in_parents(base, &filename) {
            return Ok(found);
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(found) = sibling_in_parents(&exe, &filename) {
            return Ok(found);
        }
    }

    if let Some(found) = find_in_managed_bin(&filename) {
        return Ok(found);
    }

    if let Some(found) = find_in_path(OsStr::new(bin_name)) {
        return Ok(found);
    }

    Err(format!(
        "error: {bin_name} is not installed; run `brigade setup` or set {env_var}"
    ))
}

fn format_stream(raw: &[u8], rebrand: Option<fn(&str) -> String>) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let decoded = String::from_utf8_lossy(raw);
    let text = match rebrand {
        Some(f) => f(&decoded),
        None => decoded.into_owned(),
    };
    let trimmed = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text);
    Some(trimmed.to_string())
}

/// Execute `binary` with `argv` and optional `cwd`, inheriting stdin and capturing
/// stdout/stderr for optional usage rebranding while preserving the exit code.
pub fn run_passthrough(
    binary: &Path,
    argv: &[OsString],
    cwd: Option<&Path>,
    rebrand: Option<fn(&str) -> String>,
) -> CommandOutcome {
    let mut cmd = Command::new(binary);
    cmd.args(argv).stdin(Stdio::inherit());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let output = match cmd.output() {
        Ok(out) => out,
        Err(err) => {
            return CommandOutcome::err(
                EXIT_MISSING_BINARY,
                format!("error: failed to execute {}: {err}", binary.display()),
            );
        }
    };
    let exit_code = match output.status.code() {
        Some(code) => u8::try_from(code).unwrap_or(if code == 0 { 0 } else { 1 }),
        None => 1,
    };
    CommandOutcome {
        exit_code,
        stdout: format_stream(&output.stdout, rebrand),
        stderr: format_stream(&output.stderr, rebrand),
    }
}

/// Execute `binary` with `argv` and optional `cwd`, inheriting stdin/stdout/stderr
/// directly so piped inputs (e.g. `import adapter -`) and interactive stdio servers
/// (e.g. `mcp`) stream without buffering.
pub fn run_passthrough_inherited(
    binary: &Path,
    argv: &[OsString],
    cwd: Option<&Path>,
) -> CommandOutcome {
    let mut cmd = Command::new(binary);
    cmd.args(argv)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let status = match cmd.status() {
        Ok(st) => st,
        Err(err) => {
            return CommandOutcome::err(
                EXIT_MISSING_BINARY,
                format!("error: failed to execute {}: {err}", binary.display()),
            );
        }
    };
    let exit_code = match status.code() {
        Some(code) => u8::try_from(code).unwrap_or(if code == 0 { 0 } else { 1 }),
        None => 1,
    };
    CommandOutcome {
        exit_code,
        stdout: None,
        stderr: None,
    }
}
