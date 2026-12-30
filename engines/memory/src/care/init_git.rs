//! `brigade memory init-git` (`memory_doctor/init_git.py`).
//!
//! Bootstraps a memory directory as a standalone Git repository on branch `main`
//! with a single initial commit importing existing cards and `MEMORY.md`.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::doctor::PathConfig;
use crate::fsio::resolve;

#[derive(Debug, Clone)]
pub struct InitGitResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

fn is_git_repo(dir: &Path) -> bool {
    if !dir.exists() {
        return false;
    }
    let Ok(out) = Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "rev-parse", "--show-toplevel"])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let top = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if top.is_empty() {
        return false;
    }
    resolve(Path::new(&top)) == resolve(dir)
}

pub fn run(cfg: &PathConfig) -> InitGitResult {
    let memory_dir = &cfg.memory_dir;
    if !memory_dir.exists() {
        return InitGitResult {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!(
                "brigade memory init-git: memory dir does not exist: {}\n",
                memory_dir.display()
            ),
        };
    }
    if is_git_repo(memory_dir) {
        return InitGitResult {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!(
                "brigade memory init-git: memory dir is already a git repo: {}\n",
                memory_dir.display()
            ),
        };
    }

    let mem_str = memory_dir.to_string_lossy().into_owned();
    let init = Command::new("git")
        .args(["init", "--quiet", "-b", "main", &mem_str])
        .output();
    match init {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            return InitGitResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!(
                    "brigade memory init-git: git init failed: {}\n",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            };
        }
        Err(err) => {
            return InitGitResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("brigade memory init-git: git init failed: {err}\n"),
            };
        }
    }

    let gitignore = memory_dir.join(".gitignore");
    if !gitignore.exists() {
        if let Err(err) = fs::write(&gitignore, "") {
            return InitGitResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("brigade memory init-git: failed to write .gitignore: {err}\n"),
            };
        }
    }

    let mut card_count = 0usize;
    if let Ok(entries) = fs::read_dir(memory_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.ends_with(".md") && name_str != "MEMORY.md" {
                card_count += 1;
            }
        }
    }
    let has_index = memory_dir.join("MEMORY.md").exists();
    let mut pieces = vec![format!("{card_count} cards")];
    if has_index {
        pieces.push("MEMORY.md".to_string());
    }
    let subject = format!("memory: initial import ({})", pieces.join(", "));

    let add = Command::new("git")
        .args(["-C", &mem_str, "add", "-A"])
        .output();
    match add {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            return InitGitResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!(
                    "brigade memory init-git: git add failed: {}\n",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            };
        }
        Err(err) => {
            return InitGitResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("brigade memory init-git: git add failed: {err}\n"),
            };
        }
    }

    let commit = Command::new("git")
        .args(["-C", &mem_str, "commit", "--quiet", "-m", &subject])
        .output();
    match commit {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            return InitGitResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!(
                    "brigade memory init-git: initial commit failed: {}\n",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            };
        }
        Err(err) => {
            return InitGitResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("brigade memory init-git: initial commit failed: {err}\n"),
            };
        }
    }

    let sha = Command::new("git")
        .args(["-C", &mem_str, "rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .unwrap_or_default();

    InitGitResult {
        exit_code: 0,
        stdout: format!(
            "brigade memory init-git: initialized {} at {sha}\n",
            memory_dir.display()
        ),
        stderr: String::new(),
    }
}
