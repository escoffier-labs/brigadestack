//! `brigade guard audit` — repo-level scan aggregator with `tracked` and `tree` scopes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

use crate::CommandOutcome;
use crate::commands::guard::baseline::{apply_baseline, load_baseline, relative_path_str};
use crate::commands::guard::git_ops::{load_repo_policy, tracked_files};
use crate::commands::guard::opf::{
    EffectiveOpf, OpfArgs, resolve_effective_opf, scan_text_with_opf,
};
use crate::commands::guard::{DEFAULT_EXCLUDE_DIR_NAMES, normalize_newlines};
use crate::commands::handoff_guard::{Policy, ScanOptions, ScanResult};
use crate::commands::{expand_user, json_pretty};

#[derive(Clone, Debug)]
pub struct ScanFile {
    pub path: PathBuf,
    pub mode: Option<String>,
    pub object_id: Option<String>,
    pub root: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct FileAudit {
    pub path: String,
    pub findings: usize,
    pub blocked: bool,
}

#[derive(Clone, Debug)]
pub struct AuditReport {
    pub target: String,
    pub scope: String,
    pub files_scanned: usize,
    pub files_with_findings: usize,
    pub total_findings: usize,
    pub blocked: bool,
    pub by_action: BTreeMap<String, usize>,
    pub by_category: BTreeMap<String, usize>,
    pub by_rule: BTreeMap<String, usize>,
    pub file_audits: Vec<FileAudit>,
}

impl AuditReport {
    pub fn top_rules(&self, limit: usize) -> Vec<(String, usize)> {
        let mut items: Vec<(String, usize)> =
            self.by_rule.iter().map(|(k, v)| (k.clone(), *v)).collect();
        items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        items.truncate(limit);
        items
    }

    pub fn top_offenders(&self, limit: usize) -> Vec<FileAudit> {
        let mut items: Vec<FileAudit> = self
            .file_audits
            .iter()
            .filter(|f| f.findings > 0)
            .cloned()
            .collect();
        items.sort_by(|a, b| {
            b.findings
                .cmp(&a.findings)
                .then_with(|| a.path.cmp(&b.path))
        });
        items.truncate(limit);
        items
    }

    pub fn to_payload(&self) -> Value {
        let by_rule: Vec<Value> = self
            .top_rules(10)
            .into_iter()
            .map(|(rule_id, count)| json!({ "count": count, "rule_id": rule_id }))
            .collect();
        let top_offenders: Vec<Value> = self
            .top_offenders(5)
            .into_iter()
            .map(|entry| {
                json!({
                    "blocked": entry.blocked,
                    "findings": entry.findings,
                    "path": entry.path,
                })
            })
            .collect();
        json!({
            "by_action": self.by_action,
            "by_category": self.by_category,
            "by_rule": by_rule,
            "summary": {
                "blocked": self.blocked,
                "files_scanned": self.files_scanned,
                "files_with_findings": self.files_with_findings,
                "scope": self.scope,
                "target": self.target,
                "total_findings": self.total_findings,
            },
            "top_offenders": top_offenders,
        })
    }
}

pub fn enumerate_files(
    target: &Path,
    scope: &str,
    exclude_dirs: &[&str],
) -> Result<Vec<ScanFile>, (u8, String)> {
    if scope == "tracked" {
        let files = tracked_files(true, Some(target))?;
        return Ok(files
            .into_iter()
            .filter(|f| !path_has_excluded_component(&f.path, exclude_dirs))
            .map(|mut f| {
                f.path = target.join(&f.path);
                f
            })
            .collect());
    }
    if scope != "tree" {
        return Err((
            2,
            format!("unknown scope: '{scope}' (expected 'tracked' or 'tree')"),
        ));
    }

    let mut out = Vec::new();
    walk_tree(target, target, exclude_dirs, &mut out)
        .map_err(|e| (2u8, format!("cannot walk {}: {e}", target.display())))?;
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

fn path_has_excluded_component(path: &Path, exclude_dirs: &[&str]) -> bool {
    path.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| exclude_dirs.contains(&s))
    })
}

fn walk_tree(
    root: &Path,
    dir: &Path,
    exclude_dirs: &[&str],
    out: &mut Vec<ScanFile>,
) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let rel = path.strip_prefix(root).unwrap_or(&path);
        if path_has_excluded_component(rel, exclude_dirs) {
            continue;
        }
        let ft = entry.file_type()?;
        if ft.is_dir() {
            walk_tree(root, &path, exclude_dirs, out)?;
        } else if ft.is_file() || ft.is_symlink() {
            out.push(ScanFile {
                path,
                mode: None,
                object_id: None,
                root: None,
            });
        }
    }
    Ok(())
}

fn read_regular_file_nofollow(path: &Path) -> Result<Vec<u8>, (u8, String)> {
    use std::io::Read;
    let err = || (2u8, "content-guard: Git file cannot be read".to_string());
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW (0o400000) | O_NONBLOCK (0o4000) on Linux x86/x86_64
        opts.custom_flags(0o400000 | 0o4000);
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW (0o100000) | O_NONBLOCK (0o4000) on Linux arm/aarch64
        opts.custom_flags(0o100000 | 0o4000);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW (0x0100) | O_NONBLOCK (0x0004) on macOS
        opts.custom_flags(0x0100 | 0x0004);
    }
    let mut file = opts.open(path).map_err(|_| err())?;
    let meta = file.metadata().map_err(|_| err())?;
    if !meta.is_file() {
        return Err(err());
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).map_err(|_| err())?;
    Ok(buf)
}

pub fn read_scan_file(file: &ScanFile) -> Result<Option<String>, (u8, String)> {
    let raw: Vec<u8> = if file.mode.as_deref() == Some("120000") {
        let oid = file.object_id.as_deref().unwrap_or("");
        let mut cmd = Command::new("git");
        cmd.args(["--no-replace-objects", "cat-file", "blob", oid]);
        if let Some(root) = &file.root {
            cmd.current_dir(root);
        }
        let out = cmd
            .output()
            .map_err(|_| (2u8, "content-guard: tracked-link-read-failed".to_string()))?;
        if !out.status.success() || out.stdout.contains(&0) {
            return Err((2, "content-guard: tracked-link-read-failed".to_string()));
        }
        out.stdout
    } else if file
        .path
        .symlink_metadata()
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        if file.mode.is_some() {
            return Err((2, "content-guard: Git file cannot be read".to_string()));
        }
        let target = std::fs::read_link(&file.path)
            .map_err(|_| (2u8, "content-guard: Git file cannot be read".to_string()))?;
        target.to_string_lossy().into_owned().into_bytes()
    } else {
        read_regular_file_nofollow(&file.path)?
    };

    if raw.contains(&0) {
        return Ok(None);
    }
    match String::from_utf8(raw) {
        Ok(s) => Ok(Some(s)),
        Err(_) => Err((2, "content-guard: Git file cannot be decoded".to_string())),
    }
}

pub fn run_audit_with_opf(
    target: &Path,
    policy: &Policy,
    scope: &str,
    options: &ScanOptions,
    baseline_path: Option<&Path>,
    effective_opf: &EffectiveOpf,
) -> Result<AuditReport, (u8, String)> {
    let baseline = match baseline_path {
        Some(p) => Some(load_baseline(p).map_err(|e| (2u8, e))?),
        None => None,
    };
    let baseline_index = baseline.as_ref().map(|b| b.index());
    let skip_canonical = baseline_path.and_then(|p| p.canonicalize().ok());

    let files = enumerate_files(target, scope, DEFAULT_EXCLUDE_DIR_NAMES)?;
    let mut report = AuditReport {
        target: target.to_string_lossy().into_owned(),
        scope: scope.to_string(),
        files_scanned: 0,
        files_with_findings: 0,
        total_findings: 0,
        blocked: false,
        by_action: BTreeMap::new(),
        by_category: BTreeMap::new(),
        by_rule: BTreeMap::new(),
        file_audits: Vec::new(),
    };

    for file in files {
        if let Some(skip) = &skip_canonical {
            if let (Some(parent), Some(name)) = (file.path.parent(), file.path.file_name()) {
                if let Ok(canon_parent) = parent.canonicalize() {
                    if canon_parent.join(name) == *skip {
                        continue;
                    }
                }
            }
        }
        let Some(text) = read_scan_file(&file)? else {
            continue;
        };
        let normalized = normalize_newlines(&text);
        let (mut result, _) = scan_text_with_opf(&normalized, policy, options, effective_opf)
            .map_err(|e| (2u8, e))?;
        let rel = relative_path_str(&file.path, target);
        if let Some(idx) = &baseline_index {
            result = apply_baseline(&result, idx, &rel);
        }
        report.files_scanned += 1;
        record_file(&mut report, &rel, &result);
    }

    Ok(report)
}

fn record_file(report: &mut AuditReport, rel_path: &str, result: &ScanResult) {
    report.file_audits.push(FileAudit {
        path: rel_path.to_string(),
        findings: result.findings.len(),
        blocked: result.blocked,
    });
    if result.findings.is_empty() {
        return;
    }
    report.files_with_findings += 1;
    report.total_findings += result.findings.len();
    if result.blocked {
        report.blocked = true;
    }
    for finding in &result.findings {
        *report
            .by_action
            .entry(finding.action.to_string())
            .or_insert(0) += 1;
        *report
            .by_category
            .entry(finding.category.clone())
            .or_insert(0) += 1;
        *report.by_rule.entry(finding.rule_id.clone()).or_insert(0) += 1;
    }
}

pub fn render_audit_text(report: &AuditReport) -> String {
    let mut lines = vec![
        format!("content-guard audit: {}", report.target),
        String::new(),
        "Summary".to_string(),
        format!("  scope:               {}", report.scope),
        format!("  files scanned:       {}", report.files_scanned),
        format!("  files with findings: {}", report.files_with_findings),
        format!("  total findings:      {}", report.total_findings),
        format!("  blocked:             {}", report.blocked),
    ];

    if !report.by_action.is_empty() {
        lines.push(String::new());
        lines.push("By action".to_string());
        for (action, count) in &report.by_action {
            lines.push(format!("  {action:<8} {count}"));
        }
    }

    if !report.by_category.is_empty() {
        lines.push(String::new());
        lines.push("By category".to_string());
        for (category, count) in &report.by_category {
            lines.push(format!("  {category:<16} {count}"));
        }
    }

    let top_rules = report.top_rules(10);
    if !top_rules.is_empty() {
        lines.push(String::new());
        lines.push("By rule (top 10)".to_string());
        for (rule_id, count) in top_rules {
            lines.push(format!("  {rule_id:<32} {count}"));
        }
    }

    let top_offenders = report.top_offenders(5);
    if !top_offenders.is_empty() {
        lines.push(String::new());
        lines.push("Top offenders (top 5)".to_string());
        for entry in top_offenders {
            let marker = if entry.blocked { " [BLOCKED]" } else { "" };
            lines.push(format!("  {:>4}  {}{marker}", entry.findings, entry.path));
        }
    }

    if report.total_findings == 0 {
        lines.push(String::new());
        lines.push("Clean. No findings.".to_string());
    }

    lines.join("\n")
}

#[allow(clippy::too_many_arguments)]
pub fn run_audit_cmd(
    target_raw: &str,
    policy_arg: Option<&str>,
    baseline_arg: Option<&str>,
    scope: &str,
    as_json: bool,
    strict: bool,
    options: &ScanOptions,
    opf_args: &OpfArgs,
) -> CommandOutcome {
    let target = expand_user(Path::new(target_raw));
    if !target.exists() {
        return CommandOutcome::err(
            2,
            format!("audit target does not exist: {}", target.display()),
        );
    }
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("audit target must be a directory: {}", target.display()),
        );
    }

    let policy = match load_repo_policy(&target, policy_arg) {
        Ok(p) => p,
        Err((code, msg)) => return CommandOutcome::err(code, format!("error: {msg}")),
    };
    let effective_opf =
        match resolve_effective_opf(&target, Some(policy_arg.unwrap_or("public-repo")), opf_args) {
            Ok(v) => v,
            Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
        };
    let baseline_path = baseline_arg.map(|p| expand_user(Path::new(p)));

    let report = match run_audit_with_opf(
        &target,
        &policy,
        scope,
        options,
        baseline_path.as_deref(),
        &effective_opf,
    ) {
        Ok(r) => r,
        Err((code, msg)) => return CommandOutcome::err(code, msg),
    };

    let rendered = if as_json {
        json_pretty(&report.to_payload())
    } else {
        render_audit_text(&report)
    };
    CommandOutcome {
        exit_code: if strict && report.blocked { 1 } else { 0 },
        stdout: Some(rendered),
        stderr: None,
    }
}
