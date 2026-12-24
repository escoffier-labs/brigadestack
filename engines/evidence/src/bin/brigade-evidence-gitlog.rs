//! Standalone deterministic git-log -> `adapter.v1` JSONL emitter for Brigade Evidence.
//!
//! Replaces the retired `sourceharvest gitlog` helper by walking a local git
//! repository via `git log` and emitting one `adapter.v1` JSONL record per
//! commit (newest-first, 1-based ordinal) suitable for `brigade-evidence import adapter`.
//!
//! Compatibility notes:
//! - Item external IDs match `<source>:commit:<40hex-sha>` (default `gitlog:commit:<sha>`),
//!   preserving `already_known` / item-ID deduplication with existing archives.
//! - Actor and artifact 24-hex IDs use documented deterministic SHA-256 prefixes
//!   (`author`, `repo`, `file` domain-separated inputs) because `sourceharvest`'s
//!   internal hash inputs are not present in this repository.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sha2::{Digest, Sha256};

// frozen identifier: see docs/phase-engine-rename.md; persisted adapter.v1 contract.
const ADAPTER_SCHEMA_V1: &str = "miseledger.adapter.v1";
const DEFAULT_SOURCE_KIND: &str = "gitlog";
const RAW_FORMAT: &str = "text/git-log";
const RECORD_SEP: u8 = 0x1e;

#[derive(Debug, Clone)]
struct CliArgs {
    repo: PathBuf,
    source: String,
    collection: Option<String>,
    limit: Option<usize>,
    since: Option<String>,
    rev: Option<String>,
    out: String,
    as_json: bool,
    help: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChangedFile {
    status: String,
    path: String,
    old_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CommitEntry {
    sha: String,
    author_name: String,
    author_email: String,
    author_date: String,
    committer_name: String,
    committer_email: String,
    committer_date: String,
    parents: Vec<String>,
    raw_body: String,
    changed_files: Vec<ChangedFile>,
}

#[derive(Debug, Serialize)]
struct AdapterRecord {
    schema: &'static str,
    source: AdapterSource,
    collection: AdapterCollection,
    item: AdapterItem,
    actor: AdapterActor,
    artifacts: Vec<AdapterArtifact>,
    links: Vec<serde_json::Value>,
    relations: Vec<serde_json::Value>,
    raw: AdapterRaw,
}

#[derive(Debug, Serialize)]
struct AdapterSource {
    kind: String,
    name: String,
    version: String,
}

#[derive(Debug, Serialize)]
struct AdapterCollection {
    external_id: String,
    kind: &'static str,
    name: String,
    metadata: CollectionMetadata,
}

#[derive(Debug, Serialize)]
struct CollectionMetadata {
    repo: String,
}

#[derive(Debug, Serialize)]
struct AdapterItem {
    external_id: String,
    kind: &'static str,
    created_at: String,
    updated_at: String,
    text: String,
    summary: Option<String>,
    tags: Vec<String>,
    metadata: ItemMetadata,
}

#[derive(Debug, Serialize)]
struct ChangedFileJson {
    status: String,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    old_path: Option<String>,
}

#[derive(Debug, Serialize)]
struct ItemMetadata {
    changed_files: Vec<ChangedFileJson>,
    commit: String,
    repo: String,
}

#[derive(Debug, Serialize)]
struct AdapterActor {
    external_id: String,
    #[serde(rename = "type")]
    actor_type: &'static str,
    name: String,
    metadata: ActorMetadata,
}

#[derive(Debug, Serialize)]
struct ActorMetadata {
    email: String,
}

#[derive(Debug, Serialize)]
struct AdapterArtifact {
    external_id: String,
    kind: &'static str,
    path: String,
    url: String,
    mime_type: String,
    text: String,
    hash: String,
    metadata: ArtifactMetadata,
}

#[derive(Debug, Serialize)]
struct ArtifactMetadata {
    commit: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    old_path: Option<String>,
}

#[derive(Debug, Serialize)]
struct AdapterRaw {
    format: &'static str,
    hash: String,
    path: String,
    ordinal: usize,
}

#[derive(Debug, Serialize)]
struct EmitSummary {
    source: String,
    collection: String,
    path: String,
    records: usize,
    files: usize,
    warnings: Vec<String>,
}

fn usage() -> &'static str {
    "usage: brigade-evidence-gitlog <repo> [--source KIND] [--collection ID] [--limit N] [--since DATE] [--rev RANGE] [--out FILE|-] [--json]\n\
     \n\
     Walk a local git repository and emit deterministic adapter.v1 JSONL records\n\
     (newest-first, 1-based ordinal) for `brigade-evidence import adapter`.\n\
     \n\
     Options:\n\
       --source KIND      Source kind and name (default: gitlog)\n\
       --collection ID    Collection external_id and name (default: <source>:<basename>)\n\
       --limit N          Maximum number of commits to emit\n\
       --since DATE       Pass --since=<DATE> to git log\n\
       --rev RANGE        Optional git revision or range (default: HEAD)\n\
       --out FILE|-       Output path or '-' for stdout (default: -)\n\
       --json             Emit JSON summary (to stderr when --out -, stdout when --out FILE)\n\
       -h, --help         Show this help message"
}

fn parse_args<I>(args: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().peekable();
    let mut repo: Option<PathBuf> = None;
    let mut source = DEFAULT_SOURCE_KIND.to_string();
    let mut collection: Option<String> = None;
    let mut limit: Option<usize> = None;
    let mut since: Option<String> = None;
    let mut rev: Option<String> = None;
    let mut out = "-".to_string();
    let mut as_json = false;
    let mut positional_only = false;

    while let Some(arg) = iter.next() {
        if !positional_only && (arg == "-h" || arg == "--help") {
            return Ok(CliArgs {
                repo: PathBuf::new(),
                source,
                collection,
                limit,
                since,
                rev,
                out,
                as_json,
                help: true,
            });
        }
        if !positional_only && arg == "--" {
            positional_only = true;
            continue;
        }
        if !positional_only && arg == "--json" {
            as_json = true;
            continue;
        }
        if !positional_only && arg.starts_with("--") {
            let (flag, inline_val) = match arg.split_once('=') {
                Some((k, v)) => (k, Some(v.to_string())),
                None => (arg.as_str(), None),
            };
            let take_val = |inline: Option<String>,
                            it: &mut std::iter::Peekable<I::IntoIter>|
             -> Result<String, String> {
                match inline {
                    Some(v) => Ok(v),
                    None => it.next().ok_or_else(|| format!("missing value for {flag}")),
                }
            };
            match flag {
                "--source" => {
                    let v = take_val(inline_val, &mut iter)?;
                    if v.trim().is_empty() {
                        return Err("--source must not be empty".to_string());
                    }
                    source = v;
                }
                "--collection" => {
                    let v = take_val(inline_val, &mut iter)?;
                    if v.trim().is_empty() {
                        return Err("--collection must not be empty".to_string());
                    }
                    collection = Some(v);
                }
                "--limit" => {
                    let v = take_val(inline_val, &mut iter)?;
                    let parsed = v
                        .parse::<usize>()
                        .map_err(|_| format!("invalid --limit value: {v}"))?;
                    limit = Some(parsed);
                }
                "--since" => {
                    let v = take_val(inline_val, &mut iter)?;
                    if v.trim().is_empty() {
                        return Err("--since must not be empty".to_string());
                    }
                    since = Some(v);
                }
                "--rev" => {
                    let v = take_val(inline_val, &mut iter)?;
                    if v.trim().is_empty() {
                        return Err("--rev must not be empty".to_string());
                    }
                    rev = Some(v);
                }
                "--out" => {
                    let v = take_val(inline_val, &mut iter)?;
                    if v.trim().is_empty() {
                        return Err("--out must not be empty".to_string());
                    }
                    out = v;
                }
                _ => return Err(format!("unknown option: {flag}")),
            }
            continue;
        }
        if repo.is_none() {
            repo = Some(PathBuf::from(arg));
        } else {
            return Err(format!("unexpected positional argument: {arg}"));
        }
    }

    let repo = repo.ok_or_else(|| "missing required <repo> path".to_string())?;
    Ok(CliArgs {
        repo,
        source,
        collection,
        limit,
        since,
        rev,
        out,
        as_json,
        help: false,
    })
}

#[cfg(any(windows, test))]
fn strip_windows_verbatim_prefix(raw: &str) -> String {
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else {
        raw.strip_prefix(r"\\?\").unwrap_or(raw).to_string()
    }
}

fn canonical_repo_path(repo: &Path) -> Result<String, String> {
    let canonical = std::fs::canonicalize(repo)
        .map_err(|err| format!("failed to resolve repo path {}: {err}", repo.display()))?;
    let raw = canonical.to_string_lossy().into_owned();
    // Avoid Windows verbatim prefix (`\\?\` / `\\?\UNC\`) so emitted paths stay clean and portable.
    #[cfg(windows)]
    let cleaned = strip_windows_verbatim_prefix(&raw);
    #[cfg(not(windows))]
    let cleaned = raw;
    Ok(cleaned)
}

fn default_collection_id(source_kind: &str, repo_path: &str) -> String {
    let base = Path::new(repo_path)
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != ".")
        .unwrap_or("local");
    format!("{source_kind}:{base}")
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn finalize_hex(hasher: Sha256) -> String {
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn short_id_24(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            hasher.update([0u8]);
        }
        hasher.update(part.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(24);
    for b in &digest[..12] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn normalize_iso_date(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(prefix) = trimmed.strip_suffix('Z') {
        format!("{prefix}+00:00")
    } else {
        trimmed.to_string()
    }
}

fn normalize_commit_text(raw_body: &str) -> String {
    raw_body
        .replace("\r\n", "\n")
        .trim_end_matches(['\n', '\r'])
        .trim()
        .to_string()
}

fn verify_git_repo(repo: &Path) -> Result<(), String> {
    let output = Command::new("git")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--git-dir"])
        .output()
        .map_err(|err| format!("failed to run git rev-parse: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("not a git repository: {}", repo.display())
        } else {
            format!("not a git repository ({}): {stderr}", repo.display())
        });
    }
    Ok(())
}

fn has_head_commit(repo: &Path) -> Result<bool, String> {
    let output = Command::new("git")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--verify", "--quiet", "HEAD"])
        .output()
        .map_err(|err| format!("failed to run git rev-parse --verify: {err}"))?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        other => {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(if stderr.is_empty() {
                format!("git rev-parse --verify HEAD failed with exit code {other:?}")
            } else {
                format!("git rev-parse --verify HEAD failed: {stderr}")
            })
        }
    }
}

fn read_git_log(
    repo: &Path,
    limit: Option<usize>,
    since: Option<&str>,
    rev: Option<&str>,
) -> Result<Vec<CommitEntry>, String> {
    if limit == Some(0) {
        return Ok(Vec::new());
    }
    if let Some(explicit_rev) = rev {
        if explicit_rev.starts_with('-') {
            return Err(format!(
                "invalid git revision (must not start with '-'): {explicit_rev}"
            ));
        }
    } else if !has_head_commit(repo)? {
        // Unborn HEAD (empty repo with 0 commits).
        return Ok(Vec::new());
    }

    let mut cmd = Command::new("git");
    cmd.env("GIT_OPTIONAL_LOCKS", "0")
        .arg("-C")
        .arg(repo)
        .args([
            "-c",
            "core.quotepath=false",
            "-c",
            "log.showSignature=false",
            "-c",
            "i18n.logOutputEncoding=UTF-8",
            "-c",
            "color.ui=false",
            "-c",
            "color.diff=false",
            "-c",
            "diff.renameLimit=1000",
            "log",
            "--no-color",
            "--no-mailmap",
            "--no-show-signature",
            "--encoding=UTF-8",
            "--diff-merges=first-parent",
            "--root",
            "--name-status",
            "--find-renames",
            "--find-copies",
            "-z",
            "--format=%x1e%H%x00%an%x00%ae%x00%aI%x00%cn%x00%ce%x00%cI%x00%P%x00%B",
        ]);
    if let Some(n) = limit {
        cmd.arg("-n").arg(n.to_string());
    }
    if let Some(s) = since {
        cmd.arg(format!("--since={s}"));
    }
    if let Some(r) = rev {
        cmd.arg(r).arg("--");
    }

    let output = cmd
        .output()
        .map_err(|err| format!("failed to run git log: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("git log failed with status {}", output.status)
        } else {
            format!("git log failed: {stderr}")
        });
    }

    parse_git_log_z(&output.stdout)
}

fn parse_git_log_z(bytes: &[u8]) -> Result<Vec<CommitEntry>, String> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let tokens: Vec<&[u8]> = bytes.split(|b| *b == 0).collect();
    let mut commits = Vec::new();
    let mut i = 0;

    while i < tokens.len() {
        let tok = tokens[i];
        if tok.is_empty() {
            i += 1;
            continue;
        }
        // Strip leading newline if git emitted one before a record separator.
        let tok = tok.strip_prefix(b"\n").unwrap_or(tok);
        let Some(sha_bytes) = tok.strip_prefix(&[RECORD_SEP]) else {
            return Err(format!(
                "unexpected git log token at index {i}: {:?}",
                String::from_utf8_lossy(tok)
            ));
        };
        if i + 8 >= tokens.len() {
            return Err(format!(
                "truncated git log commit header at token index {i}"
            ));
        }

        let sha = String::from_utf8_lossy(sha_bytes).trim().to_string();
        let author_name = String::from_utf8_lossy(tokens[i + 1]).into_owned();
        let author_email = String::from_utf8_lossy(tokens[i + 2]).into_owned();
        let author_date = String::from_utf8_lossy(tokens[i + 3]).into_owned();
        let committer_name = String::from_utf8_lossy(tokens[i + 4]).into_owned();
        let committer_email = String::from_utf8_lossy(tokens[i + 5]).into_owned();
        let committer_date = String::from_utf8_lossy(tokens[i + 6]).into_owned();
        let parents_raw = String::from_utf8_lossy(tokens[i + 7]);
        let parents: Vec<String> = parents_raw
            .split_whitespace()
            .map(ToString::to_string)
            .collect();
        let raw_body = String::from_utf8_lossy(tokens[i + 8]).into_owned();
        i += 9;

        let mut changed_files = Vec::new();
        while i < tokens.len() {
            let next = tokens[i];
            if next.is_empty() {
                i += 1;
                continue;
            }
            let stripped = next.strip_prefix(b"\n").unwrap_or(next);
            if stripped.starts_with(&[RECORD_SEP]) {
                break;
            }
            let status = String::from_utf8_lossy(stripped).trim().to_string();
            if status.is_empty() {
                i += 1;
                continue;
            }
            if status.starts_with('R') || status.starts_with('C') {
                if i + 2 >= tokens.len() {
                    return Err(format!(
                        "truncated rename/copy entry for commit {sha} at token {i}"
                    ));
                }
                let old_path = String::from_utf8_lossy(tokens[i + 1]).into_owned();
                let new_path = String::from_utf8_lossy(tokens[i + 2]).into_owned();
                changed_files.push(ChangedFile {
                    status,
                    path: new_path,
                    old_path: Some(old_path),
                });
                i += 3;
            } else {
                if i + 1 >= tokens.len() {
                    return Err(format!(
                        "truncated file status entry for commit {sha} at token {i}"
                    ));
                }
                let path = String::from_utf8_lossy(tokens[i + 1]).into_owned();
                changed_files.push(ChangedFile {
                    status,
                    path,
                    old_path: None,
                });
                i += 2;
            }
        }

        commits.push(CommitEntry {
            sha,
            author_name,
            author_email,
            author_date,
            committer_name,
            committer_email,
            committer_date,
            parents,
            raw_body,
            changed_files,
        });
    }

    Ok(commits)
}

fn build_record(
    commit: &CommitEntry,
    ordinal: usize,
    source_kind: &str,
    collection_id: &str,
    repo_path: &str,
) -> AdapterRecord {
    let created_at = if !commit.author_date.trim().is_empty() {
        normalize_iso_date(&commit.author_date)
    } else {
        normalize_iso_date(&commit.committer_date)
    };
    let text = normalize_commit_text(&commit.raw_body);

    let author_email_norm = commit.author_email.trim().to_ascii_lowercase();
    let author_key = if !author_email_norm.is_empty() {
        author_email_norm.as_str()
    } else {
        commit.author_name.trim()
    };
    let actor_hash = short_id_24(&["author", author_key, commit.author_name.trim()]);
    let actor = AdapterActor {
        external_id: format!("{source_kind}:author:{actor_hash}"),
        actor_type: "human",
        name: commit.author_name.clone(),
        metadata: ActorMetadata {
            email: commit.author_email.clone(),
        },
    };

    let changed_files_json: Vec<ChangedFileJson> = commit
        .changed_files
        .iter()
        .map(|f| ChangedFileJson {
            status: f.status.clone(),
            path: f.path.clone(),
            old_path: f.old_path.clone(),
        })
        .collect();

    let mut artifacts = Vec::with_capacity(1 + commit.changed_files.len());
    artifacts.push(AdapterArtifact {
        external_id: short_id_24(&["repo", repo_path, &commit.sha]),
        kind: "repo",
        path: repo_path.to_string(),
        url: String::new(),
        mime_type: String::new(),
        text: String::new(),
        hash: String::new(),
        metadata: ArtifactMetadata {
            commit: commit.sha.clone(),
            status: None,
            old_path: None,
        },
    });
    for f in &commit.changed_files {
        artifacts.push(AdapterArtifact {
            external_id: short_id_24(&[
                "file",
                repo_path,
                &commit.sha,
                &f.status,
                f.old_path.as_deref().unwrap_or(""),
                &f.path,
            ]),
            kind: "file",
            path: f.path.clone(),
            url: String::new(),
            mime_type: String::new(),
            text: String::new(),
            hash: String::new(),
            metadata: ArtifactMetadata {
                commit: commit.sha.clone(),
                status: Some(f.status.clone()),
                old_path: f.old_path.clone(),
            },
        });
    }

    // Deterministic length-prefixed canonical raw commit fingerprint for raw.hash.
    let mut raw_hasher = Sha256::new();
    update_len_prefixed(&mut raw_hasher, commit.sha.as_bytes());
    update_len_prefixed(&mut raw_hasher, commit.author_name.as_bytes());
    update_len_prefixed(&mut raw_hasher, commit.author_email.as_bytes());
    update_len_prefixed(&mut raw_hasher, created_at.as_bytes());
    update_len_prefixed(&mut raw_hasher, commit.committer_name.as_bytes());
    update_len_prefixed(&mut raw_hasher, commit.committer_email.as_bytes());
    let committer_date = normalize_iso_date(&commit.committer_date);
    update_len_prefixed(&mut raw_hasher, committer_date.as_bytes());
    raw_hasher.update((commit.parents.len() as u64).to_be_bytes());
    for parent in &commit.parents {
        update_len_prefixed(&mut raw_hasher, parent.as_bytes());
    }
    update_len_prefixed(&mut raw_hasher, text.as_bytes());
    raw_hasher.update((commit.changed_files.len() as u64).to_be_bytes());
    for f in &commit.changed_files {
        update_len_prefixed(&mut raw_hasher, f.status.as_bytes());
        update_len_prefixed(
            &mut raw_hasher,
            f.old_path.as_deref().unwrap_or("").as_bytes(),
        );
        update_len_prefixed(&mut raw_hasher, f.path.as_bytes());
    }
    let raw_hash = format!("sha256:{}", finalize_hex(raw_hasher));

    let mut tags = vec![source_kind.to_string()];
    if source_kind != DEFAULT_SOURCE_KIND {
        tags.push(DEFAULT_SOURCE_KIND.to_string());
    }

    AdapterRecord {
        schema: ADAPTER_SCHEMA_V1,
        source: AdapterSource {
            kind: source_kind.to_string(),
            name: source_kind.to_string(),
            version: String::new(),
        },
        collection: AdapterCollection {
            external_id: collection_id.to_string(),
            kind: "git_repository",
            name: collection_id.to_string(),
            metadata: CollectionMetadata {
                repo: repo_path.to_string(),
            },
        },
        item: AdapterItem {
            external_id: format!("{source_kind}:commit:{}", commit.sha),
            kind: "event",
            created_at,
            updated_at: String::new(),
            text,
            summary: None,
            tags,
            metadata: ItemMetadata {
                changed_files: changed_files_json,
                commit: commit.sha.clone(),
                repo: repo_path.to_string(),
            },
        },
        actor,
        artifacts,
        links: Vec::new(),
        relations: Vec::new(),
        raw: AdapterRaw {
            format: RAW_FORMAT,
            hash: raw_hash,
            path: repo_path.to_string(),
            ordinal,
        },
    }
}

fn write_records<W: Write>(
    writer: &mut W,
    commits: &[CommitEntry],
    source_kind: &str,
    collection_id: &str,
    repo_path: &str,
) -> Result<usize, String> {
    let mut total_files = 0usize;
    for (idx, commit) in commits.iter().enumerate() {
        total_files += commit.changed_files.len();
        let record = build_record(commit, idx + 1, source_kind, collection_id, repo_path);
        serde_json::to_writer(&mut *writer, &record)
            .map_err(|err| format!("failed to serialize record: {err}"))?;
        writer
            .write_all(b"\n")
            .map_err(|err| format!("failed to write newline: {err}"))?;
    }
    writer
        .flush()
        .map_err(|err| format!("failed to flush output: {err}"))?;
    Ok(total_files)
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn write_records_atomic(
    dest: &Path,
    commits: &[CommitEntry],
    source_kind: &str,
    collection_id: &str,
    repo_path: &str,
) -> Result<usize, String> {
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to overwrite symlink output path: {}",
                dest.display()
            ));
        }
    }

    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::create_dir_all(p).map_err(|err| {
                format!("failed to create output directory {}: {err}", p.display())
            })?;
            p
        }
        _ => Path::new("."),
    };
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".brigade-evidence-gitlog.{pid}.{nanos}.{seq}.tmp");
    let tmp_path = parent.join(tmp_name);

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    let file = open_opts.open(&tmp_path).map_err(|err| {
        format!(
            "failed to create temp output file {}: {err}",
            tmp_path.display()
        )
    })?;

    let write_res = (|| -> Result<usize, String> {
        let mut handle = BufWriter::new(file);
        let total = write_records(&mut handle, commits, source_kind, collection_id, repo_path)?;
        let inner = handle
            .into_inner()
            .map_err(|err| format!("failed to flush temp output file: {err}"))?;
        inner
            .sync_all()
            .map_err(|err| format!("failed to sync temp output file: {err}"))?;
        Ok(total)
    })();

    let total = match write_res {
        Ok(n) => n,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to finalize output file {}: {err}",
            dest.display()
        ));
    }

    Ok(total)
}

fn run() -> Result<(), String> {
    let cli = parse_args(env::args().skip(1))?;
    if cli.help {
        println!("{}", usage());
        return Ok(());
    }

    let repo_abs = canonical_repo_path(&cli.repo)?;
    let repo_path = Path::new(&repo_abs);
    verify_git_repo(repo_path)?;

    let collection_id = cli
        .collection
        .unwrap_or_else(|| default_collection_id(&cli.source, &repo_abs));

    let commits = read_git_log(
        repo_path,
        cli.limit,
        cli.since.as_deref(),
        cli.rev.as_deref(),
    )?;

    let to_stdout = cli.out == "-";
    let total_files = if to_stdout {
        let stdout = io::stdout();
        let mut handle = BufWriter::new(stdout.lock());
        write_records(
            &mut handle,
            &commits,
            &cli.source,
            &collection_id,
            &repo_abs,
        )?
    } else {
        write_records_atomic(
            Path::new(&cli.out),
            &commits,
            &cli.source,
            &collection_id,
            &repo_abs,
        )?
    };

    if cli.as_json {
        let summary = EmitSummary {
            source: cli.source,
            collection: collection_id,
            path: repo_abs,
            records: commits.len(),
            files: total_files,
            warnings: Vec::new(),
        };
        let encoded = serde_json::to_string(&summary)
            .map_err(|err| format!("failed to serialize summary: {err}"))?;
        if to_stdout {
            eprintln!("{encoded}");
        } else {
            println!("{encoded}");
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("brigade-evidence-gitlog: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_windows_verbatim_prefix_handles_drive_and_unc() {
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\work\repo"),
            r"C:\work\repo"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\server\share\repo"),
            r"\\server\share\repo"
        );
        assert_eq!(
            strip_windows_verbatim_prefix("/opt/work/repo"),
            "/opt/work/repo"
        );
    }

    #[test]
    fn default_collection_id_uses_source_kind_prefix() {
        assert_eq!(
            default_collection_id("gitlog", "/tmp/my-repo"),
            "gitlog:my-repo"
        );
        assert_eq!(
            default_collection_id("custom", "/tmp/my-repo"),
            "custom:my-repo"
        );
    }

    #[test]
    fn normalize_iso_date_normalizes_z_suffix() {
        assert_eq!(
            normalize_iso_date("2026-01-02T00:00:00Z"),
            "2026-01-02T00:00:00+00:00"
        );
        assert_eq!(
            normalize_iso_date("2026-01-02T00:00:00+00:00"),
            "2026-01-02T00:00:00+00:00"
        );
    }

    #[test]
    fn raw_hash_avoids_delimiter_collision_between_text_and_changed_files() {
        let base_a = CommitEntry {
            sha: "a".repeat(40),
            author_name: "Test".into(),
            author_email: "test@example.com".into(),
            author_date: "2026-01-02T00:00:00Z".into(),
            committer_name: "Test".into(),
            committer_email: "test@example.com".into(),
            committer_date: "2026-01-02T00:00:00Z".into(),
            parents: vec![],
            raw_body: "foo\nM\tbar.txt".into(),
            changed_files: vec![],
        };
        let base_b = CommitEntry {
            raw_body: "foo".into(),
            changed_files: vec![ChangedFile {
                status: "M".into(),
                path: "bar.txt".into(),
                old_path: None,
            }],
            ..base_a.clone()
        };
        let rec_a = build_record(&base_a, 1, "gitlog", "gitlog:r", "/repo");
        let rec_b = build_record(&base_b, 1, "gitlog", "gitlog:r", "/repo");
        assert_ne!(rec_a.raw.hash, rec_b.raw.hash);
    }

    #[test]
    fn write_records_atomic_creates_missing_parent_dirs() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = env::temp_dir().join(format!(
            "brigade-evidence-gitlog-test-{}-{nanos}",
            std::process::id()
        ));
        let dest = root
            .join("nested")
            .join(".brigade")
            .join("evidence")
            .join("gitlog.jsonl");
        let commit = CommitEntry {
            sha: "b".repeat(40),
            author_name: "Test".into(),
            author_email: "test@example.com".into(),
            author_date: "2026-01-02T00:00:00Z".into(),
            committer_name: "Test".into(),
            committer_email: "test@example.com".into(),
            committer_date: "2026-01-02T00:00:00Z".into(),
            parents: vec![],
            raw_body: "init".into(),
            changed_files: vec![],
        };

        let res = write_records_atomic(&dest, &[commit], "gitlog", "gitlog:repo", "/repo");
        assert!(res.is_ok(), "write_records_atomic failed: {res:?}");
        assert!(dest.is_file());
        let content = fs::read_to_string(&dest).expect("read output jsonl");
        let parsed: serde_json::Value =
            serde_json::from_str(content.trim()).expect("valid jsonl record");
        assert_eq!(parsed["source"]["kind"], "gitlog");
        assert_eq!(parsed["collection"]["external_id"], "gitlog:repo");

        let _ = fs::remove_dir_all(&root);
    }
}
