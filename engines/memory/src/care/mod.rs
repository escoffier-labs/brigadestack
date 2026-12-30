//! Memory M3: `brigade memory care` (`init`, `scan`, `status`, `doctor`, `backfill`,
//! `plan-fixes`, `closeout`, `tend`), `brigade memory compact`, and `brigade memory anchor`.

pub mod anchor;
pub mod archive;
pub mod backfill;
pub mod closeout;
pub mod compact;
pub mod dates;
pub mod frontmatter;
pub mod import_issues;
pub mod init;
pub mod init_git;
pub mod journal;
pub mod plan_fixes;
pub mod rollback_preview;
pub mod runbooks;
pub mod scan;
pub mod status;
pub mod tend;

use std::path::{Component, Path, PathBuf};

pub(crate) fn dumps_pretty(value: &serde_json::Value) -> String {
    crate::pyjson::dumps(value, crate::pyjson::Style::Indent2)
}

pub(crate) fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Returns true if any component along `rel` under `root` is a symlink (or if `rel` attempts
/// traversal outside `root`). Checks only the relative segments beneath `root`, so symlinks in
/// `root`'s own host prefix (such as `/var` -> `/private/var`) are unaffected.
pub(crate) fn has_symlink_component(root: &Path, rel: &str) -> bool {
    let mut cur = root.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(seg) => {
                cur.push(seg);
                if crate::fsio::is_symlink(&cur) {
                    return true;
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return true,
        }
    }
    false
}
