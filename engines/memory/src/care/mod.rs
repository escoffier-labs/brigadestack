//! Memory M3: `brigade memory care` (`init`, `scan`, `status`, `doctor`, `backfill`,
//! `plan-fixes`, `closeout`, `tend`), `brigade memory compact`, and `brigade memory anchor`.

pub mod anchor;
pub mod backfill;
pub mod closeout;
pub mod compact;
pub mod dates;
pub mod frontmatter;
pub mod init;
pub mod plan_fixes;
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
