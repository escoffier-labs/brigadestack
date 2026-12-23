use std::env;
use std::path::{Path, PathBuf};

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathSource {
    Canonical,
    Legacy,
    New,
}

impl PathSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Canonical => "canonical",
            Self::Legacy => "legacy",
            Self::New => "new",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Paths {
    pub config_path: String,
    pub data_dir: String,
    pub db_path: String,
    pub cache_dir: String,
    #[serde(skip)]
    pub source: PathSource,
    #[serde(skip)]
    pub legacy_present: bool,
}

struct EvidenceLayout {
    leaf: &'static [&'static str],
    db_name: &'static str,
}

impl EvidenceLayout {
    fn dir(&self, root: &Path) -> PathBuf {
        let mut p = root.to_path_buf();
        for part in self.leaf {
            p.push(part);
        }
        p
    }
}

const CANONICAL_LAYOUT: EvidenceLayout = EvidenceLayout {
    leaf: &["brigade", "evidence"],
    db_name: "evidence.db",
};

const LEGACY_LAYOUT: EvidenceLayout = EvidenceLayout {
    leaf: &["miseledger"],
    db_name: "miseledger.db",
};

fn is_dir(path: &Path) -> bool {
    path.metadata().map(|m| m.is_dir()).unwrap_or(false)
}

fn non_empty_env(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.is_empty())
}

/// Applies the shared resolution rule from `engines/evidence-ledger/internal/app/paths.go`:
/// canonical layout wins when its data or config dir exists; otherwise legacy `miseledger`
/// is used in place when its data or config dir exists; otherwise canonical is returned as `New`.
pub fn resolve_paths() -> Paths {
    #[cfg(windows)]
    let home = non_empty_env("HOME")
        .or_else(|| non_empty_env("USERPROFILE"))
        .unwrap_or_default();
    #[cfg(not(windows))]
    let home = non_empty_env("HOME").unwrap_or_default();

    resolve_paths_with(
        &home,
        non_empty_env("XDG_CONFIG_HOME").as_deref(),
        non_empty_env("XDG_DATA_HOME").as_deref(),
        non_empty_env("XDG_CACHE_HOME").as_deref(),
    )
}

pub fn resolve_paths_with(
    home: &str,
    xdg_config_home: Option<&str>,
    xdg_data_home: Option<&str>,
    xdg_cache_home: Option<&str>,
) -> Paths {
    let home_path = Path::new(home);
    let config_home = match xdg_config_home.filter(|s| !s.is_empty()) {
        Some(v) => PathBuf::from(v),
        None => home_path.join(".config"),
    };
    let data_home = match xdg_data_home.filter(|s| !s.is_empty()) {
        Some(v) => PathBuf::from(v),
        None => home_path.join(".local").join("share"),
    };
    let cache_home = match xdg_cache_home.filter(|s| !s.is_empty()) {
        Some(v) => PathBuf::from(v),
        None => home_path.join(".cache"),
    };

    let layout_exists = |layout: &EvidenceLayout| -> bool {
        is_dir(&layout.dir(&data_home)) || is_dir(&layout.dir(&config_home))
    };

    let legacy_present = layout_exists(&LEGACY_LAYOUT);
    let (layout, source) = if layout_exists(&CANONICAL_LAYOUT) {
        (&CANONICAL_LAYOUT, PathSource::Canonical)
    } else if legacy_present {
        (&LEGACY_LAYOUT, PathSource::Legacy)
    } else {
        (&CANONICAL_LAYOUT, PathSource::New)
    };

    let data_dir = layout.dir(&data_home);
    let config_path = layout.dir(&config_home).join("config.toml");
    let db_path = data_dir.join(layout.db_name);
    let cache_dir = layout.dir(&cache_home);

    Paths {
        config_path: config_path.to_string_lossy().into_owned(),
        data_dir: data_dir.to_string_lossy().into_owned(),
        db_path: db_path.to_string_lossy().into_owned(),
        cache_dir: cache_dir.to_string_lossy().into_owned(),
        source,
        legacy_present,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn defaults_to_new_canonical_layout() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().to_str().unwrap();
        let paths = resolve_paths_with(home, None, None, None);
        assert_eq!(paths.source, PathSource::New);
        assert!(!paths.legacy_present);
        assert!(
            paths.db_path.ends_with("brigade/evidence/evidence.db")
                || paths.db_path.ends_with("brigade\\evidence\\evidence.db")
        );
    }

    #[test]
    fn falls_back_to_legacy_miseledger_when_present() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().to_str().unwrap();
        fs::create_dir_all(tmp.path().join(".local/share/miseledger")).unwrap();

        let paths = resolve_paths_with(home, None, None, None);
        assert_eq!(paths.source, PathSource::Legacy);
        assert!(paths.legacy_present);
        assert!(
            paths.db_path.ends_with("miseledger/miseledger.db")
                || paths.db_path.ends_with("miseledger\\miseledger.db")
        );
    }

    #[test]
    fn canonical_wins_over_legacy_when_both_exist() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().to_str().unwrap();
        fs::create_dir_all(tmp.path().join(".local/share/miseledger")).unwrap();
        fs::create_dir_all(tmp.path().join(".config/brigade/evidence")).unwrap();

        let paths = resolve_paths_with(home, None, None, None);
        assert_eq!(paths.source, PathSource::Canonical);
        assert!(paths.legacy_present);
        assert!(
            paths.db_path.ends_with("brigade/evidence/evidence.db")
                || paths.db_path.ends_with("brigade\\evidence\\evidence.db")
        );
    }

    #[test]
    fn cache_dir_alone_does_not_decide_layout() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().to_str().unwrap();
        fs::create_dir_all(tmp.path().join(".cache/miseledger")).unwrap();

        let paths = resolve_paths_with(home, None, None, None);
        assert_eq!(paths.source, PathSource::New);
        assert!(!paths.legacy_present);
    }

    #[test]
    fn xdg_overrides_take_precedence() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let xdg_data = tmp.path().join("data");
        let xdg_config = tmp.path().join("cfg");
        let xdg_cache = tmp.path().join("cache");
        fs::create_dir_all(xdg_data.join("miseledger")).unwrap();

        let paths = resolve_paths_with(
            home.to_str().unwrap(),
            Some(xdg_config.to_str().unwrap()),
            Some(xdg_data.to_str().unwrap()),
            Some(xdg_cache.to_str().unwrap()),
        );
        assert_eq!(paths.source, PathSource::Legacy);
        assert_eq!(
            PathBuf::from(&paths.db_path),
            xdg_data.join("miseledger").join("miseledger.db")
        );
        assert_eq!(
            PathBuf::from(&paths.config_path),
            xdg_config.join("miseledger").join("config.toml")
        );
        assert_eq!(
            PathBuf::from(&paths.cache_dir),
            xdg_cache.join("miseledger")
        );
    }
}
