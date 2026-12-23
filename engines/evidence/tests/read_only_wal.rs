use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use brigade_evidence::archive::open_readonly;
use rusqlite::Connection;
use tempfile::TempDir;

fn fixture_db() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("archive_v5.db")
}

fn sidecar(db: &Path, suffix: &str) -> PathBuf {
    let mut name = db.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn copy_wal_fixture(tmp: &TempDir) -> PathBuf {
    let db = tmp.path().join("evidence.db");
    fs::copy(fixture_db(), &db).expect("copy fixture db");
    {
        let conn = Connection::open(&db).expect("open fixture read-write");
        let mode: String = conn
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
            .expect("enable WAL");
        assert_eq!(mode.to_ascii_lowercase(), "wal");
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .expect("checkpoint fixture");
    }
    let wal = sidecar(&db, "-wal");
    let shm = sidecar(&db, "-shm");
    let _ = fs::remove_file(&wal);
    let _ = fs::remove_file(&shm);
    assert!(!wal.exists());
    assert!(!shm.exists());
    db
}

fn mtime(path: &Path) -> SystemTime {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .expect("read mtime")
}

#[test]
fn opens_wal_archive_readonly_in_writable_directory() {
    let tmp = TempDir::new().unwrap();
    let db = copy_wal_fixture(&tmp);
    let bytes_before = fs::read(&db).unwrap();
    let mtime_before = mtime(&db);
    let wal = sidecar(&db, "-wal");
    let shm = sidecar(&db, "-shm");

    {
        let conn = open_readonly(&db).expect("read-only WAL open in writable dir");
        let items: i64 = conn
            .query_row("select count(*) from items", [], |row| row.get(0))
            .unwrap();
        assert_eq!(items, 6);
    }

    assert_eq!(
        fs::read(&db).unwrap(),
        bytes_before,
        "db bytes must not change"
    );
    assert_eq!(mtime(&db), mtime_before, "db mtime must not change");
    // SQLite's read-only WAL open creates/maps coordination sidecars when the
    // directory is writable. Pin that behavior so the documentation stays true.
    assert!(wal.exists(), "expected SQLite to create -wal sidecar");
    assert!(shm.exists(), "expected SQLite to create -shm sidecar");
}

#[cfg(unix)]
mod unix_permissions {
    use super::*;
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;

    struct ReadOnlyTree {
        dir: PathBuf,
        files: Vec<PathBuf>,
    }

    impl ReadOnlyTree {
        fn new(dir: &Path, files: &[PathBuf]) -> Self {
            for file in files {
                fs::set_permissions(file, Permissions::from_mode(0o444)).unwrap();
            }
            fs::set_permissions(dir, Permissions::from_mode(0o555)).unwrap();
            Self {
                dir: dir.to_path_buf(),
                files: files.to_vec(),
            }
        }
    }

    impl Drop for ReadOnlyTree {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.dir, Permissions::from_mode(0o755));
            for file in &self.files {
                let _ = fs::set_permissions(file, Permissions::from_mode(0o644));
            }
        }
    }

    fn running_without_permission_enforcement(db: &Path) -> bool {
        fs::OpenOptions::new().write(true).open(db).is_ok()
    }

    #[test]
    fn wal_archive_without_sidecars_in_readonly_directory_fails_closed() {
        let tmp = TempDir::new().unwrap();
        let db = copy_wal_fixture(&tmp);
        let wal = sidecar(&db, "-wal");
        let shm = sidecar(&db, "-shm");
        let _guard = ReadOnlyTree::new(tmp.path(), std::slice::from_ref(&db));
        if running_without_permission_enforcement(&db) {
            return;
        }
        let bytes_before = fs::read(&db).unwrap();

        let err = open_readonly(&db).expect_err("WAL archive without sidecars must fail closed");
        assert!(
            matches!(err, brigade_evidence::EvidenceError::Archive(_)),
            "err={err}"
        );
        assert_eq!(fs::read(&db).unwrap(), bytes_before);
        assert!(!wal.exists());
        assert!(!shm.exists());
    }

    #[test]
    fn wal_archive_with_existing_sidecars_opens_in_readonly_directory() {
        let tmp = TempDir::new().unwrap();
        let db = copy_wal_fixture(&tmp);
        let wal = sidecar(&db, "-wal");
        let shm = sidecar(&db, "-shm");

        // First open in a writable directory materializes SQLite's sidecars.
        {
            let conn = open_readonly(&db).expect("warm WAL sidecars");
            let items: i64 = conn
                .query_row("select count(*) from items", [], |row| row.get(0))
                .unwrap();
            assert_eq!(items, 6);
        }
        assert!(wal.exists());
        assert!(shm.exists());
        let bytes_before = fs::read(&db).unwrap();
        let _guard = ReadOnlyTree::new(tmp.path(), &[db.clone(), wal, shm]);
        if running_without_permission_enforcement(&db) {
            return;
        }

        {
            let conn = open_readonly(&db).expect("read-only WAL open with existing sidecars");
            let items: i64 = conn
                .query_row("select count(*) from items", [], |row| row.get(0))
                .unwrap();
            assert_eq!(items, 6);
        }
        assert_eq!(fs::read(&db).unwrap(), bytes_before);
    }
}
