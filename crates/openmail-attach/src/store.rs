//! Private blob storage. Keys are server-generated random hex, never derived from content or
//! caller input, so there is no cross-user dedup oracle and no path to traverse.
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use openmail_core::{Error, ErrorCode, Result};

/// Storage backend boundary. Only the local filesystem is implemented; an S3/R2 backend would
/// implement this trait (see `docs/attachments/STORAGE.md`).
pub trait BlobStore: Send + Sync + std::fmt::Debug + 'static {
    /// Stores `bytes` under a fresh random locator.
    fn put(&self, bytes: &[u8]) -> Result<String>;
    /// Reads a blob, refusing anything larger than `max_bytes`.
    fn get(&self, locator: &str, max_bytes: usize) -> Result<Vec<u8>>;
    /// Removes a blob; missing is success.
    fn delete(&self, locator: &str) -> Result<()>;
    /// Cheap writability probe for health checks.
    fn health(&self) -> Result<()>;
    /// Every stored blob with its last-modified unix time (orphan sweeping).
    fn list(&self) -> Result<Vec<(String, i64)>>;
}

fn io(e: impl std::fmt::Display) -> Error {
    Error::new(
        ErrorCode::Internal,
        format!("attachment storage error: {e}"),
    )
}

#[derive(Debug)]
pub struct LocalStore {
    root: PathBuf,
}

/// `ab/cdef…` where every character is lowercase hex: 2-char shard, then 32 random hex chars.
const KEY_RANDOM_BYTES: usize = 16;

fn random_hex(n: usize) -> Result<String> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).map_err(|_| io("OS random source unavailable"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

impl LocalStore {
    pub fn open(root: &Path) -> Result<Self> {
        fs::create_dir_all(root).map_err(io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root, fs::Permissions::from_mode(0o700)).map_err(io)?;
        }
        let root = root.canonicalize().map_err(io)?;
        Ok(Self { root })
    }

    /// Validates a locator and maps it under `root`. Only `xx/<32 hex>` is accepted.
    fn path_for(&self, locator: &str) -> Result<PathBuf> {
        let ok = locator.len() == 2 + 1 + KEY_RANDOM_BYTES * 2
            && locator.as_bytes()[2] == b'/'
            && locator
                .bytes()
                .enumerate()
                .all(|(i, b)| i == 2 || b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !ok {
            return Err(io("malformed storage locator"));
        }
        Ok(self.root.join(&locator[..2]).join(&locator[3..]))
    }
}

impl BlobStore for LocalStore {
    fn put(&self, bytes: &[u8]) -> Result<String> {
        let key = random_hex(KEY_RANDOM_BYTES)?;
        // Two-char shard directory, then the full random key.
        let locator = format!("{}/{key}", &key[..2]);
        let path = self.path_for(&locator)?;
        let dir = path.parent().ok_or_else(|| io("no parent"))?;
        fs::create_dir_all(dir).map_err(io)?;
        let tmp = dir.join(format!(".tmp-{}", random_hex(8)?));
        let write = || -> std::io::Result<()> {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            fs::rename(&tmp, &path)
        };
        if let Err(e) = write() {
            let _ = fs::remove_file(&tmp);
            return Err(io(e));
        }
        Ok(locator)
    }

    fn get(&self, locator: &str, max_bytes: usize) -> Result<Vec<u8>> {
        let path = self.path_for(locator)?;
        let meta = fs::metadata(&path).map_err(io)?;
        if meta.len() > max_bytes as u64 {
            return Err(Error::new(
                ErrorCode::AttachmentTooLarge,
                "stored attachment exceeds the read limit",
            ));
        }
        fs::read(&path).map_err(io)
    }

    fn delete(&self, locator: &str) -> Result<()> {
        match fs::remove_file(self.path_for(locator)?) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io(e)),
        }
    }

    fn list(&self) -> Result<Vec<(String, i64)>> {
        let mut out = Vec::new();
        for shard in fs::read_dir(&self.root).map_err(io)?.flatten() {
            let name = shard.file_name().to_string_lossy().into_owned();
            if name.len() != 2 || !shard.path().is_dir() {
                continue;
            }
            for blob in fs::read_dir(shard.path()).map_err(io)?.flatten() {
                let key = blob.file_name().to_string_lossy().into_owned();
                let locator = format!("{name}/{key}");
                if self.path_for(&locator).is_err() {
                    continue; // temp files and anything foreign are not ours to judge
                }
                let modified = blob
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
                out.push((locator, modified));
            }
        }
        Ok(out)
    }

    fn health(&self) -> Result<()> {
        let probe = self.root.join(format!(".health-{}", random_hex(6)?));
        fs::write(&probe, b"ok").map_err(io)?;
        fs::remove_file(&probe).map_err(io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_delete_and_private_mode() {
        let d = tempfile::tempdir().unwrap();
        let s = LocalStore::open(&d.path().join("blobs")).unwrap();
        let loc = s.put(b"hello").unwrap();
        assert_eq!(s.get(&loc, 100).unwrap(), b"hello");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(s.path_for(&loc).unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        s.delete(&loc).unwrap();
        s.delete(&loc).unwrap();
        assert!(s.get(&loc, 100).is_err());
        s.health().unwrap();
    }

    #[test]
    fn same_content_gets_distinct_keys() {
        let d = tempfile::tempdir().unwrap();
        let s = LocalStore::open(d.path()).unwrap();
        assert_ne!(s.put(b"x").unwrap(), s.put(b"x").unwrap());
    }

    #[test]
    fn traversal_and_garbage_locators_rejected() {
        let d = tempfile::tempdir().unwrap();
        let s = LocalStore::open(d.path()).unwrap();
        for bad in [
            "../../etc/passwd",
            "/etc/passwd",
            "ab/../cd",
            "",
            "zz/00000000000000000000000000000000",
            "ab/0000",
        ] {
            assert!(s.get(bad, 10).is_err(), "{bad}");
            assert!(s.delete(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn read_cap_enforced() {
        let d = tempfile::tempdir().unwrap();
        let s = LocalStore::open(d.path()).unwrap();
        let loc = s.put(&[0u8; 100]).unwrap();
        assert_eq!(
            s.get(&loc, 10).unwrap_err().code(),
            ErrorCode::AttachmentTooLarge
        );
    }
}
