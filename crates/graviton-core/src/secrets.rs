//! Where device keys and library secrets are kept.
//!
//! The core only knows this trait. The Windows agent will use Credential
//! Manager, the Android app the Android Keystore (key-hierarchy.md section 10).

use std::{fs, io, path::PathBuf};

use zeroize::Zeroizing;

pub type SecretBytes = Zeroizing<Vec<u8>>;

/// Small named secrets, each at most a few hundred bytes. Names consist of
/// lowercase letters, digits, `-` and `.`.
pub trait SecretStore: Send + Sync {
    fn get(&self, name: &str) -> io::Result<Option<SecretBytes>>;
    fn set(&self, name: &str, value: &[u8]) -> io::Result<()>;
    fn delete(&self, name: &str) -> io::Result<()>;
}

/// Secrets as plain files in a directory, readable only by the user (on Unix).
///
/// For development, tests and headless machines. The files are **not
/// encrypted**; desktop and mobile frontends must use the system keystore.
#[derive(Debug, Clone)]
pub struct FileSecretStore {
    dir: PathBuf,
}

impl FileSecretStore {
    pub fn new(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self { dir })
    }

    fn path(&self, name: &str) -> io::Result<PathBuf> {
        let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.';
        if name.is_empty() || name.starts_with('.') || !name.bytes().all(ok) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid secret name"));
        }
        Ok(self.dir.join(name))
    }
}

impl SecretStore for FileSecretStore {
    fn get(&self, name: &str) -> io::Result<Option<SecretBytes>> {
        match fs::read(self.path(name)?) {
            Ok(v) => Ok(Some(Zeroizing::new(v))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn set(&self, name: &str, value: &[u8]) -> io::Result<()> {
        use std::io::Write;
        let path = self.path(name)?;
        let tmp = self.dir.join(format!(".{name}.tmp"));
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp)?;
        f.write_all(value)?;
        f.sync_all()?;
        drop(f);
        fs::rename(tmp, path)
    }

    fn delete(&self, name: &str) -> io::Result<()> {
        match fs::remove_file(self.path(name)?) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_store_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let s = FileSecretStore::new(dir.path().join("keys")).unwrap();
        assert!(s.get("a").unwrap().is_none());
        s.set("a", b"one").unwrap();
        s.set("a", b"two").unwrap();
        assert_eq!(&**s.get("a").unwrap().unwrap(), b"two");
        s.delete("a").unwrap();
        s.delete("a").unwrap();
        assert!(s.get("a").unwrap().is_none());
        assert!(s.get("../a").is_err());
    }
}
