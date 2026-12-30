//! Object store in a plain directory, in the layout of a restic repository.
//!
//! Used by tests and for the escape hatch (rule D7): stock restic can read it.

use std::{
    fs,
    io::{self, Read, Seek, SeekFrom, Write},
    path::PathBuf,
};

use bytes::Bytes;

use super::{FileKind, ObjectName, ObjectStore};
use crate::{Error, Result};

pub struct LocalDirStore {
    dir: PathBuf,
}

impl LocalDirStore {
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        for sub in ["data", "index", "keys", "locks", "snapshots"] {
            fs::create_dir_all(dir.join(sub))?;
        }
        Ok(Self { dir })
    }

    fn path(&self, name: &ObjectName) -> PathBuf {
        let id = hex::encode(name.id);
        match name.kind {
            FileKind::Config => self.dir.join("config"),
            FileKind::Key => self.dir.join("keys").join(id),
            FileKind::Snapshot => self.dir.join("snapshots").join(id),
            FileKind::Index => self.dir.join("index").join(id),
            FileKind::Pack => self.dir.join("data").join(&id[..2]).join(id),
        }
    }
}

fn read_error(name: &ObjectName, e: io::Error) -> Error {
    if e.kind() == io::ErrorKind::NotFound {
        Error::NotFound(format!("{name:?}"))
    } else {
        e.into()
    }
}

impl ObjectStore for LocalDirStore {
    fn put(&self, name: &ObjectName, bytes: Bytes) -> Result<()> {
        let path = self.path(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("tmp");
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        Ok(fs::rename(tmp, path)?)
    }

    fn get(&self, name: &ObjectName) -> Result<Bytes> {
        fs::read(self.path(name)).map(Bytes::from).map_err(|e| read_error(name, e))
    }

    fn get_range(&self, name: &ObjectName, offset: u64, len: u64) -> Result<Bytes> {
        let mut f = fs::File::open(self.path(name)).map_err(|e| read_error(name, e))?;
        f.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0; len as usize];
        f.read_exact(&mut buf)?;
        Ok(buf.into())
    }

    fn list(&self, kind: FileKind) -> Result<Vec<(ObjectName, u64)>> {
        let dirs = match kind {
            FileKind::Config => {
                return Ok(match fs::metadata(self.dir.join("config")) {
                    Ok(m) => vec![(ObjectName { kind, id: [0; 32] }, m.len())],
                    Err(_) => vec![],
                });
            }
            FileKind::Key => vec![self.dir.join("keys")],
            FileKind::Snapshot => vec![self.dir.join("snapshots")],
            FileKind::Index => vec![self.dir.join("index")],
            FileKind::Pack => fs::read_dir(self.dir.join("data"))?
                .map(|e| e.map(|e| e.path()))
                .collect::<io::Result<_>>()?,
        };
        let mut out = Vec::new();
        for dir in dirs {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let mut id = [0u8; 32];
                let name = entry.file_name();
                if hex::decode_to_slice(name.to_string_lossy().as_bytes(), &mut id).is_ok() {
                    out.push((ObjectName { kind, id }, entry.metadata()?.len()));
                }
            }
        }
        Ok(out)
    }

    fn tombstone(&self, name: &ObjectName) -> Result<()> {
        fs::remove_file(self.path(name)).map_err(|e| read_error(name, e))
    }
}
