//! A rustic `ReadSource` over file descriptors handed in by the platform.
//!
//! Android folder access (Storage Access Framework, MediaStore) gives content
//! URIs, not paths. Kotlin lists the entries and opens each one on demand;
//! Rust only sees names, sizes, times and a file descriptor.

use std::{ffi::OsStr, fs::File, os::fd::FromRawFd, path::PathBuf, sync::Arc};

use rustic_core::{
    ErrorKind, ReadSource, ReadSourceEntry, ReadSourceOpen, RusticError, RusticResult,
    jiff::Timestamp,
    repofile::{Metadata, Node, NodeType},
};

#[derive(Clone, Debug, uniffi::Record)]
pub struct SourceFile {
    /// Path relative to the picked folder, `/` separated.
    pub path: String,
    pub size: u64,
    pub modified_ms: i64,
}

/// Implemented in Kotlin on top of `ContentResolver`.
#[uniffi::export(with_foreign)]
pub trait FileProvider: Send + Sync {
    fn files(&self) -> Vec<SourceFile>;
    /// Returns a detached file descriptor (Rust closes it) or -1.
    fn open(&self, path: String) -> i32;
}

pub struct ProviderSource {
    provider: Arc<dyn FileProvider>,
    files: Vec<SourceFile>,
    root: PathBuf,
}

impl ProviderSource {
    pub fn new(provider: Arc<dyn FileProvider>) -> Self {
        let mut files = provider.files();
        // rustic expects the order of a depth-first directory walk
        files.sort_by(|a, b| a.path.split('/').cmp(b.path.split('/')));
        Self { provider, files, root: "/library".into() }
    }
}

pub struct ProviderOpen(Arc<dyn FileProvider>, String);

impl ReadSourceOpen for ProviderOpen {
    type Reader = File;
    fn open(self) -> RusticResult<File> {
        let fd = self.0.open(self.1);
        if fd < 0 {
            return Err(RusticError::new(ErrorKind::InputOutput, "provider could not open the file"));
        }
        // SAFETY: the provider contract hands over ownership of a fresh descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

fn node(path: &std::path::Path, tpe: NodeType, size: u64, ms: i64) -> Node {
    let meta = Metadata {
        mode: Some(if tpe == NodeType::Dir { 0o40755 } else { 0o100644 }),
        mtime: Timestamp::from_millisecond(ms).ok(),
        size,
        ..Default::default()
    };
    Node::new_node(path.file_name().unwrap_or(OsStr::new("")), tpe, meta)
}

impl ReadSource for ProviderSource {
    type Open = ProviderOpen;
    type Iter = std::vec::IntoIter<RusticResult<ReadSourceEntry<ProviderOpen>>>;

    fn size(&self) -> RusticResult<Option<u64>> {
        Ok(Some(self.files.iter().map(|f| f.size).sum()))
    }

    fn entries(&self) -> Self::Iter {
        let dir = |p: &PathBuf| ReadSourceEntry { node: node(p, NodeType::Dir, 0, 0), path: p.clone(), open: None };
        let mut out = vec![Ok(dir(&self.root))];
        let mut seen = std::collections::BTreeSet::from([self.root.clone()]);
        for f in &self.files {
            let path = self.root.join(&f.path);
            let mut parents: Vec<_> =
                path.ancestors().skip(1).take_while(|a| a.starts_with(&self.root)).map(PathBuf::from).collect();
            parents.reverse();
            for p in parents {
                if seen.insert(p.clone()) {
                    out.push(Ok(dir(&p)));
                }
            }
            out.push(Ok(ReadSourceEntry {
                node: node(&path, NodeType::File, f.size, f.modified_ms),
                path,
                open: Some(ProviderOpen(self.provider.clone(), f.path.clone())),
            }));
        }
        out.into_iter()
    }
}
