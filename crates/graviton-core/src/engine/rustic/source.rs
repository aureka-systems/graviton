//! Feeds a [`SourceTree`] into rustic's archiver.

use std::{collections::HashSet, ffi::OsStr, io::Read, path::PathBuf, sync::Arc};

use rustic_core::{
    ErrorKind, ReadSource, ReadSourceEntry, ReadSourceOpen, RusticError, RusticResult,
    jiff::Timestamp,
    repofile::{Metadata, Node, NodeType},
};

use crate::{
    Error, Result,
    source::{SourceFile, SourceTree},
};

pub struct TreeSource {
    tree: Arc<dyn SourceTree>,
    root: String,
    /// In the order rustic needs: every directory directly before its content.
    files: Arc<Vec<SourceFile>>,
}

fn valid_component(c: &str) -> bool {
    !matches!(c, "" | "." | "..") && !c.contains(['\\', '\0'])
}

impl TreeSource {
    pub fn new(tree: Arc<dyn SourceTree>) -> Result<Self> {
        let root = tree.name();
        if !valid_component(&root) || root.contains('/') {
            return Err(Error::InvalidInput(format!("invalid source name {root:?}")));
        }
        let mut files = tree.files()?;
        for f in &files {
            if !f.path.split('/').all(valid_component) {
                return Err(Error::InvalidInput(format!("invalid source path {:?}", f.path)));
            }
        }
        files.sort_by(|a, b| a.path.split('/').cmp(b.path.split('/')));
        for pair in files.windows(2) {
            let (a, b) = (&pair[0].path, &pair[1].path);
            if a == b || b.strip_prefix(a.as_str()).is_some_and(|r| r.starts_with('/')) {
                return Err(Error::InvalidInput(format!("source path {a:?} is used twice")));
            }
        }
        Ok(Self { tree, root, files: Arc::new(files) })
    }

    pub fn root(&self) -> PathBuf {
        PathBuf::from(&self.root)
    }
}

pub struct Open {
    tree: Arc<dyn SourceTree>,
    path: String,
}

impl ReadSourceOpen for Open {
    type Reader = Box<dyn Read + Send>;

    fn open(self) -> RusticResult<Self::Reader> {
        self.tree.open(&self.path).map_err(|e| {
            RusticError::with_source(ErrorKind::InputOutput, "cannot open `{path}`", e)
                .attach_context("path", self.path)
        })
    }
}

type Item = RusticResult<ReadSourceEntry<Open>>;

fn node(name: &str, kind: NodeType, size: u64, modified_ms: Option<i64>) -> Node {
    let meta = Metadata {
        mode: Some(if kind == NodeType::Dir { 0o40_755 } else { 0o100_644 }),
        mtime: modified_ms.and_then(|ms| Timestamp::from_millisecond(ms).ok()),
        size,
        ..Default::default()
    };
    Node::new_node(OsStr::new(name), kind, meta)
}

impl ReadSource for TreeSource {
    type Open = Open;
    type Iter = std::vec::IntoIter<Item>;

    fn size(&self) -> RusticResult<Option<u64>> {
        Ok(Some(self.files.iter().map(|f| f.size).sum()))
    }

    fn entries(&self) -> Self::Iter {
        let dir = |path: PathBuf, name: &str| {
            Ok(ReadSourceEntry { path, node: node(name, NodeType::Dir, 0, None), open: None })
        };
        let mut out: Vec<Item> = vec![dir(self.root(), &self.root)];
        let mut seen: HashSet<PathBuf> = HashSet::new();
        for file in self.files.iter() {
            let mut path = self.root();
            let mut components = file.path.split('/').peekable();
            while let Some(name) = components.next() {
                path.push(name);
                if components.peek().is_some() {
                    if seen.insert(path.clone()) {
                        out.push(dir(path.clone(), name));
                    }
                } else {
                    out.push(Ok(ReadSourceEntry {
                        path: path.clone(),
                        node: node(name, NodeType::File, file.size, Some(file.modified_ms)),
                        open: Some(Open { tree: self.tree.clone(), path: file.path.clone() }),
                    }));
                }
            }
        }
        out.into_iter()
    }
}
