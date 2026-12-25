//! Bridge between rustic's backend traits and [`ObjectStore`].

use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use rustic_core::{
    BytesList, ErrorKind, FileType, Id, ProgressBars, ProgressType, ReadBackend, RusticError,
    RusticProgress, RusticResult, WriteBackend,
};

use crate::{
    Error, Result,
    progress::{Phase, Progress, ProgressUpdate},
    store::{FileKind, ObjectName, ObjectStore},
};

pub struct Adapter {
    store: Arc<dyn ObjectStore>,
    progress: Arc<dyn Progress>,
    /// First error of the store. rustic keeps only its text.
    error: Mutex<Option<Error>>,
}

fn kind(tpe: FileType) -> FileKind {
    match tpe {
        FileType::Config => FileKind::Config,
        FileType::Key => FileKind::Key,
        FileType::Snapshot => FileKind::Snapshot,
        FileType::Index => FileKind::Index,
        FileType::Pack => FileKind::Pack,
    }
}

fn name(tpe: FileType, id: &Id) -> ObjectName {
    let id = match tpe {
        // There is one config file, whatever id rustic passes.
        FileType::Config => [0; 32],
        _ => super::engine_id(id).0,
    };
    ObjectName { kind: kind(tpe), id }
}

impl Adapter {
    pub fn new(store: Arc<dyn ObjectStore>, progress: Arc<dyn Progress>) -> Self {
        Self { store, progress, error: Mutex::new(None) }
    }

    pub fn take_error(&self) -> Option<Error> {
        self.error.lock().unwrap_or_else(PoisonError::into_inner).take()
    }

    fn run<T>(&self, f: impl FnOnce(&dyn ObjectStore) -> Result<T>) -> RusticResult<T> {
        let result =
            if self.progress.is_cancelled() { Err(Error::Cancelled) } else { f(&*self.store) };
        result.map_err(|e| {
            let text = e.to_string();
            self.error.lock().unwrap_or_else(PoisonError::into_inner).get_or_insert(e);
            RusticError::new(ErrorKind::Backend, "object store: {error}")
                .attach_context("error", text)
        })
    }
}

impl ReadBackend for Adapter {
    fn location(&self) -> String {
        "graviton".into()
    }

    fn list_with_size(&self, tpe: FileType) -> RusticResult<Vec<(Id, u32)>> {
        self.run(|s| {
            s.list(kind(tpe))?
                .into_iter()
                .map(|(name, size)| {
                    let size = u32::try_from(size)
                        .map_err(|_| Error::Engine("repository file over 4 GiB".into()))?;
                    let id = hex::encode(name.id)
                        .parse()
                        .map_err(|_| Error::Engine("invalid repository file id".into()))?;
                    Ok((id, size))
                })
                .collect()
        })
    }

    fn read_full(&self, tpe: FileType, id: &Id) -> RusticResult<Bytes> {
        self.run(|s| s.get(&name(tpe, id)))
    }

    fn read_partial(
        &self,
        tpe: FileType,
        id: &Id,
        _cacheable: bool,
        offset: u32,
        length: u32,
    ) -> RusticResult<Bytes> {
        self.run(|s| s.get_range(&name(tpe, id), offset.into(), length.into()))
    }

    fn warmup_path(&self, tpe: FileType, id: &Id) -> String {
        format!("{tpe}/{}", id.to_hex().as_str())
    }
}

impl WriteBackend for Adapter {
    fn write_bytes(
        &self,
        tpe: FileType,
        id: &Id,
        _cacheable: bool,
        content: BytesList,
    ) -> RusticResult<()> {
        let mut bytes = Vec::with_capacity(content.size() as usize);
        for part in content.slice() {
            bytes.extend_from_slice(part);
        }
        self.run(|s| s.put(&name(tpe, id), bytes.into()))
    }

    fn remove(&self, tpe: FileType, id: &Id, _cacheable: bool) -> RusticResult<()> {
        self.run(|s| s.tombstone(&name(tpe, id)))
    }
}

/// Turns rustic's byte counters into [`ProgressUpdate`]s. Spinners and item
/// counters of intermediate steps are dropped.
#[derive(Clone)]
pub struct ProgressAdapter {
    pub phase: Phase,
    pub target: Arc<dyn Progress>,
}

impl std::fmt::Debug for ProgressAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ProgressAdapter({:?})", self.phase)
    }
}

impl ProgressBars for ProgressAdapter {
    fn progress(&self, progress_type: ProgressType, _prefix: &str) -> rustic_core::Progress {
        match progress_type {
            ProgressType::Bytes => rustic_core::Progress::new(ByteCounter {
                adapter: self.clone(),
                state: Mutex::default(),
            }),
            _ => rustic_core::Progress::hidden(),
        }
    }
}

#[derive(Debug)]
struct ByteCounter {
    adapter: ProgressAdapter,
    /// Bytes done and total.
    state: Mutex<(u64, Option<u64>)>,
}

impl ByteCounter {
    fn change(&self, f: impl FnOnce(&mut (u64, Option<u64>))) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut state);
        let (done, total) = *state;
        self.adapter.target.update(ProgressUpdate { phase: self.adapter.phase, done, total });
    }
}

impl RusticProgress for ByteCounter {
    fn is_hidden(&self) -> bool {
        false
    }

    fn set_length(&self, len: u64) {
        self.change(|s| s.1 = Some(len));
    }

    fn set_title(&self, _title: &str) {}

    fn inc(&self, inc: u64) {
        self.change(|s| s.0 += inc);
    }

    fn finish(&self) {}
}
