//! Shards as plain files plus an SQLite index.
//!
//! `shards/<library>/<first two digits>/<object>-<index>` holds the shard file,
//! `….bao` next to it the inner tree hashes for proofs.

use std::{
    fs::{self, File},
    io::{self, BufReader},
    path::{Path, PathBuf},
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use graviton_proto::{
    LibraryId, ObjectId, PublicKey, TombstoneId,
    api::{LibraryUsage, PendingTombstone, RefInfo, ShardInfo},
    bao,
    header::{HEADER_LEN, ShardHeader},
    members::{MemberList, MemberListError},
    refs::{SignedRef, may_write},
    sign::Signed,
    tombstone::{Tombstone, tombstone_id},
    unix_now,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::{
    NodeConfig,
    error::{NodeError, Result},
};

const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE peers (key BLOB PRIMARY KEY, label TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE libraries (
    lib BLOB PRIMARY KEY, counter INTEGER NOT NULL, members BLOB NOT NULL
) WITHOUT ROWID;
-- Members of all libraries, for the question whether a caller is known at all.
CREATE TABLE members (lib BLOB NOT NULL, key BLOB NOT NULL, PRIMARY KEY (key, lib)) WITHOUT ROWID;
CREATE TABLE shards (
    lib BLOB NOT NULL, object BLOB NOT NULL, idx INTEGER NOT NULL,
    size INTEGER NOT NULL, root BLOB NOT NULL, stored_at INTEGER NOT NULL,
    PRIMARY KEY (lib, object, idx)
) WITHOUT ROWID;
CREATE TABLE refs (
    lib BLOB NOT NULL, name TEXT NOT NULL, counter INTEGER NOT NULL, signed BLOB NOT NULL,
    PRIMARY KEY (lib, name)
) WITHOUT ROWID;
-- state: 0 pending, 1 cancelled, 2 executed. Rows stay, so that a replayed
-- tombstone cannot undo a cancellation.
CREATE TABLE tombstones (
    id BLOB PRIMARY KEY, lib BLOB NOT NULL, object BLOB NOT NULL, idx INTEGER,
    received_at INTEGER NOT NULL, execute_at INTEGER NOT NULL,
    state INTEGER NOT NULL DEFAULT 0, signed BLOB NOT NULL
) WITHOUT ROWID;
CREATE INDEX tombstones_due ON tombstones (state, execute_at);
";

/// A device on the allow-list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub key: PublicKey,
    pub label: String,
}

pub struct Storage {
    dir: PathBuf,
    capacity: u64,
    quota: u64,
    grace: u64,
    db: Mutex<Connection>,
    temp_counter: AtomicU64,
}

/// A stored shard, ready for reading.
pub struct OpenShard {
    pub file: File,
    pub outboard: Vec<u8>,
    pub size: u64,
    pub root: bao::Root,
}

fn blob(row: &Row, i: usize) -> rusqlite::Result<[u8; 32]> {
    let v = row.get_ref(i)?;
    v.as_blob()
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| rusqlite::Error::InvalidColumnType(i, "32-byte blob".into(), v.data_type()))
}

fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

impl Storage {
    pub fn open(config: &NodeConfig) -> anyhow::Result<Self> {
        let dir = config.data_dir.clone();
        fs::create_dir_all(dir.join("shards"))?;
        // Leftovers of interrupted uploads.
        let temp = dir.join("incoming");
        if temp.exists() {
            fs::remove_dir_all(&temp)?;
        }
        fs::create_dir_all(&temp)?;

        let db = Connection::open(dir.join("index.db"))?;
        db.busy_timeout(std::time::Duration::from_secs(10))?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "FULL")?;
        let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        match version {
            0 => db.execute_batch(&format!(
                "BEGIN; {SCHEMA} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
            ))?,
            SCHEMA_VERSION => {}
            v => anyhow::bail!("index has version {v}, this node supports {SCHEMA_VERSION}"),
        }
        Ok(Self {
            dir,
            capacity: config.capacity,
            quota: config.quota_per_library,
            grace: config.grace.as_secs(),
            db: Mutex::new(db),
            temp_counter: AtomicU64::new(0),
        })
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn shard_path(&self, lib: &LibraryId, object: &ObjectId, index: u16) -> PathBuf {
        let object = object.to_string();
        let name = format!("{object}-{index}");
        self.dir.join("shards").join(lib.to_string()).join(&object[..2]).join(name)
    }

    // ---- callers

    pub fn allow(&self, key: &PublicKey, label: &str) -> Result<()> {
        self.db().execute(
            "INSERT OR REPLACE INTO peers (key, label) VALUES (?, ?)",
            params![key.0, label],
        )?;
        Ok(())
    }

    pub fn deny(&self, key: &PublicKey) -> Result<bool> {
        Ok(self.db().execute("DELETE FROM peers WHERE key = ?", params![key.0])? > 0)
    }

    pub fn peers(&self) -> Result<Vec<Peer>> {
        let db = self.db();
        let mut stmt = db.prepare("SELECT key, label FROM peers ORDER BY label, key")?;
        let rows =
            stmt.query_map([], |r| Ok(Peer { key: PublicKey(blob(r, 0)?), label: r.get(1)? }))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn is_peer(&self, key: &PublicKey) -> Result<bool> {
        let sql = "SELECT EXISTS (SELECT 1 FROM peers WHERE key = ?)";
        Ok(self.db().query_row(sql, params![key.0], |r| r.get(0))?)
    }

    /// On the allow-list or member of a library stored here.
    pub fn is_known(&self, key: &PublicKey) -> Result<bool> {
        let sql = "SELECT EXISTS (SELECT 1 FROM peers WHERE key = ?1)
                       OR EXISTS (SELECT 1 FROM members WHERE key = ?1)";
        Ok(self.db().query_row(sql, params![key.0], |r| r.get(0))?)
    }

    // ---- libraries

    pub fn members(&self, lib: &LibraryId) -> Result<Option<(Signed, MemberList)>> {
        let sql = "SELECT members FROM libraries WHERE lib = ?";
        let bytes: Option<Vec<u8>> =
            self.db().query_row(sql, params![lib.0], |r| r.get(0)).optional()?;
        let Some(bytes) = bytes else { return Ok(None) };
        let signed = Signed::from_bytes(&bytes)?;
        let list = MemberList::from_verified(&signed)?;
        Ok(Some((signed, list)))
    }

    /// Accept a new member list. The first list of a library has to come from a
    /// device on the allow-list, later ones are authorised by their signature.
    pub fn put_members(&self, caller: &PublicKey, lib: &LibraryId, signed: &Signed) -> Result<()> {
        let list = MemberList::verify(signed, *lib).map_err(|e| match e {
            MemberListError::Signature(s) => s.into(),
            _ => NodeError::Forbidden("member list is not valid for this library"),
        })?;
        match self.members(lib)? {
            None if !self.is_peer(caller)? => {
                return Err(NodeError::Forbidden("this device may not create libraries here"));
            }
            Some((old, _)) if old == *signed => return Ok(()),
            Some((_, old)) if old.counter >= list.counter => {
                return Err(NodeError::Conflict("a newer member list exists"));
            }
            _ => {}
        }
        let mut db = self.db();
        let tx = db.transaction()?;
        let changed = tx.execute(
            "INSERT INTO libraries (lib, counter, members) VALUES (?1, ?2, ?3)
             ON CONFLICT (lib) DO UPDATE SET counter = ?2, members = ?3 WHERE counter < ?2",
            params![lib.0, list.counter as i64, signed.to_bytes()],
        )?;
        if changed == 0 {
            return Err(NodeError::Conflict("a newer member list exists"));
        }
        tx.execute("DELETE FROM members WHERE lib = ?", params![lib.0])?;
        for key in list.members.iter().map(|m| m.key).chain([list.admin]) {
            tx.execute(
                "INSERT OR IGNORE INTO members (lib, key) VALUES (?, ?)",
                params![lib.0, key.0],
            )?;
        }
        Ok(tx.commit()?)
    }

    /// Usage of the libraries `caller` is a member of.
    pub fn usage(&self, caller: &PublicKey) -> Result<Vec<LibraryUsage>> {
        let db = self.db();
        let mut stmt = db.prepare(
            "SELECT m.lib, COALESCE(SUM(s.size), 0), COUNT(s.size)
             FROM members m LEFT JOIN shards s ON s.lib = m.lib
             WHERE m.key = ? GROUP BY m.lib",
        )?;
        let rows = stmt.query_map(params![caller.0], |r| {
            Ok(LibraryUsage {
                lib: LibraryId(blob(r, 0)?),
                used_bytes: r.get::<_, i64>(1)? as u64,
                shards: r.get::<_, i64>(2)? as u64,
                quota_bytes: self.quota,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn free_bytes(&self) -> Result<u64> {
        let used: i64 =
            self.db().query_row("SELECT COALESCE(SUM(size), 0) FROM shards", [], |r| r.get(0))?;
        Ok(self.capacity.saturating_sub(used as u64))
    }

    fn check_quota(&self, db: &Connection, lib: &LibraryId, size: u64) -> Result<()> {
        let (total, own): (i64, i64) = db.query_row(
            "SELECT COALESCE(SUM(size), 0), COALESCE(SUM(size) FILTER (WHERE lib = ?), 0)
             FROM shards",
            params![lib.0],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let fits = |used: i64, limit: u64| (used as u64).saturating_add(size) <= limit;
        if fits(total, self.capacity) && fits(own, self.quota) {
            Ok(())
        } else {
            Err(NodeError::Quota)
        }
    }

    // ---- shards

    pub fn shard(
        &self,
        lib: &LibraryId,
        object: &ObjectId,
        index: u16,
    ) -> Result<Option<ShardInfo>> {
        let sql = "SELECT size, root FROM shards WHERE lib = ? AND object = ? AND idx = ?";
        Ok(self
            .db()
            .query_row(sql, params![lib.0, object.0, index], |r| {
                Ok(ShardInfo {
                    object: *object,
                    index,
                    size: r.get::<_, i64>(0)? as u64,
                    root: blob(r, 1)?,
                })
            })
            .optional()?)
    }

    /// Path for an upload in progress.
    pub fn temp_path(&self) -> PathBuf {
        let n = self.temp_counter.fetch_add(1, Ordering::Relaxed);
        self.dir.join("incoming").join(n.to_string())
    }

    /// Refuse early what [`Self::commit_shard`] would refuse in the end.
    pub fn precheck(&self, lib: &LibraryId, size: u64) -> Result<()> {
        self.check_quota(&self.db(), lib, size)
    }

    /// Move a completely received upload into place.
    pub fn commit_shard(
        &self,
        temp: &Path,
        lib: &LibraryId,
        object: &ObjectId,
        index: u16,
        root: &bao::Root,
    ) -> Result<()> {
        let result = self.commit_shard_inner(temp, lib, object, index, root);
        let _ = remove_if_exists(temp);
        let _ = remove_if_exists(&temp.with_extension("bao"));
        result
    }

    fn commit_shard_inner(
        &self,
        temp: &Path,
        lib: &LibraryId,
        object: &ObjectId,
        index: u16,
        root: &bao::Root,
    ) -> Result<()> {
        // Read and write access: Windows only flushes writable handles.
        let mut file = fs::OpenOptions::new().read(true).write(true).open(temp)?;
        let size = file.metadata()?.len();
        let mut head = [0u8; HEADER_LEN];
        io::Read::read_exact(&mut file, &mut head)
            .map_err(|_| NodeError::Malformed("shard is shorter than its header".into()))?;
        let header = ShardHeader::decode(&head)?;
        if header.library != *lib || header.object != *object || header.index != index {
            return Err(NodeError::Malformed("shard header does not match the address".into()));
        }
        io::Seek::rewind(&mut file)?;
        let (actual, outboard) = bao::outboard(BufReader::with_capacity(1 << 20, &file), size)?;
        if actual != *root {
            return Err(NodeError::RootMismatch);
        }
        file.sync_all()?;
        drop(file);
        let temp_bao = temp.with_extension("bao");
        let mut bao_file = File::create(&temp_bao)?;
        io::Write::write_all(&mut bao_file, &outboard)?;
        bao_file.sync_all()?;
        drop(bao_file);

        // The lock is held until the index entry exists, so two uploads of the
        // same shard cannot interleave.
        let mut db = self.db();
        let tx = db.transaction()?;
        let existing: Option<[u8; 32]> = tx
            .query_row(
                "SELECT root FROM shards WHERE lib = ? AND object = ? AND idx = ?",
                params![lib.0, object.0, index],
                |r| blob(r, 0),
            )
            .optional()?;
        match existing {
            Some(r) if r == *root => return Ok(()),
            Some(_) => return Err(NodeError::Conflict("shard exists with other content")),
            None => {}
        }
        self.check_quota(&tx, lib, size)?;
        let path = self.shard_path(lib, object, index);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::rename(&temp_bao, path.with_extension("bao"))?;
        fs::rename(temp, &path)?;
        tx.execute(
            "INSERT INTO shards (lib, object, idx, size, root, stored_at)
             VALUES (?, ?, ?, ?, ?, ?)",
            params![lib.0, object.0, index, size as i64, root, unix_now() as i64],
        )?;
        Ok(tx.commit()?)
    }

    pub fn open_shard(&self, lib: &LibraryId, object: &ObjectId, index: u16) -> Result<OpenShard> {
        let info = self.shard(lib, object, index)?.ok_or(NodeError::NotFound("shard"))?;
        let path = self.shard_path(lib, object, index);
        let missing = |e: io::Error| {
            if e.kind() == io::ErrorKind::NotFound {
                // Listed but gone: the honest answer is that we lost it.
                log::error!("shard file {} is missing", path.display());
                NodeError::NotFound("shard")
            } else {
                e.into()
            }
        };
        Ok(OpenShard {
            file: File::open(&path).map_err(missing)?,
            outboard: fs::read(path.with_extension("bao")).map_err(missing)?,
            size: info.size,
            root: info.root,
        })
    }

    /// Shards in key order, starting after `after`.
    pub fn list_shards(
        &self,
        lib: &LibraryId,
        after: Option<(ObjectId, u16)>,
        limit: usize,
    ) -> Result<Vec<ShardInfo>> {
        let db = self.db();
        let mut stmt = db.prepare(
            "SELECT object, idx, size, root FROM shards
             WHERE lib = ?1 AND (object, idx) > (?2, ?3) ORDER BY object, idx LIMIT ?4",
        )?;
        let (object, index) = after.map_or((Vec::new(), -1), |(o, i)| (o.0.to_vec(), i64::from(i)));
        let rows = stmt.query_map(params![lib.0, object, index, limit as i64], |r| {
            Ok(ShardInfo {
                object: ObjectId(blob(r, 0)?),
                index: r.get(1)?,
                size: r.get::<_, i64>(2)? as u64,
                root: blob(r, 3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ---- refs

    pub fn refs(&self, lib: &LibraryId) -> Result<Vec<RefInfo>> {
        let db = self.db();
        let mut stmt = db.prepare("SELECT name, counter FROM refs WHERE lib = ? ORDER BY name")?;
        let rows = stmt.query_map(params![lib.0], |r| {
            Ok(RefInfo { name: r.get(0)?, counter: r.get::<_, i64>(1)? as u64 })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn get_ref(&self, lib: &LibraryId, name: &str) -> Result<Option<Signed>> {
        let sql = "SELECT signed FROM refs WHERE lib = ? AND name = ?";
        let bytes: Option<Vec<u8>> =
            self.db().query_row(sql, params![lib.0, name], |r| r.get(0)).optional()?;
        Ok(bytes.map(|b| Signed::from_bytes(&b)).transpose()?)
    }

    pub fn put_ref(
        &self,
        members: &MemberList,
        lib: &LibraryId,
        name: &str,
        signed: &Signed,
    ) -> Result<()> {
        let value: SignedRef = signed.verify()?;
        if value.lib != *lib || value.name != name {
            return Err(NodeError::Malformed("ref does not match the address".into()));
        }
        if !may_write(members, name, &value.signer) {
            return Err(NodeError::Forbidden("signer may not write this ref"));
        }
        let changed = self.db().execute(
            "INSERT INTO refs (lib, name, counter, signed) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (lib, name) DO UPDATE SET counter = ?3, signed = ?4 WHERE counter < ?3",
            params![lib.0, name, value.counter as i64, signed.to_bytes()],
        )?;
        if changed == 0 && self.get_ref(lib, name)?.as_ref() != Some(signed) {
            return Err(NodeError::Conflict("a newer version of the ref exists"));
        }
        Ok(())
    }

    // ---- tombstones

    pub fn put_tombstone(
        &self,
        members: &MemberList,
        tombstone: &Tombstone,
        signed: &Signed,
        now: u64,
    ) -> Result<()> {
        if !tombstone.allowed(members) {
            return Err(NodeError::Forbidden("signer may not remove this"));
        }
        let id = tombstone_id(signed);
        let execute_at = tombstone.not_before.max(now.saturating_add(self.grace));
        let db = self.db();
        db.execute(
            "INSERT OR IGNORE INTO tombstones
             (id, lib, object, idx, received_at, execute_at, signed)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![
                id.0,
                tombstone.lib.0,
                tombstone.object.0,
                tombstone.index,
                now as i64,
                i64::try_from(execute_at).unwrap_or(i64::MAX),
                signed.to_bytes()
            ],
        )?;
        let sql = "SELECT state FROM tombstones WHERE id = ?";
        match db.query_row(sql, params![id.0], |r| r.get(0))? {
            1i64 => Err(NodeError::Conflict("this tombstone was cancelled")),
            _ => Ok(()),
        }
    }

    pub fn pending_tombstones(&self, lib: &LibraryId) -> Result<Vec<PendingTombstone>> {
        let db = self.db();
        let mut stmt = db.prepare(
            "SELECT id, execute_at, signed FROM tombstones
             WHERE lib = ? AND state = 0 ORDER BY execute_at, id",
        )?;
        let rows = stmt.query_map(params![lib.0], |r| {
            Ok((blob(r, 0)?, r.get::<_, i64>(1)? as u64, r.get::<_, Vec<u8>>(2)?))
        })?;
        rows.map(|row| {
            let (id, execute_at, signed) = row?;
            Ok(PendingTombstone {
                id: TombstoneId(id),
                tombstone: Signed::from_bytes(&signed)?,
                execute_at,
            })
        })
        .collect()
    }

    pub fn cancel_tombstone(&self, lib: &LibraryId, id: &TombstoneId) -> Result<()> {
        let db = self.db();
        let state: Option<i64> = db
            .query_row(
                "SELECT state FROM tombstones WHERE id = ? AND lib = ?",
                params![id.0, lib.0],
                |r| r.get(0),
            )
            .optional()?;
        match state {
            None => Err(NodeError::NotFound("tombstone")),
            Some(2) => Err(NodeError::Conflict("already executed")),
            Some(_) => {
                db.execute("UPDATE tombstones SET state = 1 WHERE id = ?", params![id.0])?;
                Ok(())
            }
        }
    }

    /// Execute due tombstones.
    pub fn sweep(&self, now: u64) -> Result<u64> {
        type Due = ([u8; 32], [u8; 32], [u8; 32], Option<u16>, i64);
        let due: Vec<Due> = {
            let db = self.db();
            let mut stmt = db.prepare(
                "SELECT id, lib, object, idx, received_at FROM tombstones
                 WHERE state = 0 AND execute_at <= ?",
            )?;
            let rows = stmt.query_map(params![now as i64], |r| {
                Ok((blob(r, 0)?, blob(r, 1)?, blob(r, 2)?, r.get(3)?, r.get(4)?))
            })?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let mut removed = 0;
        for (id, lib, object, index, received_at) in due {
            let mut db = self.db();
            let tx = db.transaction()?;
            // The check and the removal are one step: a cancellation that
            // arrived in between wins.
            let claimed = tx.execute(
                "UPDATE tombstones SET state = 2 WHERE id = ? AND state = 0",
                params![id],
            )?;
            if claimed == 0 {
                continue;
            }
            let shards: Vec<u16> = {
                // Only what was there when the tombstone arrived.
                let mut stmt = tx.prepare(
                    "SELECT idx FROM shards WHERE lib = ?1 AND object = ?2
                     AND (?3 IS NULL OR idx = ?3) AND stored_at <= ?4",
                )?;
                let rows =
                    stmt.query_map(params![lib, object, index, received_at], |r| r.get(0))?;
                rows.collect::<rusqlite::Result<_>>()?
            };
            for idx in shards {
                tx.execute(
                    "DELETE FROM shards WHERE lib = ? AND object = ? AND idx = ?",
                    params![lib, object, idx],
                )?;
                let path = self.shard_path(&LibraryId(lib), &ObjectId(object), idx);
                remove_if_exists(&path)?;
                remove_if_exists(&path.with_extension("bao"))?;
                removed += 1;
            }
            tx.commit()?;
        }
        Ok(removed)
    }
}
