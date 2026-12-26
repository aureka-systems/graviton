//! Local state in SQLite: address book, catalog, seen refs, unsent work.
//!
//! Everything about a library except its secrets can be rebuilt from the nodes.
//! The database holds decrypted object names (engine ids), but no file names
//! and no keys.

use std::{path::Path, sync::Mutex};

use graviton_proto::{
    LibraryId, ObjectId, PublicKey, TombstoneId, from_cbor, header::StorageClass, refs::SignedRef,
    sign::Signed, to_cbor,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::{
    Error, Result, SecurityLevel,
    catalog::{Entry, EntryName},
    client::{NodeEntry, Tier},
    store::{FileKind, ObjectName},
};

const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE nodes (
    id BLOB PRIMARY KEY, name TEXT NOT NULL, address TEXT NOT NULL, tier INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE libraries (
    lib BLOB PRIMARY KEY, name TEXT NOT NULL, strict INTEGER NOT NULL, members BLOB
) WITHOUT ROWID;
-- Newest accepted version of every ref (rollback protection).
CREATE TABLE refs (
    lib BLOB NOT NULL, name TEXT NOT NULL, counter INTEGER NOT NULL, signed BLOB NOT NULL,
    PRIMARY KEY (lib, name)
) WITHOUT ROWID;
CREATE TABLE objects (
    lib BLOB NOT NULL, object BLOB NOT NULL, class INTEGER NOT NULL, codec INTEGER NOT NULL,
    k INTEGER NOT NULL, n INTEGER NOT NULL, stripe_size INTEGER NOT NULL,
    length INTEGER NOT NULL, hash BLOB NOT NULL,
    origin TEXT NOT NULL, kind TEXT NOT NULL, engine_id BLOB NOT NULL,
    removed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (lib, object)
) WITHOUT ROWID;
CREATE INDEX objects_by_kind ON objects (lib, origin, kind, removed);
CREATE TABLE placements (
    lib BLOB NOT NULL, object BLOB NOT NULL, idx INTEGER NOT NULL, node BLOB NOT NULL,
    root BLOB NOT NULL,
    PRIMARY KEY (lib, object, idx, node)
) WITHOUT ROWID;
-- Catalog segments already applied.
CREATE TABLE segments (
    lib BLOB NOT NULL, object BLOB NOT NULL, PRIMARY KEY (lib, object)
) WITHOUT ROWID;
-- Own catalog entries not yet published.
CREATE TABLE pending_entries (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, lib BLOB NOT NULL, entry BLOB NOT NULL
);
-- Tombstones not yet accepted by a node.
CREATE TABLE outbox (
    lib BLOB NOT NULL, id BLOB NOT NULL, node BLOB NOT NULL, signed BLOB NOT NULL,
    PRIMARY KEY (lib, id, node)
) WITHOUT ROWID;
";

/// Everything needed to read an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    pub object: ObjectId,
    pub class: StorageClass,
    pub codec: u8,
    pub k: u16,
    pub n: u16,
    pub stripe_size: u32,
    pub length: u64,
    pub hash: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placement {
    pub index: u16,
    pub node: PublicKey,
    pub root: [u8; 32],
}

pub struct LibraryRow {
    pub lib: LibraryId,
    pub name: String,
    pub level: SecurityLevel,
}

pub struct OutboxItem {
    pub id: TombstoneId,
    pub node: PublicKey,
    pub signed: Signed,
}

pub struct State {
    db: Mutex<Connection>,
}

struct Blob32([u8; 32]);

impl rusqlite::types::FromSql for Blob32 {
    fn column_result(v: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        v.as_blob()?.try_into().map(Self).map_err(|_| rusqlite::types::FromSqlError::InvalidType)
    }
}

fn blob(row: &Row, i: usize) -> rusqlite::Result<[u8; 32]> {
    row.get::<_, Blob32>(i).map(|b| b.0)
}

fn uint(row: &Row, i: usize) -> rusqlite::Result<u64> {
    row.get::<_, i64>(i).map(|v| v as u64)
}

const META_COLUMNS: &str = "object, class, codec, k, n, stripe_size, length, hash";

fn meta(row: &Row) -> rusqlite::Result<ObjectMeta> {
    Ok(ObjectMeta {
        object: ObjectId(blob(row, 0)?),
        class: StorageClass::from_code(row.get(1)?)
            .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(1, 0))?,
        codec: row.get(2)?,
        k: row.get(3)?,
        n: row.get(4)?,
        stripe_size: row.get(5)?,
        length: uint(row, 6)?,
        hash: blob(row, 7)?,
    })
}

impl State {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(10))?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "NORMAL")?;
        let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        match version {
            0 => {
                let sql =
                    format!("BEGIN; {SCHEMA} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;");
                db.execute_batch(&sql)?;
            }
            SCHEMA_VERSION => {}
            v => {
                return Err(Error::InvalidInput(format!(
                    "state database has version {v}, this program supports {SCHEMA_VERSION}"
                )));
            }
        }
        Ok(Self { db: Mutex::new(db) })
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    // ---- nodes

    pub fn nodes(&self) -> Result<Vec<NodeEntry>> {
        let db = self.db();
        let mut stmt = db.prepare("SELECT id, name, address, tier FROM nodes ORDER BY name, id")?;
        let rows = stmt.query_map([], |r| {
            Ok(NodeEntry {
                id: PublicKey(blob(r, 0)?),
                name: r.get(1)?,
                address: r.get(2)?,
                tier: Tier::from_code(r.get(3)?),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn put_node(&self, n: &NodeEntry) -> Result<()> {
        self.db().execute(
            "INSERT OR REPLACE INTO nodes (id, name, address, tier) VALUES (?, ?, ?, ?)",
            params![n.id.0, n.name, n.address, n.tier.code()],
        )?;
        Ok(())
    }

    pub fn remove_node(&self, id: &PublicKey) -> Result<bool> {
        Ok(self.db().execute("DELETE FROM nodes WHERE id = ?", params![id.0])? > 0)
    }

    pub fn node_has_shards(&self, id: &PublicKey) -> Result<bool> {
        let sql = "SELECT EXISTS (SELECT 1 FROM placements WHERE node = ?)";
        Ok(self.db().query_row(sql, params![id.0], |r| r.get(0))?)
    }

    // ---- libraries

    pub fn libraries(&self) -> Result<Vec<LibraryRow>> {
        let db = self.db();
        let mut stmt = db.prepare("SELECT lib, name, strict FROM libraries ORDER BY name, lib")?;
        let rows = stmt.query_map([], |r| {
            Ok(LibraryRow {
                lib: LibraryId(blob(r, 0)?),
                name: r.get(1)?,
                level: if r.get(2)? { SecurityLevel::Strict } else { SecurityLevel::Standard },
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn put_library(&self, row: &LibraryRow) -> Result<()> {
        self.db().execute(
            "INSERT INTO libraries (lib, name, strict) VALUES (?1, ?2, ?3)
             ON CONFLICT (lib) DO UPDATE SET name = ?2, strict = ?3",
            params![row.lib.0, row.name, row.level == SecurityLevel::Strict],
        )?;
        Ok(())
    }

    /// Drop everything known about a library, e.g. after a failed creation.
    pub fn forget_library(&self, lib: LibraryId) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        for table in
            ["libraries", "refs", "objects", "placements", "segments", "pending_entries", "outbox"]
        {
            tx.execute(&format!("DELETE FROM {table} WHERE lib = ?"), params![lib.0])?;
        }
        Ok(tx.commit()?)
    }

    pub fn members(&self, lib: LibraryId) -> Result<Option<Signed>> {
        let bytes: Option<Vec<u8>> = self
            .db()
            .query_row("SELECT members FROM libraries WHERE lib = ?", params![lib.0], |r| r.get(0))
            .optional()?
            .flatten();
        Ok(bytes.map(|b| Signed::from_bytes(&b)).transpose()?)
    }

    pub fn put_members(&self, lib: LibraryId, signed: &Signed) -> Result<()> {
        self.db().execute(
            "UPDATE libraries SET members = ? WHERE lib = ?",
            params![signed.to_bytes(), lib.0],
        )?;
        Ok(())
    }

    // ---- refs

    pub fn get_ref(&self, lib: LibraryId, name: &str) -> Result<Option<(Signed, SignedRef)>> {
        let bytes: Option<Vec<u8>> = self
            .db()
            .query_row(
                "SELECT signed FROM refs WHERE lib = ? AND name = ?",
                params![lib.0, name],
                |r| r.get(0),
            )
            .optional()?;
        let Some(bytes) = bytes else { return Ok(None) };
        let signed = Signed::from_bytes(&bytes)?;
        let value = from_cbor(&signed.payload)?;
        Ok(Some((signed, value)))
    }

    pub fn refs(&self, lib: LibraryId) -> Result<Vec<(Signed, SignedRef)>> {
        let db = self.db();
        let mut stmt = db.prepare("SELECT signed FROM refs WHERE lib = ? ORDER BY name")?;
        let rows = stmt.query_map(params![lib.0], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|bytes| {
            let signed = Signed::from_bytes(&bytes?)?;
            let value = from_cbor(&signed.payload)?;
            Ok((signed, value))
        })
        .collect()
    }

    pub fn put_ref(&self, signed: &Signed, value: &SignedRef) -> Result<()> {
        self.db().execute(
            "INSERT OR REPLACE INTO refs (lib, name, counter, signed) VALUES (?, ?, ?, ?)",
            params![value.lib.0, value.name, value.counter as i64, signed.to_bytes()],
        )?;
        Ok(())
    }

    // ---- catalog

    /// Apply catalog entries. `names` decrypts object names. With `publish` the
    /// entries are also queued for the next own catalog segment.
    pub fn apply(
        &self,
        lib: LibraryId,
        entries: &[Entry],
        segment: Option<&ObjectId>,
        publish: bool,
        names: impl Fn(&ObjectId, &[u8]) -> Result<EntryName>,
    ) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        for entry in entries {
            match entry {
                Entry::ObjectAdded(o) => {
                    let name = names(&o.object, &o.name_ct)?;
                    tx.execute(
                        "INSERT OR IGNORE INTO objects
                         (lib, object, class, codec, k, n, stripe_size, length, hash,
                          origin, kind, engine_id)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        params![
                            lib.0,
                            o.object.0,
                            o.class,
                            o.codec,
                            o.k,
                            o.n,
                            o.stripe_size,
                            o.length as i64,
                            o.object_hash,
                            name.origin,
                            name.kind,
                            name.id
                        ],
                    )?;
                }
                Entry::ShardPlaced(p) => {
                    tx.execute(
                        "INSERT OR REPLACE INTO placements (lib, object, idx, node, root)
                         VALUES (?, ?, ?, ?, ?)",
                        params![lib.0, p.object.0, p.index, p.node.0, p.root],
                    )?;
                }
                Entry::ShardLost(l) => {
                    tx.execute(
                        "DELETE FROM placements
                         WHERE lib = ? AND object = ? AND idx = ? AND node = ?",
                        params![lib.0, l.object.0, l.index, l.node.0],
                    )?;
                }
                Entry::ObjectRemoved(r) => {
                    tx.execute(
                        "UPDATE objects SET removed = 1 WHERE lib = ? AND object = ?",
                        params![lib.0, r.object.0],
                    )?;
                }
            }
            if publish {
                tx.execute(
                    "INSERT INTO pending_entries (lib, entry) VALUES (?, ?)",
                    params![lib.0, to_cbor(entry)],
                )?;
            }
        }
        if let Some(s) = segment {
            tx.execute(
                "INSERT OR IGNORE INTO segments (lib, object) VALUES (?, ?)",
                params![lib.0, s.0],
            )?;
        }
        Ok(tx.commit()?)
    }

    pub fn has_segment(&self, lib: LibraryId, segment: &ObjectId) -> Result<bool> {
        let sql = "SELECT EXISTS (SELECT 1 FROM segments WHERE lib = ? AND object = ?)";
        Ok(self.db().query_row(sql, params![lib.0, segment.0], |r| r.get(0))?)
    }

    pub fn add_segments(&self, lib: LibraryId, segments: &[ObjectId]) -> Result<()> {
        let db = self.db();
        for s in segments {
            db.execute(
                "INSERT OR IGNORE INTO segments (lib, object) VALUES (?, ?)",
                params![lib.0, s.0],
            )?;
        }
        Ok(())
    }

    /// Unpublished entries and the sequence number of the last one.
    pub fn pending(&self, lib: LibraryId) -> Result<(Vec<Entry>, i64)> {
        let db = self.db();
        let mut stmt =
            db.prepare("SELECT seq, entry FROM pending_entries WHERE lib = ? ORDER BY seq")?;
        let rows = stmt.query_map(params![lib.0], |r| Ok((r.get(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut last = 0;
        let mut out = Vec::new();
        for row in rows {
            let (seq, bytes) = row?;
            last = seq;
            out.push(from_cbor(&bytes)?);
        }
        Ok((out, last))
    }

    pub fn clear_pending(&self, lib: LibraryId, up_to: i64) -> Result<()> {
        self.db().execute(
            "DELETE FROM pending_entries WHERE lib = ? AND seq <= ?",
            params![lib.0, up_to],
        )?;
        Ok(())
    }

    /// Metadata of an object that has not been removed.
    pub fn object(&self, lib: LibraryId, object: &ObjectId) -> Result<Option<ObjectMeta>> {
        let sql = format!(
            "SELECT {META_COLUMNS} FROM objects WHERE lib = ? AND object = ? AND removed = 0"
        );
        Ok(self.db().query_row(&sql, params![lib.0, object.0], meta).optional()?)
    }

    pub fn placements(&self, lib: LibraryId, object: &ObjectId) -> Result<Vec<Placement>> {
        let db = self.db();
        let mut stmt = db.prepare_cached(
            "SELECT idx, node, root FROM placements WHERE lib = ? AND object = ? ORDER BY idx",
        )?;
        let rows = stmt.query_map(params![lib.0, object.0], |r| {
            Ok(Placement { index: r.get(0)?, node: PublicKey(blob(r, 1)?), root: blob(r, 2)? })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// All live objects.
    pub fn objects(&self, lib: LibraryId) -> Result<Vec<ObjectMeta>> {
        let db = self.db();
        let mut stmt = db.prepare(&format!(
            "SELECT {META_COLUMNS} FROM objects WHERE lib = ? AND removed = 0"
        ))?;
        let rows = stmt.query_map(params![lib.0], meta)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn engine_files(
        &self,
        lib: LibraryId,
        engine: &str,
        kind: FileKind,
    ) -> Result<Vec<(ObjectName, u64)>> {
        let db = self.db();
        let mut stmt = db.prepare(
            "SELECT engine_id, length FROM objects
             WHERE lib = ? AND origin = ? AND kind = ? AND removed = 0",
        )?;
        let rows = stmt.query_map(params![lib.0, engine, kind.as_str()], |r| {
            Ok((ObjectName { kind, id: blob(r, 0)? }, uint(r, 1)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ---- outbox

    pub fn queue_tombstone(
        &self,
        lib: LibraryId,
        id: &TombstoneId,
        nodes: &[PublicKey],
        signed: &Signed,
    ) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        for node in nodes {
            tx.execute(
                "INSERT OR IGNORE INTO outbox (lib, id, node, signed) VALUES (?, ?, ?, ?)",
                params![lib.0, id.0, node.0, signed.to_bytes()],
            )?;
        }
        Ok(tx.commit()?)
    }

    pub fn outbox(&self, lib: LibraryId) -> Result<Vec<OutboxItem>> {
        let db = self.db();
        let mut stmt = db.prepare("SELECT id, node, signed FROM outbox WHERE lib = ?")?;
        let rows = stmt.query_map(params![lib.0], |r| {
            Ok((TombstoneId(blob(r, 0)?), PublicKey(blob(r, 1)?), r.get::<_, Vec<u8>>(2)?))
        })?;
        rows.map(|row| {
            let (id, node, bytes) = row?;
            Ok(OutboxItem { id, node, signed: Signed::from_bytes(&bytes)? })
        })
        .collect()
    }

    pub fn outbox_done(&self, lib: LibraryId, id: &TombstoneId, node: &PublicKey) -> Result<()> {
        self.db().execute(
            "DELETE FROM outbox WHERE lib = ? AND id = ? AND node = ?",
            params![lib.0, id.0, node.0],
        )?;
        Ok(())
    }
}
