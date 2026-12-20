# Core Layers and the rustic_core Boundary

> Version 0.1, December 2026. M1 spec, part of [prototype-plan.md](prototype-plan.md). Builds on [spike-results.md](spike-results.md) and rules D1–D9 and K1–K4 in [architecture-risks.md](architecture-risks.md). Companion specs: [data-path.md](data-path.md) (step-by-step walkthrough), [protocol-shards.md](protocol-shards.md), [key-hierarchy.md](key-hierarchy.md).

## TL;DR

- **Decided 2026-12-04:** no rewrite from scratch. `rustic_core` does chunking, deduplication, compression, encryption, packing, index and snapshots. Graviton does everything after a finished repository file exists: naming, erasure coding, placement, integrity proofs, signatures, catalog, keys.
- rustic_core sits **between two of our own interfaces**: `BackupEngine` above it (what the rest of Graviton may ask of a backup core) and `ObjectStore` below it (rule D1: where finished files go). Nothing else in Graviton sees a rustic type (rule D6).
- Replacing rustic_core later means writing a new `BackupEngine` implementation on the same `ObjectStore`. Shards, nodes, catalog, keys and the node protocol stay unchanged.
- Exactly **one module** imports `rustic_core`. CI enforces this.

## 1. Layer picture

```
 ┌──────────────────────────────────────────────────────────────┐
 │ Frontends: graviton-cli, graviton-agent (→ tray app)          │
 └───────────────────────────────┬──────────────────────────────┘
                                 │  graviton-core public API (our types only)
 ┌───────────────────────────────▼──────────────────────────────┐
 │ Library layer                                                 │
 │  open/create library, keys (key-hierarchy.md), commits and    │
 │  heads (signed), check/repair scheduling                      │
 ├──────────────────────────────┬───────────────────────────────┤
 │  ▼ BackupEngine trait  (§2)  │                               │
 │ ┌──────────────────────────┐ │                               │
 │ │ engine::rustic           │ │  only module that imports     │
 │ │  wraps rustic_core 0.14  │ │  rustic_core                  │
 │ │  + RusticBackendAdapter  │ │                               │
 │ └────────────┬─────────────┘ │                               │
 ├──────────────▼───────────────┴───────────────────────────────┤
 │  ▼ ObjectStore trait  (§3, rule D1)                           │
 │ ┌──────────────────────────────────────────────────────────┐ │
 │ │ DistributedObjectStore                                    │ │
 │ │  naming → storage class → stripes → reed-solomon-simd     │ │
 │ │  → shard header + BLAKE3/bao → placement → node client    │ │
 │ │  catalog (K2-encrypted), signed refs (D4)                 │ │
 │ └──────────────────────────────────────────────────────────┘ │
 │  also: LocalDirObjectStore (tests, escape-hatch export)       │
 └───────────────────────────────┬──────────────────────────────┘
                                 │  node protocol (protocol-shards.md)
                          graviton-node × n
```

Reading top to bottom: a frontend asks the library layer for a backup. The library layer calls `BackupEngine::backup`. The rustic engine lets rustic_core read the files and produce repository files (packs, index, snapshot). rustic_core hands each finished file to its backend, which is our `RusticBackendAdapter`, which calls `ObjectStore::put`. From there on it is Graviton code only.

## 2. Upper interface: `BackupEngine`

What the rest of Graviton may ask of a backup core. Everything is expressed in our own types. The sketch is Rust, simplified (errors, async and progress plumbing shortened).

```rust
/// A content-addressed backup core. Today: rustic_core. Tomorrow: anything
/// that can store snapshots of trees as opaque files in an ObjectStore.
pub trait BackupEngine: Send + Sync {
    /// Create a new engine repository inside `store`, protected for stock tools
    /// by the escape-hatch password (key-hierarchy.md §4). Returns the engine
    /// secret that the key hierarchy must store (for rustic: the random 64-byte
    /// restic master key).
    fn init(store: Arc<dyn ObjectStore>, escape_hatch: &EscapeHatchPassword,
            opts: &InitOptions) -> Result<(Self, EngineSecret)> where Self: Sized;

    /// Open an existing repository with the engine secret (no password,
    /// no scrypt on the normal path; spike finding 5).
    fn open(store: Arc<dyn ObjectStore>, secret: EngineSecret) -> Result<Self>
        where Self: Sized;

    /// Back up `sources`. `parent` lets the engine skip unchanged files.
    /// Returns the anchor of the new commit (engine snapshot id + root tree).
    fn backup(&self, sources: &[SourcePath], parent: Option<&SnapshotRef>,
              opts: &BackupOptions, progress: &dyn Progress) -> Result<SnapshotRef>;

    fn snapshots(&self) -> Result<Vec<SnapshotInfo>>;

    /// Browse a snapshot without restoring it (tray app "Restore" tab,
    /// local metadata cache).
    fn list_dir(&self, snap: &SnapshotRef, path: &RepoPath) -> Result<Vec<DirEntry>>;

    fn restore(&self, snap: &SnapshotRef, selection: &[RepoPath], target: &Path,
               opts: &RestoreOptions, progress: &dyn Progress) -> Result<RestoreStats>;

    /// Forget snapshots and remove unreferenced data. Removal ends up as
    /// ObjectStore::tombstone, never as an immediate delete.
    fn prune(&self, keep: &[SnapshotRef], opts: &PruneOptions) -> Result<PruneStats>;

    /// Engine-level consistency check (rustic `check`, optionally reading data).
    fn check(&self, read_data: bool, progress: &dyn Progress) -> Result<CheckReport>;
}

/// Our own identifiers. 32 bytes each; for rustic they hold restic's SHA-256 ids.
pub struct SnapshotRef { pub snapshot_id: EngineId, pub tree_id: EngineId }
pub struct EngineId([u8; 32]);
```

Rules:

- **No rustic type crosses this trait.** `rustic_core::Id`, `SnapshotFile`, `Tree`, `Repository`, `FileType` are converted inside `engine::rustic`. `EngineId` is a plain 32-byte value.
- **The engine does not sign, place or name anything.** Commits, heads and signatures live in the library layer (spike finding 3: a commit is a plain restic snapshot as anchor plus a separate signed Graviton commit object, see [protocol-shards.md](protocol-shards.md) §8).
- **The engine knows nothing about nodes.** It only sees an `ObjectStore`.
- **Garbage collection roots:** the engine's prune only follows engine snapshots (spike finding 4). The library layer therefore keeps every live commit anchored by an engine snapshot and never stores data that is reachable only from Graviton objects.
- `prune` is the only engine operation that removes anything, and its removals become tombstones (§3).

## 3. Lower interface: `ObjectStore` (rule D1)

Where finished repository files go. This is rustic's backend trait (spike finding 1) plus tombstones and signed references.

```rust
/// Opaque, named, immutable objects plus a small set of signed mutable refs.
/// Never parses object content.
pub trait ObjectStore: Send + Sync {
    /// Store an immutable object. Idempotent: putting the same name with the
    /// same bytes again succeeds; different bytes under an existing name fail.
    fn put(&self, name: &ObjectName, bytes: Bytes, hint: StorageHint) -> Result<()>;

    fn get(&self, name: &ObjectName) -> Result<Bytes>;

    /// Byte-range read. Must be efficient across stripe boundaries
    /// (spike finding 2: restores coalesce ranges, random reads fetch whole
    /// blobs of up to 8 MiB).
    fn get_range(&self, name: &ObjectName, offset: u64, len: u64) -> Result<Bytes>;

    /// List objects of one namespace with their plaintext sizes.
    fn list(&self, ns: Namespace) -> Result<Vec<(ObjectName, u64)>>;

    /// Request removal. Takes effect on nodes only after the grace period
    /// and can be cancelled (protocol-shards.md §7).
    fn tombstone(&self, name: &ObjectName) -> Result<()>;

    /// Signed mutable references (rule D4): get the newest valid version,
    /// put a new version with a higher counter.
    fn get_ref(&self, r: &RefName) -> Result<Option<SignedRef>>;
    fn put_ref(&self, r: &SignedRef) -> Result<()>;
}

pub struct ObjectName { pub ns: Namespace, pub id: [u8; 32] }

pub enum Namespace {
    /// Files of the backup engine, by engine file type. For rustic:
    /// Config, Key, Snapshot, Index, Pack (restic's FileType).
    Engine(EngineFileType),
    /// Graviton's own objects: commits, catalog segments, keyring, keysets.
    Graviton(GravitonKind),
}

pub struct StorageHint { pub size: u64, pub hot: bool }
```

Rules:

- The store chooses the storage class (replicated or erasure-coded) and stripe size **per object** from size and hint, and writes it into every shard header (rule D2). The engine never chooses.
- `ObjectName` is our type. The adapter maps rustic's `(FileType, Id)` to it 1:1. On the wire, names become opaque object ids (protocol-shards.md §2), so nodes do not learn file types or restic ids.
- Objects are immutable. rustic only ever writes a file once (spike: no locks, no in-place updates); `config` is written once at init.

### 3.1 The adapter: `RusticBackendAdapter`

Implements rustic_core's `ReadBackend` + `WriteBackend` on top of `Arc<dyn ObjectStore>`. It is the only bridge between the two worlds and stays small (the spike backend was about 200 lines).

| rustic backend call | ObjectStore call |
|---|---|
| `create()` | no-op (the library layer has created the store) |
| `list_with_size(FileType)` | `list(Engine(type))` |
| `read_full(FileType, Id)` | `get(name)` |
| `read_partial(FileType, Id, cacheable, offset, length)` | `get_range(name, offset, length)` |
| `write_bytes(FileType, Id, cacheable, bytes)` | `put(name, bytes, hint)` |
| `remove(FileType, Id, cacheable)` | `tombstone(name)` |

rustic's backend trait is synchronous and called from rustic's worker threads; the adapter calls the (internally async) store through a runtime handle. rustic's local cache (index and snapshot files, encrypted) is placed in a directory the agent chooses (spike section 2).

## 4. What each side does

| Step | Who | Swappable? |
|---|---|---|
| Walk folders, read file metadata, skip unchanged files using the parent snapshot | rustic_core | with the engine |
| Content-defined chunking (Rabin, 512 KiB–8 MiB, about 1 MiB average) | rustic_core | with the engine |
| Deduplication within the repository (SHA-256 blob ids) | rustic_core | with the engine |
| Compression (zstd) and encryption (AES-256-CTR + Poly1305-AES) of blobs | rustic_core | with the engine |
| Pack files, trees, index files, snapshot files | rustic_core | with the engine |
| Restore: index lookups, coalesced reads, decrypt, verify, write files | rustic_core | with the engine |
| Engine prune and check | rustic_core | with the engine |
| Object names on the wire (opaque ids) | Graviton | no, format |
| Storage class, stripe size, erasure coding (reed-solomon-simd) | Graviton | per object (D2) |
| Shard header, BLAKE3/bao roots, Merkle challenges | Graviton | no, format |
| Placement across nodes and tiers | Graviton | yes (pure function) |
| Catalog (where every shard is), repair | Graviton | no, format |
| Signed commits, heads, catalog pointers, rollback protection | Graviton | no, format |
| Key hierarchy, device wrapping, recovery kit, locator | Graviton | no, format |
| Node protocol, tombstones | Graviton | versioned (D5) |

Everything marked "no, format" is specified in M1 because it is hard to change once data exists. Everything marked "with the engine" can change by swapping the engine, which only changes what bytes end up inside objects.

## 5. Swap scenarios

| Scenario | What changes | What stays |
|---|---|---|
| rustic_core minor upgrade with API changes | `engine::rustic` only | everything else |
| rustic_core gets a low-level write API (sync, spike section 3) | `engine::rustic` gains methods; `BackupEngine` may get optional sync methods | lower layers |
| Fork rustic_core | dependency line in `engine::rustic` | everything else |
| Replace with Kopia or restic (Go) | new engine that runs the tool against a local REST/S3 shim over `ObjectStore` | shards, nodes, catalog, keys, protocol |
| Own content format (sync fallback, architecture-risks 3.1) | new `BackupEngine` implementation | same |

Existing repositories are not converted in place. A new engine writes new libraries, or a migration reads with the old engine and writes with the new one through the same `ObjectStore`.

## 6. Enforcement

- `rustic_core` is a dependency of `graviton-core` only, and only `src/engine/rustic/` may `use rustic_core`. A CI step fails on any other occurrence.
- `rustic_core = "=0.14.0"` is pinned. Upgrades are deliberate, with the D7 escape-hatch test (stock `restic check` and `restic restore`) in CI.
- The `BackupEngine` trait has a second, trivial implementation in tests (an in-memory fake) so that the library layer is tested without rustic. This keeps the trait honest: if the library layer needs a rustic-only detail, the fake breaks first.
