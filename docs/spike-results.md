# M0 Spike Results: rustic_core as the backup core

> December 2026. Milestone M0 of the Friends prototype. Code and script: [`spike/m0-rustic/`](../spike/m0-rustic/) (throwaway, reproducible with `run-spike.sh`).

## Verdict: GO for rustic_core

All three spike questions in scope came out positive. Nothing found forces a change of core or a format decision we cannot make later. Five findings change details of the M1 specs (section 6).

| Question | Result |
|---|---|
| Custom backend writing to two directories, partial reads, prune | **Yes.** About 200 lines. rustic only sees `(file type, id, bytes)`; restores read by byte range; prune writes before it removes. |
| Own trees, blobs and commit objects without rustic's `backup` command; stock restic tolerates them | **Yes**, with two caveats: there is no public "put one blob" API (trees go through a virtual source), and stock restic drops unknown snapshot fields when it rewrites a snapshot. |
| Index memory for about one million blobs | **55–85 MiB resident, peak about 100–120 MiB while loading, 0.3 s.** Fine for desktop; acceptable for a phone. |
| Android build (aarch64, cargo-ndk) | **Not done.** Android is left out for now (Michael, 2026-12-03). Stays an open risk for the Android client (section 5). |

## 1. Setup

- `rustic_core` **0.14.0** (pinned with `=`), Rust 1.97, Linux x86_64 (cloud container, 4 cores).
- Stock **restic 0.20.0** (current release, built from source) and **restic 0.16.4** (Ubuntu package) as independent readers.
- Repository format version 2 (compression on), default chunker (restic CDC, 512 KiB to 8 MiB, about 1 MiB average).
- Test data: 123 MiB, 322 files (300 small, 20 medium, one 64 MiB "VM image", one duplicate).

## 2. Custom backend (`DualDirBackend`)

rustic_core's backend trait is small: `list_with_size`, `read_full`, `read_partial(offset, length)`, `write_bytes`, `remove`, plus `create`. Our test backend mirrors every file into two directories, reads from the first one that has the file, and counts every call. It stands in for the Graviton object layer (rule D1).

What we saw:

| Step | Backend calls | Notes |
|---|---|---|
| Backup 1 (123 MiB) | 5 pack writes (124 MiB), 1 index, 1 snapshot, 1 key, 1 config | No lock files. All files are written once and never modified. |
| Full restore | **4 `read_partial` calls** on packs, 124 MiB | Ranges are coalesced: large sequential reads, no small-read storm. |
| Read 1 MiB at offset 40 MiB of the 64 MiB file | 2 `read_partial` calls, **4.5 MiB** | Random access works, but the unit is the **whole blob** (chunk, up to 8 MiB, here about 2.3 MiB each). |
| Mirror A deleted, full restore | Same 4 calls, all served by mirror B | Byte-identical. Failover is invisible to rustic. |
| Backup 2 (old files removed, 123 MiB new) | 5 packs, 1 index, 1 snapshot | Uses backup 1 as parent automatically. |
| Prune, default (two-phase) | list → read_partial (only used blobs) → write packs → write index → remove old index | **No pack is deleted.** Unused packs are only marked in the index and kept for 23 h (`keep-marked`). |
| Prune, `instant-delete` | list → write index → remove index → remove 6 packs | Deletes come last, after the new index is safely written. |

Stock `restic check --read-data` (0.20 and 0.16) on each mirror: no errors. Stock `restic restore` of mirror A: identical to the source.

**Consequences for Graviton:**

- The object layer needs exactly the D1 operations. `remove` maps naturally to a **tombstone** (rule: nodes never delete on request): prune already tolerates delayed deletion, because its own two-phase mode works the same way.
- No locks and no in-place updates: every restic file is an immutable object. Only `config` is written once at init. Good fit for EC shards.
- Partial reads exist and are coalesced, so the stripe layout must support efficient **byte-range reads across stripes** (M1, protocol-shards).
- rustic keeps a local cache of index and snapshot files by default (`~/.cache/rustic`). The agent should control where that cache lives (it contains encrypted metadata only).

## 3. Own trees, blobs and commit objects

Goal: a sync engine must be able to write trees and blobs from its own state and record its own commit objects, without going through `backup`, and stock restic must not break on the result.

What we did:

1. Two "devices" each built a tree from **in-memory state** through a virtual `ReadSource` (no filesystem scan). rustic chunked, deduplicated, encrypted and packed it via `Repository::archive`.
2. `Repository::merge_trees` merged both trees into a new tree (rustic writes the needed tree blobs).
3. **Our own code** (not rustic) encrypted and wrote three commit objects as restic snapshot files: one per device and one merge commit with `parents: [c1, c2]` and an extra field `graviton: {format, device, counter, sig}`. The scratch snapshots that `archive` creates were deleted.
4. Foreign files were put into the repository directory: `graviton/refs/head`, `graviton/catalog.bin`.
5. An "orphan" tree was written whose only reference is a Graviton file, not a snapshot.

Results:

| Check | rustic_core | restic 0.20 | restic 0.16 |
|---|---|---|---|
| Lists the commits | yes, including `parents` | yes | yes |
| `check --read-data` | – | no errors | no errors |
| Restore the merge commit | yes, all 4 files | yes, all 4 files | – |
| Foreign directory `graviton/` | ignored | ignored, kept by prune | ignored |
| Extra snapshot fields when reading | ignored | ignored | ignored |
| Extra snapshot fields after a **rewrite** (`restic tag`) | – | **dropped** (`parents` and `graviton` gone, new id, `original` points to the old one) | – |
| Orphan tree after stock `prune` | – | **deleted** (as expected) | – |

**Caveats found:**

- **No public low-level write API.** The packer and the crypto key type are `pub(crate)`; `Tree` is public, but there is no public call to store one. Trees and blobs can be written only through `archive` (any `ReadSource`, including virtual ones), `merge_trees` and the rewrite commands. That is enough for snapshot-style commits, and `archive` with a parent snapshot skips unchanged files by metadata, so incremental commits are cheap. For anything finer (writing one subtree, raw blob put), we would need a small upstream PR or a thin fork. Writing whole restic files ourselves is easy: the format is simple and the master key is accessible (`Repository::key()`), as the commit objects in step 3 show.
- **Stock tools rewrite snapshots without unknown fields.** A commit's signature, device counter and parent list must therefore **not live only inside the restic snapshot JSON**.
- **Garbage collection only follows snapshots.** Anything referenced only from Graviton objects is deleted by stock prune (and by rustic's prune).

**Resulting design rule (proposal for M1):** every Graviton commit is anchored by a **plain restic snapshot** (keeps the data alive for any prune and keeps the escape hatch working) plus a separate **signed Graviton commit object** in our own namespace that references the snapshot id and tree id and carries parents, device id, monotonic counter and signature (D4). If a stock tool rewrites the snapshot, the signed object no longer matches and the client notices. `parents` may be duplicated into the snapshot as a hint, never trusted from there.

## 4. Index memory

Repository generated with 1,000,000 unique tiny files (one data blob each) plus 1,002 tree blobs, 109 packs. Generation took 110 s. Measurement in a fresh process, resident set size from `/proc/self/status`, four runs:

| Mode | Used for | Resident after load | Peak while loading | Bytes per blob | Load time |
|---|---|---|---|---|---|
| `IndexedIds` | backup | 53–82 MiB | about 100 MiB | 55–85 | 0.3 s |
| `IndexedFull` | restore, random reads | 70–83 MiB | about 115–120 MiB | 70–87 | 0.3 s |

The spread comes from the allocator, not from rustic. For scale: one million blobs at the default chunk size is about **1 TB of unique data**, so a typical home library (50–500 GB) needs well under 50 MiB.

A separate finding: **opening the repository with a password costs 128 MiB peak** for a moment, because restic key files use scrypt. With rule K1 (random library key, wrapped per device; rustic supports `Credentials::Masterkey`) the normal path does not need scrypt at all. Only the recovery-code path would, and it can use different parameters.

## 5. What was not tested

- **Android build** (aarch64 with cargo-ndk). Left out on Michael's decision (2026-12-03). rustic_core depends on C code (zstd) and on crates with platform-specific code; this stays an **open risk to settle before Android client work starts**. It does not affect the Windows prototype.
- Concurrency of two writers on one repository, lock-free prune running in parallel with backup (sync topic, after the prototype).
- Real network latency and large data sets (M3).
- Windows: the spike ran on Linux. The backend code is plain `std::fs`; a Windows build of the real core is part of M2.

## 6. Input for M1 (specs)

1. **Object layer API = rustic's backend trait plus tombstones and refs.** `remove` becomes a tombstone; prune's two-phase behaviour already expects delayed deletion.
2. **Byte-range reads across stripes** must be efficient (restore coalesces ranges; random access reads whole blobs of up to 8 MiB). Affects stripe size, also for files on demand later.
3. **Commit = restic snapshot (anchor) + signed Graviton commit object** (section 3). Never rely on unknown fields in restic JSON.
4. **Own GC roots:** anything Graviton keeps alive must be reachable from a restic snapshot, or Graviton runs its own prune.
5. **No scrypt on the normal path:** open with the wrapped random master key (K1).

Pin `rustic_core = "=0.14.0"` for the prototype and keep its types behind our own traits (D6). If a low-level write API becomes necessary for sync, propose it upstream first, fork second.
