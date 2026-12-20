# Data Path Walkthrough: What Happens During Backup and Restore

> Version 0.1, December 2026. M1 spec, explanatory. Follows one backup and one restore through every layer, so that rustic_core is not a black box. Interface boundary: [core-layers.md](core-layers.md). Formats referenced here: [protocol-shards.md](protocol-shards.md), [key-hierarchy.md](key-hierarchy.md). Numbers for rustic_core 0.14.0 defaults, checked in its source and in the M0 spike.

## 0. The running example

A library contains the folder `Documents`: 300 files, 1.2 GiB in total, among them `contract.pdf` (40 MiB) and a few hundred small text files. The library uses the prototype settings: 4 Friends nodes, erasure coding 4-of-8, 2 shards per node.

Terms used below:

| Term | Meaning |
|---|---|
| **Chunk / blob** | A piece of a file (data blob) or a directory listing (tree blob). The unit of deduplication. |
| **Pack** | A repository file that bundles many encrypted blobs. The unit rustic writes. |
| **Index** | Repository files that say which blob lives in which pack at which offset. |
| **Snapshot** | A small repository file that names the root tree of one backup. |
| **Object** | Graviton's name for any repository file once it is handed to our object layer. |
| **Stripe / shard** | Erasure-coding units. An object is cut into stripes; each stripe is encoded into 8 pieces; shard *i* is piece *i* of every stripe. |

## Part A: Backup

Steps A1–A8 are done by **rustic_core**. Steps G1–G8 are **Graviton**. They interleave: whenever rustic finishes a pack, it hands it to Graviton (G1–G6) while it keeps reading files.

### A1. Walk the folder and skip unchanged files

rustic walks `Documents` and reads metadata (name, size, modification time, inode/file id, permissions). If a **parent snapshot** exists, it compares each file with the same path in the parent's tree. If size and times match, it reuses the parent's list of blob ids **without reading the file**. This is why the second backup of an unchanged 1.2 GiB folder takes seconds.

### A2. Cut files into chunks (content-defined chunking, CDC)

Changed and new files are read as a stream. A **rolling hash** (Rabin fingerprint over a 64-byte window) is computed at every byte position. Where the lowest 20 bits of the hash are zero, the chunker cuts. That happens on average every 2^20 bytes = **1 MiB**, with a minimum chunk size of 512 KiB and a maximum of 8 MiB.

Why not fixed 1 MiB pieces? If someone inserts one page at the start of `contract.pdf`, fixed pieces would all shift and all look new. With CDC the cut points depend on the content around them, so after a few chunks they line up again and only the chunks around the edit are new.

The Rabin polynomial is **random per repository** (stored in the encrypted `config` file). Two repositories cut the same file at different places, so chunk sizes do not reveal which file is stored.

`contract.pdf` (40 MiB) becomes about 40 chunks of 0.5–8 MiB. The small text files are each one chunk (a file smaller than the minimum is one chunk).

### A3. Hash and deduplicate

Each chunk's **blob id** is the SHA-256 of its plaintext. rustic looks it up in the in-memory index of the repository. If the id exists, the chunk is already stored and nothing is written; the file just refers to the existing blob. This works across files, folders and backups of the **same repository** only. There is no deduplication across repositories or users (threat model: no convergent encryption, no confirmation attacks).

### A4. Compress and encrypt each blob

New blobs are compressed with **zstd** (repository format version 2) and then encrypted:

- **AES-256 in CTR mode** with a random 16-byte IV, then a **Poly1305-AES MAC** over IV and ciphertext (encrypt-then-MAC).
- Stored form: `IV (16 B) ‖ ciphertext ‖ MAC (16 B)`, so 32 bytes overhead per blob.
- The key is the repository's 64-byte **master key** (32 bytes AES key, 32 bytes MAC key material). Graviton creates and protects it (key-hierarchy.md §4).

### A5. Collect blobs into packs

Encrypted blobs are appended to an open **pack**. Data blobs and tree blobs go into separate packs. A pack is closed when it reaches its target size: for data packs **32 MiB**, growing with the square root of the repository size (factor 32), for tree packs 4 MiB, growing the same way; also after 10,000 blobs or 5 minutes. When closed:

- rustic appends an **encrypted pack header**: for each blob its type, length, uncompressed length and id. Then 4 bytes with the header length.
- The **pack id** is the SHA-256 of the complete pack file.
- rustic calls `write_bytes(Pack, id, bytes)` on its backend, which is our adapter. **→ Graviton takes over: G1.**

Our 1.2 GiB folder becomes about 37 data packs of about 32 MiB (less if it compresses) plus one tree pack.

### A6. Trees (directory listings)

When a directory is finished, rustic writes its **tree**: a JSON list of entries with name, type, size, times, permissions and either the list of content blob ids (files) or the id of the subtree (directories). A tree is itself a blob (type "tree") and goes through A3–A5: hashed, deduplicated (an unchanged folder has the same tree id as last time), compressed, encrypted, packed. The tree of `Documents` refers to its files and subfolders; the **root tree** refers to everything.

### A7. Index files

For every pack it wrote, rustic records which blob sits at which offset with which length. These entries are written as **index files** (JSON, compressed and encrypted, named by the SHA-256 of their content) → `write_bytes(Index, ...)` → Graviton.

### A8. Snapshot

Finally rustic writes a small **snapshot file**: time, root tree id, backed-up paths, host name, parent snapshot id, tags. Encrypted, named by its SHA-256 → `write_bytes(Snapshot, ...)` → Graviton. In rustic's world, the backup is now complete.

### What rustic has produced

```
config            (once, at init)     encrypted: repo id, version, chunker polynomial
keys/<id>         (once per password) master key, encrypted with a password via scrypt
data/<pack id>    ~38 packs           encrypted blobs + encrypted header
index/<id>        1–2 files           encrypted blob → pack/offset map
snapshots/<id>    1 file              encrypted: time, root tree id, parent
```

Every file is immutable and every name is a hash of the content. This is the restic repository format; stock `restic` can read it (rule D7).

### G1. Name the object

Graviton receives `(Pack, id, bytes)`. It computes the **object id** that nodes will see: a keyed BLAKE3 hash of the file type and the restic id, with a naming key derived from the library secret (protocol-shards.md §2). Nodes therefore cannot tell packs from index files, and cannot match restic ids across libraries.

### G2. Choose the storage class

Objects up to 256 KiB (most index and snapshot files, our refs and catalog segments) are **replicated**: 3 full copies on 3 nodes. Larger objects are **erasure-coded 4-of-8** with a stripe size of 1 MiB. The choice is written into every shard header, per object (rule D2), so it can change later without touching old data.

### G3. Stripe and encode

A 32 MiB pack is cut into 32 **stripes** of 1 MiB. Each stripe is split into 4 **data pieces** of 256 KiB. `reed-solomon-simd` computes 4 **recovery pieces** of 256 KiB from them. **Shard *i*** is the concatenation of piece *i* from all 32 stripes, so each shard is 8 MiB and the pack costs 64 MiB of storage (factor n/k = 2).

The code is **systematic**: shards 0–3 are the original bytes, just cut differently. As long as shards 0–3 are reachable, reading needs no decoding at all. Any 4 of the 8 shards are enough to rebuild the rest.

Note the order (rule D3): rustic **encrypted first**, Graviton encodes ciphertext. Nodes, the repair agent and erasure coding never handle plaintext.

### G4. Header and Merkle tree

Each shard gets a small **header** (format version, object id, storage class, codec, k, n, stripe size, shard index, hash algorithm, object length). Graviton computes a **BLAKE3 tree hash (bao)** over header and shard body, in groups of 16 KiB. The 32-byte **root** is what the catalog remembers. With it, any 16 KiB range of a shard can later be checked on its own (restore reads and storage challenges).

### G5. Place

A pure function picks nodes for the 8 shards: at most 2 shards per node, spread by hashing object id and node id (rendezvous hashing), so load is even and the result is reproducible. With 4 nodes, each node gets 2 shards, and **any 2 nodes may be offline**.

### G6. Upload

Each shard is sent with a signed `PUT` to its node. The node recomputes the bao root, compares it with the one the client announced, stores the shard and answers. How many shards must be stored before the write counts as done depends on the library's security level: 6 of 8 (`k + 2`) in the default level "Standard", all 8 in "Strict" (protocol-shards.md §7.4). Missing ones are queued for repair and the status shows "degraded".

### G7. Catalog

For each object, Graviton records in its local state database: object id, storage class, k, n, stripe size, length, a BLAKE3 hash of the whole object, the encrypted original name (`Pack/<restic id>`), and for each shard the node id and bao root. This is the **catalog**. At the end of the backup the new entries are written as a **catalog segment** (encrypted with the repair/verify key K2, replicated 3×).

### G8. Commit and publish

After rustic's snapshot (A8) is stored, Graviton writes, in this order:

1. a **commit object**: library id, device id, counter, parent commit ids, restic snapshot id, root tree id, time; signed with the device's signing key and encrypted (protocol-shards.md §8);
2. the catalog segment (G7);
3. the **signed references**: the catalog pointer and the device's head, each with a counter one higher than before, to every Friends node.

The refs go last. If anything crashes earlier, the nodes hold some unreferenced objects (cleaned up later), but **never a reference to data that is not there**.

### What a node now holds

For our 1.2 GiB folder at 4-of-8 on 4 nodes, each node stores about 600 MiB: about 76 shards of packs, a few replicas of small objects, the refs. It sees random-looking bytes, object ids, sizes, and which library they belong to. No file names, no folder structure, no file count.

## Part B: Restore of `contract.pdf`

### R1. Open the library

The agent loads the library secret from the OS keystore (Windows Credential Manager), derives the naming and content keys, and reads K2 and the restic master key from the library vault (key-hierarchy.md §4). On a fresh machine it gets there via the 24-word recovery code instead (key-hierarchy.md §8.3). No password and no scrypt on the normal path.

### R2. Fetch and check the references

The client asks the Friends nodes for the library's refs (head and catalog pointer). It verifies each signature against the library's member list and rejects any counter lower than the highest it has seen before (rollback protection, D4).

### R3. Load the catalog

The catalog segments named by the pointer are fetched (replicated objects, any copy will do, checked by hash) and decrypted with K2. Graviton now knows for every object where its shards are.

### R4. rustic loads the index

rustic calls `list_with_size(Index)`. The adapter answers from the catalog (decrypting the stored names). rustic calls `read_full(Index, id)` for each, Graviton fetches them (G-steps in reverse, see R7), rustic decrypts them and builds its **in-memory index**: about 55–85 bytes per blob, so a 500 GB library needs well under 50 MiB (spike section 4). rustic caches index and snapshot files locally (encrypted) so this is fast next time.

### R5. Find the snapshot and the file

Graviton reads the head ref → the signed commit object → verifies its signature → restic snapshot id. rustic reads the snapshot → root tree id. It looks the tree blob up in the index (→ pack, offset, length), reads it, decrypts it, finds `Documents`, reads that tree, finds `contract.pdf` and its list of about 40 blob ids.

### R6. Plan reads

For each blob, the index gives pack id, offset and length. rustic sorts and **coalesces** them: neighbouring blobs in the same pack become one large range read (spike: a full 124 MiB restore was 4 range reads). It calls `read_partial(Pack, id, offset, length)`.

### R7. Graviton reads a byte range

The adapter maps `(Pack, id)` to the object id and asks the store for bytes `offset … offset + length`:

1. Which **stripes** contain this range? With 1 MiB stripes, a 3 MiB range touches 3 or 4 stripes.
2. Within each stripe, which **data pieces**? Bytes 0–256 KiB of a stripe are in shard 0, the next 256 KiB in shard 1, and so on.
3. Fetch those pieces from the nodes that hold shards 0–3, as verified range reads (16 KiB bao groups, each checked against the root from the catalog).
4. If a node is offline or a check fails: fetch the same stripe range from **any 4** of the other shards and decode with reed-solomon-simd. A failed check is recorded against that node.
5. Cut the exact bytes out and hand them back to rustic.

### R8. rustic decrypts, verifies and writes

For every blob in the returned range rustic checks the **MAC** (detects any tampering), decrypts, decompresses and checks that the **SHA-256 equals the blob id**. Then it writes the bytes at the right offset of `contract.pdf` and finally restores times and permissions.

### Three independent integrity checks

| Check | Catches | Done by |
|---|---|---|
| bao range proof against the shard root | a node serving wrong or rotten bytes; tells **which** node | Graviton, per 16 KiB |
| BLAKE3 hash of the whole object | a wrong reconstruction (when a full object is read) | Graviton |
| Poly1305 MAC + SHA-256 blob id | anything that slipped through, including our own bugs | rustic |

Corrupted data is never written to the target file: either another set of shards gives the right bytes, or the restore stops with an error that names the object.

## Part C: Repair, prune and the escape hatch in one paragraph each

**Repair.** The repair agent holds only K2 (key-hierarchy.md §5). It reads the catalog, notices that a node lost its shards, fetches any 4 shards of each affected stripe, re-encodes the missing ones, uploads them to another node and appends a catalog segment. It never sees a restic key, so it cannot decrypt a single blob.

**Prune.** rustic's prune decides which packs are no longer needed and calls `remove`. Graviton turns that into **tombstones** that the nodes execute only after the grace period (7 days in the prototype), so a compromised device cannot destroy older backups immediately. rustic's default two-phase prune already expects delayed deletion (spike section 2).

**Escape hatch (D7).** Graviton can reassemble every object into a plain directory in restic layout (`config`, `keys/`, `data/`, `index/`, `snapshots/`). With the escape-hatch password from the library secret (key-hierarchy.md §4), stock `restic check` and `restic restore` work without any Graviton code.
