# Shard Format and Node Protocol

> Version 0.3, December 2026 (v0.2: write threshold as a per-library security level, decided 2026-12-04; v0.3: details settled by the M2 implementation, listed in §12). M1 spec, part of [prototype-plan.md](prototype-plan.md). Implements rules D1–D5 and D9 from [architecture-risks.md](architecture-risks.md) and spike findings 1–4 from [spike-results.md](spike-results.md). Keys and signers: [key-hierarchy.md](key-hierarchy.md). Walkthrough: [data-path.md](data-path.md).

**These are the irreversible parts.** Everything a node stores and everything a catalog entry refers to follows this document. Prototype repositories are throwaway, but the formats are meant to stay.

## TL;DR

- Objects are named by **opaque 32-byte ids** (keyed BLAKE3). Nodes never learn restic file types, restic ids or file names.
- Two storage classes, chosen **per object** and written into every shard: **replicated** (k = 1, n = 3, for objects up to 256 KiB) and **erasure-coded** (prototype default 4-of-8, 1 MiB stripes, `reed-solomon-simd`).
- Every shard is a self-describing file: a 128-byte header (D2) plus body. A **BLAKE3/bao root** over the whole file is the shard's identity in the catalog; ranges are verified in 16 KiB groups.
- Nodes are **ed25519 public keys** (D9). Every request is signed by the caller; every challenge answer is signed by the node.
- Node protocol: HTTP, `/v1/` prefix, handshake with version and capabilities (D5). Shards are immutable; removal only through **signed tombstones with a grace period**.
- Mutable state is only **signed references** with monotonic counters (D4). A Graviton **commit** is a restic snapshot (anchor) plus a signed commit object (spike finding 3).

## 1. Conventions

- Byte order: little-endian for binary headers.
- Hash: BLAKE3, 32 bytes, unless stated. Domain separation through BLAKE3 `derive_key` contexts of the form `"aureka graviton 2026-12 <purpose>"`.
- Structured data (signed objects, catalog, refs, API bodies): **deterministic CBOR** (RFC 8949 section 4.2.1), with integer map keys. Decoders ignore unknown keys (D5).
- Signatures: ed25519 over `"graviton/v1/<purpose>" ‖ 0x00 ‖ cbor_bytes`. The purpose string is listed for each signed structure below.
- Signed structures travel as `Signed { 0: payload bytes, 1: signature }`. The payload is a byte string holding the CBOR exactly as it was signed. Receivers verify those bytes and store and forward them unchanged; they never re-encode. That way a structure with fields unknown to the receiver stays valid.
- The integer map keys of every structure are defined in `crates/graviton-proto` (signed structures, API bodies) and `crates/graviton-core/src/catalog.rs` (catalog). Pinned encodings in the tests guard them. The sketches below show names only.
- Ids in URLs and logs: lowercase hex. Human-facing node ids (pairing strings): `gn1-` + base32 (RFC 4648, lowercase, no padding) of the public key.

## 2. Identifiers

| Id | Size | Definition | Seen by nodes |
|---|---|---|---|
| **Node id** | 32 B | ed25519 public key of the node (D9). Addresses are resolved separately (address book per transport). | yes |
| **Device id** | 32 B | ed25519 public key of a device's signing key (key-hierarchy.md §7). | yes (as caller) |
| **Library id** | 32 B | `derive_key("… library id", genesis_admin_public_key)`. Binds the id to the library's first admin key, so nodes need no trust-on-first-use (key-hierarchy.md §6). | yes |
| **Object id** | 32 B | Keyed BLAKE3, see 2.1. | yes |
| **Shard key** | – | `(library id, object id, shard index)`. Unique on a node. | yes |
| **Locator** | 32 B | `derive_key("… locator", account_public_key)` (key-hierarchy.md §3). | yes |

### 2.1 Object ids

Object ids must be deterministic (idempotent uploads, D8), opaque to nodes, and different per library.

```
engine object:    id = BLAKE3_keyed(naming_key,  "engine" ‖ 0 ‖ engine_name ‖ 0 ‖ file_type ‖ 0 ‖ engine_id)
graviton object:  id = BLAKE3_keyed(naming_key,  "graviton" ‖ 0 ‖ kind ‖ 0 ‖ BLAKE3(ciphertext))
catalog object:   id = BLAKE3_keyed(catalog_key, "catalog" ‖ 0 ‖ hex(writer_id) ‖ 0 ‖ BLAKE3(ciphertext))
```

- Every label is followed by one zero byte, so that no two label lists give the same input. Labels are ASCII and contain no zero byte; the last field is always 32 bytes.
- `naming_key` is derived from the library secret, `catalog_key` from the repair/verify key K2 (key-hierarchy.md §4–5). The repair agent can therefore name the catalog segments it writes without holding the library secret.
- `engine_name` is `"restic"` for rustic_core. `file_type` is restic's (`config`, `key`, `snapshot`, `index`, `pack`), `engine_id` the restic id (32 bytes).
- The **original engine name** of an object is kept in the catalog, encrypted with the content key (§9), so that `list` can be answered without exposing it to nodes or the repair agent.

## 3. Storage classes and stripe layout

| Class | Code | k / n | Stripe size | When (prototype) |
|---|---|---|---|---|
| Replicated | 1 | 1 / 3 | 0 (= whole object) | objects ≤ 256 KiB: most index and snapshot files, refs targets, catalog, keyring, keysets, commits |
| Erasure-coded | 2 | 4 / 8 | 1 MiB | all larger objects (packs, large index files) |

Parameters are per object and recorded in each shard header. A later object may use other values (e.g. 6-of-12 across tiers, or smaller stripes for files on demand); readers never assume a global setting (D2).

### 3.1 Erasure-coded layout

Given object length `L`, stripe size `S` and `k`:

- Piece size `p = S / k`. `S` must be a multiple of `64 · k`, so every piece is 64-byte aligned (`reed-solomon-simd` requires an even number of bytes; 64 keeps SIMD paths fast).
- Number of stripes `m = ⌈L / S⌉`. The last stripe holds `r = L − (m − 1)·S` bytes and uses the smaller piece size `p_last = roundup(⌈r / k⌉, 64)`; it is zero-padded to `k · p_last`.
- Within stripe `s`, data piece `j` (0 ≤ j < k) is the contiguous byte range `[s·S + j·p_s, s·S + (j+1)·p_s)` of the object, where `p_s` is the piece size of that stripe. Recovery pieces `k … n−1` are computed by the codec from the k data pieces of that stripe.
- **Shard `i`** body = piece `i` of stripe 0 ‖ piece `i` of stripe 1 ‖ … ‖ piece `i` of stripe `m−1`. Body length `(m − 1)·p + p_last`.
- **Byte `b` of the object** lives in stripe `s = ⌊b / S⌋`, piece `j = ⌊(b mod S) / p_s⌋`, at body offset `s·p + ((b mod S) mod p_s)` of shard `j`.

The code is systematic: shards `0 … k−1` contain the object bytes unchanged, so reads normally need no decoding. A range read touches only the stripes it overlaps; decoding (when data shards are missing) is done per stripe from any `k` shards. This is what makes byte-range reads across stripes cheap (spike finding 2).

### 3.2 Replicated layout

Shard body = the whole object. Shard indexes `0 … n−1` are the copies. Same header, same bao root mechanics.

### 3.3 Codec ids

| Id | Codec | Notes |
|---|---|---|
| 0 | none | replicated class only |
| 1 | Reed–Solomon over GF(2^16), as implemented by `reed-solomon-simd` 3.x | Up to 32,768 original and 32,768 recovery shards. Encoding pinned by test vectors in the repository; a later library version that changes output gets a new codec id. |

## 4. Shard file format (rule D2)

A shard file on a node is `header (128 bytes) ‖ body`.

| Offset | Size | Field | v1 value / meaning |
|---|---|---|---|
| 0 | 4 | magic | `"GRVS"` |
| 4 | 2 | format version | 1 |
| 6 | 2 | header length | 128 (readers skip unknown trailing header bytes) |
| 8 | 32 | library id | §2 |
| 40 | 32 | object id | §2.1 |
| 72 | 1 | storage class | 1 replicated, 2 erasure-coded |
| 73 | 1 | codec id | §3.3 |
| 74 | 2 | k | |
| 76 | 2 | n | |
| 78 | 2 | shard index | 0 … n−1 |
| 80 | 4 | stripe size S | 0 for replicated |
| 84 | 8 | object length L | |
| 92 | 1 | hash algorithm id | 1 = BLAKE3 bao |
| 93 | 1 | chunk group log | 4 (= 16 × 1 KiB = 16 KiB groups) |
| 94 | 2 | flags | 0, reserved |
| 96 | 32 | reserved | zero |

The header is not encrypted: it contains no content information beyond what the shard size already shows. It is covered by the bao root (§5), so it cannot be changed unnoticed.

**Compatibility rule (D5):** a node stores and serves any shard whose magic it knows, without interpreting more than the header fields it needs (library id, object id, shard index, hash algorithm). New nodes keep reading old versions forever.

## 5. Integrity: bao roots

- For every shard the writer computes the **bao root**: the BLAKE3 tree hash over the complete shard file (header and body), with chunk groups of 16 KiB (`bao-tree` crate, chunk group log 4).
- The root is stored in the catalog (§9) and announced in the upload request. The node recomputes it and refuses the shard on mismatch.
- The node keeps a bao **outboard** (the tree's inner hashes) next to the shard: about 64 bytes per 16 KiB group, 0.4 % overhead. With it, the node can answer any range request with a **verifiable slice**.
- Readers verify every range they receive against the root before using it, at 16 KiB granularity. A failed verification is attributed to the node that served it.
- Additionally the catalog keeps `object_hash = BLAKE3(object bytes)` for whole-object reads, repair and the escape-hatch export.

## 6. Placement

Placement is a **pure function**, unit-tested, with no network access:

```
place(object_id, k, n, candidates: [(node_id, tier, healthy, free_bytes)], limits) -> [node_id; n]
```

- Candidates are ordered by **rendezvous hashing**: score = `BLAKE3(object_id ‖ node_id)`, highest first. This spreads load evenly and keeps placements stable when nodes are added.
- Shards `0 … n−1` are assigned in score order, round-robin, while respecting `limits`:
  - `max_per_node` (prototype: 2 for 4-of-8 on 4 nodes, so any 2 nodes may be offline);
  - `max_per_tier = n − k` (tier principle: no tier may be required). In the prototype all nodes are tier Friends and this limit is not reachable; the signature is tier-aware already.
- Unhealthy or full nodes are skipped. If the limits cannot be met with the healthy candidates, the function returns the best partial placement and the caller decides (§7.4: the library's security level sets how many shards a write needs).

## 7. Node protocol

### 7.1 Transport and authentication

- HTTP/1.1 or HTTP/2. Prototype transport: the node listens only on its tailnet interface (or the container network). Confidentiality on the wire comes from the transport (WireGuard); the protocol itself never relies on it, so other transports (iroh/QUIC, HTTPS to the Cloud tier) can carry it unchanged (D9).
- **Every request is signed by the caller** with these headers:

| Header | Content |
|---|---|
| `Graviton-Caller` | caller's public key (device, node, repair agent or account key), hex |
| `Graviton-Time` | Unix seconds; the node accepts ± 300 s |
| `Graviton-Nonce` | 16 random bytes, hex; the node rejects repeats within the time window |
| `Graviton-Body-Hash` | BLAKE3 of the request body, hex (empty body: hash of empty string) |
| `Graviton-Signature` | ed25519 signature, purpose `request`, over CBOR `[method, path_and_query, target_node_id, time, nonce, body_hash]` |

  Including the target node id stops a request from being replayed against another node. Checks run in this order: time, signature, nonce, permission, then the request itself. An unauthenticated caller therefore learns nothing about what a node stores. For streamed uploads the node checks the body hash after receiving and before committing.
- **Who may call:** a node accepts requests from (a) keys on its local **pairing allow-list** (Friends, set up with the pairing string) and (b) keys listed in the member list of a library it hosts (key-hierarchy.md §6), for that library only. Exceptions, authorized by signatures inside the body: `GET /v1/locators/…` and later versions of a member list (needed for recovery on a new device, §7.3). The **first** member list of a library must come from a key on the allow-list. Otherwise anyone who reaches the node could create a library and fill the disk.

### 7.2 Handshake and versioning (D5)

`POST /v1/hello`, body `{ versions: [1], capabilities: [...], nonce: 32 B }`.

Response, signed by the node (purpose `hello`): `{ version: 1, capabilities: [...], node_id, nonce, time, quota: {...} }`.

- Proves that the node holds the private key of the node id the client expects (D9). A client that reaches an address answering with a different node id stops.
- `capabilities` are strings, e.g. `shards`, `challenge-bao`, `tombstones`, `refs`, `locators`. Unknown ones are ignored. New behaviour is introduced as a new capability; incompatible changes get a new path prefix (`/v2/`), and nodes keep serving `/v1/`.
- Protocol version 1 is the first message ever sent. There is no unversioned endpoint.

### 7.3 Endpoints (v1)

| Method and path | Purpose | Authorized caller |
|---|---|---|
| `POST /v1/hello` | handshake | any allowed caller |
| `GET /v1/status` | quota, used bytes per library, version | any allowed caller |
| `PUT /v1/libraries/{lib}/members` | register a library or update its member list (signed by admin, §7.6) | register: allow-listed caller; update: signature in body |
| `GET /v1/libraries/{lib}/members` | current member list | member |
| `PUT /v1/shards/{lib}/{obj}/{idx}` | store a shard; header `Graviton-Bao-Root` | writer, repair |
| `HEAD /v1/shards/{lib}/{obj}/{idx}` | exists? size and root | member |
| `GET /v1/shards/{lib}/{obj}/{idx}?offset=&length=&verified=1` | read a byte range of the shard file; with `verified=1` as bao slice (range widened to 16 KiB groups) | member |
| `GET /v1/shards/{lib}?after=&limit=` | list shard keys with size and root, paged | member |
| `POST /v1/challenges` | storage proof, §7.5 | member, paired verifier |
| `POST /v1/tombstones` | request removal, §7.6 | writer (objects), repair (shards) |
| `GET /v1/tombstones/{lib}` | pending tombstones with execution time | member |
| `POST /v1/tombstones/{lib}/{tid}/cancel` | cancel a pending tombstone | writer, admin |
| `GET /v1/refs/{lib}` | list refs with counters | member |
| `GET /v1/refs/{lib}/{name}` | newest version of a ref | member |
| `PUT /v1/refs/{lib}/{name}` | store a new version, §8 | the ref's single writer |
| `GET /v1/locators/{locator}` | newest account ref for a locator, §8.3 | any caller on the transport |
| `PUT /v1/locators/{locator}` | store a new account ref | signature in body |

Errors: JSON `{ code, message }` with HTTP status 400 (malformed), 401 (signature, time or nonce), 403 (not authorized for this library or action), 404, 409 (immutable shard exists with other content; ref counter not higher), 413 (quota), 422 (bao root mismatch), 426 (version not supported).

### 7.4 Shard semantics

- **Immutable.** `PUT` of an existing shard key with the same root returns 200 (idempotent); with another root 409. There is no overwrite.
- **Write success** (client side) depends on the library's **security level** (decided 2026-12-04: configurable, per library, shown in the settings):

  | Level | Erasure-coded object counts as stored at | Replicated object | 4-of-8 example | Behaviour with one of 4 nodes down |
  |---|---|---|---|---|
  | **Standard** (default) | `k + 2` shards | 2 of 3 | 6 of 8 | backup completes, library shows "degraded" until repair places the missing shards |
  | **Strict** | all `n` shards | 3 of 3 | 8 of 8 | backup waits for the node (resumable, D8) and reports "waiting" instead of success |

  In both levels the stored shards must respect the placement limits, and missing shards are queued for repair. A level below `k + 2` is deliberately not offered: with `k + 1` a single further node loss could leave data with exactly `k` shards and no margin for a bad shard. The level is client policy, not a format field, so it can change at any time without touching stored data.
- **Upload order** for one backup: data objects → engine index → engine snapshot → commit object → catalog segment → refs (data-path.md G8). A crash leaves unreferenced objects, never dangling refs.
- **Quota** per library on each node. A full node answers 413; the client places elsewhere.

### 7.5 Storage challenges

Request (`POST /v1/challenges`):

```
{ lib, obj, idx, groups: [u64; 1..=16], nonce: 32 B, deadline_ms }
```

`groups` are 16 KiB chunk-group indexes chosen at random by the verifier.

Response, signed by the node (purpose `challenge`):

```
{ lib, obj, idx, root, groups, nonce, slice_hash: BLAKE3(slice), time, node_id } + slice (bao slice for the groups)
```

The verifier checks the slice against the **root from its own catalog** (not the node's claim), the signature, the nonce and the deadline. Because the groups are random and the node cannot know them in advance, a node that dropped part of a shard fails with high probability. The signed answer makes a failure (or a success) **provable to a third party**, which later feeds reputation; the protocol carries no credit semantics (architecture-risks 9.5). Prototype: 4 groups per shard per check, deadline 10 s.

### 7.6 Tombstones (no delete on request)

```
Tombstone {
  lib, target: Object(obj) | Shard(obj, idx),
  reason: "prune" | "repair-replaced" | "library-delete",
  created, not_before, signer
}  signed, purpose "tombstone"
```

- `Object` targets require a signer with role writer; `Shard` targets a signer with role writer or repair.
- The node executes a tombstone at `max(not_before, received_at + grace)`. Grace is **node policy** (prototype: 7 days); a client cannot shorten it.
- Until then the shard is still served and listed as pending. Any writer or the admin can **cancel**. A cancelled tombstone stays cancelled when the same signed bytes arrive again; removing the object after all takes a new tombstone. The owner's agent lists pending tombstones regularly and warns about unexpected ones (ransomware on one device).
- Member list updates are signed by the library admin key (purpose `members`) and stored by `PUT /v1/libraries/{lib}/members` (key-hierarchy.md §6).

## 8. Signed references (rule D4)

### 8.1 Format

```
SignedRef {
  scope: Library(lib) | Locator(locator),
  name,                    // e.g. "head/<device id>", "catalog/<writer id>"
  counter: u64,            // strictly increasing per (scope, name)
  target: { obj, object_hash },
  hints: [node_id],        // where replicas of the target were placed
  time,
  signer                   // public key
}  signed, purpose "ref"
```

- **Single writer per ref.** The writer's id is part of the name; the node accepts a new version only if `signer` is that writer, the writer is in the current member list with a suitable role, and `counter` is higher than the stored one (equal counter with identical bytes: 200).
- **Prototype refs:** `head/<device id>` (role writer), `catalog/<writer id>` (writer or repair), `keyset` and `vault` (library admin key). The member list is a signed object with its own counter, handled the same way.
- Refs are stored on **every** Friends node (later: Friends and Cloud only, never Peoples-only). Publishing counts as done at two nodes (one if there is only one) for level Standard and at all nodes for Strict. Nodes that missed a version get it with the next backup.

### 8.2 Rollback protection

The client stores the highest counter it has accepted for each ref in its local state. A node that serves an older, validly signed version is ignored for that ref and reported. Readers ask all reachable nodes and take the highest valid counter.

Known limit: a **fresh device** (recovery) has no stored counters and trusts the highest version it can find. This is acceptable for Friends nodes (partially trusted, threat model) and is why mutable refs never live only on Peoples nodes.

### 8.3 Account ref and locator

Under a locator (§2) nodes store one `SignedRef` with scope `Locator`, name `account`, signed by the **account key** (key-hierarchy.md §8). The node checks `locator == derive_key("… locator", signer)` and the counter. The target is the account keyring object; `hints` name the nodes holding its replicas. This is the only entry point a recovering device needs.

## 9. Catalog

The catalog says, for every object of a library, how it is stored and where its shards are. It is what makes restore and repair possible without asking any central service.

### 9.1 Entries

```
ObjectAdded  { obj, class, codec, k, n, stripe_size, length, object_hash,
               engine_name_ct }        // engine name, encrypted with the content key
ShardPlaced  { obj, idx, node_id, root }
ShardLost    { obj, idx, node_id }      // verified missing or failed challenge
ObjectRemoved{ obj, tombstone_id }
```

- `engine_name_ct` is the only content-key-encrypted field. The repair agent (K2 only) sees ids, sizes, parameters and locations, never names.
- A shard location is valid if a `ShardPlaced` exists without a later `ShardLost` for the same `(obj, idx, node_id)`. Several valid locations for one shard index are allowed (e.g. during repair).

### 9.2 Segments, manifests, writers

- Entries are written in **catalog segments**: CBOR lists, encrypted with K2 (XChaCha20-Poly1305), stored as replicated objects with catalog ids (§2.1).
- Each writer (each device, the repair agent) keeps its own **catalog manifest**: the list of its segment ids and hashes, also encrypted with K2 and replicated, pointed to by its ref `catalog/<writer id>`.
- The full catalog is the **union of all writers' segments**. Because writers only add facts (the 2P-set rule in 9.1), merging needs no coordination. The owner device compacts from time to time (one full segment, new manifest, old segments tombstoned).

## 10. Graviton objects and commits

### 10.1 Encrypted Graviton objects

Graviton's own objects (commits, catalog segments and manifests, library vault, keyring, keysets) are encrypted before they enter the object layer:

```
"GRVO" ‖ version (u16) ‖ kind (u16) ‖ nonce (24 B) ‖ XChaCha20-Poly1305 ciphertext
AAD = "graviton/v1/object" ‖ kind ‖ library id (or locator for account objects)
```

Version and kind are little-endian, in the header and in the AAD. Kinds: 1 commit, 2 catalog segment, 3 catalog manifest, 4 vault.

The key depends on the kind: content key (commits), K2 (catalog), vault key (library vault), keyring key (account keyring), none for the outer layer of keysets, which carry their own per-recipient wrapping (key-hierarchy.md §7).

### 10.2 Commit object (spike finding 3)

Every Graviton commit is anchored by a **plain restic snapshot** (keeps data alive for any prune, keeps the escape hatch) plus this signed object:

```
Commit {
  lib, device_id, counter,          // counter = the head ref counter that publishes it
  parents: [commit obj id],
  engine: "restic",
  snapshot_id, tree_id,             // restic ids, 32 B each
  time
}  signed by the device key, purpose "commit"; then encrypted with the content key
```

- The restic snapshot may carry `parents` as a hint; it is never trusted from there. If a stock tool rewrites the snapshot (dropping unknown fields, new id), the commit no longer matches and the client reports it.
- `head/<device id>` points to the newest commit object of that device. In the prototype there is one writing device; multiple heads and merges are the sync layer's job later, and the format already allows them.

## 11. Open points

- **Stripe size for files on demand.** 1 MiB stripes at 4-of-8 mean 256 KiB pieces. Hydrating a small file reads at least one piece per involved data shard. Fine for backup; to be measured before files on demand (per-object parameter, reversible).
- **Catalog growth.** Union of append-only segments is simple; compaction rules are only sketched. Reversible, but the entry types in 9.1 are format.
- **Independent check of the format.** The pinned test values come from our own code. A second implementation, even a small script, should confirm them before the formats are frozen for real data.

## 12. Implementation status and changes in v0.3

Implemented in M2: everything above except the parts listed here.

| Not yet implemented | Planned |
|---|---|
| Locators and account refs (§8.3), keyring and keyset objects | M3 |
| Repair: placing missing shards, repair agent as catalog writer | M4 |
| Catalog compaction (§9.2) | open |

Settled during M2, all of them format or protocol: zero bytes between the labels of object ids (§2.1), `Signed` as wire form (§1), order of checks (§7.1), first member list only from an allow-listed caller (§7.1), `node_id` in challenge answers (§7.5), cancelled tombstones stay cancelled (§7.6), publish threshold for refs (§8.1), numbers of the object kinds (§10.1).
