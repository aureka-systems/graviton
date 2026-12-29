# Design Rules

> Rules the specs in this directory refer to as D1–D9 and K1–K4. They keep the backup core swappable and avoid formats that could not be changed once users store data.

## Distribution layer and protocol

**D1 Format-agnostic distribution layer.** The distribution layer stores **opaque, named, immutable objects** plus a small namespace of **signed mutable references**. Operations: put object, get byte range, list by prefix, tombstone, put/get reference. It never parses restic (or any other) content. rustic plugs in in-process through its backend trait; restic or Kopia could plug in through a local REST/S3 shim over the same layer. This one rule turns "replace the core" from a rewrite into a migration.

**D2 Self-describing shards and objects.** Every shard header carries: format version, object id, storage class (replicated or erasure-coded), codec id, k, n, stripe size, shard index, hash algorithm id. Nothing is implied by a global setting. Changing EC parameters or the codec later is then just repair with new parameters.

**D3 Fixed order: encrypt, then erasure-code.** Shards are always made from ciphertext. This keeps repair, audits and server-side spreading (Android offload, Cloud-tier repair) possible without keys.

**D4 Mutable state is minimal, signed and rollback-protected.** Only heads, catalog pointers and member lists are mutable. Single writer per reference, monotonic counter, stored on Friends/Cloud.

**D5 Versioned node protocol from the first message.** Version and capability negotiation in the handshake, unknown fields ignored, old shard formats readable forever by new nodes.

**D6 Our types at the boundary.** `graviton-core` exposes its own types and traits; rustic types do not leak into the agent, CLI, Tauri app, Android bindings or protocol.

**D7 Escape hatch is a test, not a promise.** CI restores a Graviton repository into a plain directory and runs stock `restic check` and `restic restore` on it.

**D8 Resumable, budgeted core API.** Every operation can stop at any point and resume (Android, laptops on battery), and accepts a bandwidth/data budget.

**D9 Nodes are identified by public key.** The catalog, proofs and ledger refer to node ids (ed25519 public keys), never to IP addresses, tailnet names or URLs. Addresses are resolved per transport (Headscale, iroh, S3).

## Keys and capabilities

**K1 Key hierarchy with indirection.** The library master key is never derived from a password. It is wrapped per device and per member.

**K2 Separate repair/verify capability.** It can read placement and shard hashes, audit and re-encode, but not decrypt content. It can be delegated and is part of the catalog format from day 1. The repair agent learns object sizes and shard locations.

**K3 Recovery kit without mutable data.** The kit holds only key material and a format version. Discovery works from a locator derived from the key.

**K4 Write capability separate from read capability.** Nodes accept writes and tombstones only with a signature from a key listed in the library's signed member list. Encryption decides who can read, signatures decide who can write or delete.
