# Key Hierarchy

> Version 0.3, December 2026 (v0.2: Michael's answers of 2026-12-04: hybrid post-quantum wraps, 24-word recovery code, ARK on devices with the paper kit optional for private users; v0.3: admin key removed from the library vault, §4). M1 spec, part of [prototype-plan.md](prototype-plan.md). Implements rules K1–K4 and the account keyring / organization recovery key from [architecture-risks.md](architecture-risks.md) section 9.6 (decision 7, confirmed 2026-12-02). Uses the formats in [protocol-shards.md](protocol-shards.md). Walkthrough: [data-path.md](data-path.md).

## TL;DR

- **One secret to recover:** the random **account root key** (ARK, 256 bit). It lives on the user's devices, so private users never have to handle a key. The optional printed recovery kit holds it as **24 words** plus nothing else (K3): no password, no node list.
- **Post-quantum from the start:** all public-key wraps use the hybrid KEM **X-Wing (X25519 + ML-KEM-768)**. Everything else is symmetric.
- Each library has a random **library secret** (LS). Everything a library needs is derived from it or stored encrypted next to it. The restic master key is random (made by rustic at init) and stored wrapped; rustic is opened with it directly, so there is **no scrypt on the normal path** (spike finding 5).
- Devices get libraries through **wraps to their own public key** (K1). A stolen device exposes the libraries it was given, not the account.
- **Reading and writing are separate (K4).** Encryption decides who can read; ed25519 signatures checked by nodes decide who can write, publish refs or request deletion. A library's member list is signed by its admin key.
- **Repair/verify capability (K2)** is a separate random key. It reads the catalog (where shards are, their hashes) and can repair, but cannot decrypt any content.
- Discovery after total device loss: ARK → account key → **locator** → any known node → account keyring → libraries.

## 1. Overview

```
 Recovery kit (paper)                     Device (OS keystore)
 ┌──────────────────┐                     ┌──────────────────────────────┐
 │ ARK (256 bit)    │                     │ device signing key (ed25519) │
 │ format version   │                     │ device KEM key (X-Wing)      │
 └────────┬─────────┘                     │ cached: ARK (primary only),  │
          │ derive                        │         LS per library        │
          ▼                               └──────────────┬───────────────┘
 ┌──────────────────────────────┐                        │ unwrap
 │ account key (ed25519) ──► locator                     │
 │ keyring key (XChaCha20)       │                        │
 └────────┬─────────────────────┘                        │
          │ decrypts                                      │
          ▼                                               ▼
 ┌──────────────────────────────┐       ┌───────────────────────────────┐
 │ Account keyring (object)     │       │ Library keyset (object)        │
 │  per library: LS, admin key, │       │  LS wrapped per device         │
 │  library id, name, node hints│       │  (+ org recovery key, company) │
 └────────┬─────────────────────┘       └───────────────┬───────────────┘
          └───────────────────┬──────────────────────────┘
                              ▼
               Library secret LS (256 bit)
     ┌──────────────┬─────────┴────────┬──────────────────────┐
     │ derive       │ derive           │ derive               │ library vault (random, encrypted)
     ▼              ▼                  ▼                      ▼
 naming key    content key     escape-hatch password   restic master key (64 B)
 (object ids)  (commits,       (stock restic key file) K2 repair/verify key
               catalog names)

 The admin signing key is not in the vault (§4).
```

## 2. Primitives

| Purpose | Primitive | Crate (prototype) |
|---|---|---|
| Hashing, KDF, keyed hash, Merkle tree | BLAKE3 (`derive_key`, `keyed_hash`), bao | `blake3`, `bao-tree` |
| Signatures | ed25519 | `ed25519-dalek` |
| Public-key wrapping | HPKE (RFC 9180), base mode, KEM **X-Wing** (X25519 + ML-KEM-768, hybrid), HKDF-SHA256, ChaCha20-Poly1305 | `x-wing` (on `ml-kem`) with an RFC 9180 key schedule; crate choice reviewed before real data (§11) |
| Graviton objects | XChaCha20-Poly1305, random 24-byte nonce | `chacha20poly1305` |
| Engine content | restic format: AES-256-CTR + Poly1305-AES; scrypt only in restic key files | `rustic_core` |
| Randomness | OS CSPRNG | `getrandom` |

All derivations use `BLAKE3::derive_key(context, input_key)` with contexts `"aureka graviton 2026-12 <purpose>"`; below they are written as `KDF("<purpose>", key)`.

## 3. Account root key (ARK)

- 32 bytes from the OS CSPRNG, created at account setup. Never derived from a password.
- **Decided 2026-12-04:** stored on the user's **primary device(s)** in the OS keystore (Windows Credential Manager / DPAPI in the prototype) by default. Private users never see or type a key during normal use. Secondary devices do not need it.
- Additional, optional copies (§8.4): the printed recovery kit (offered at setup, required for company accounts) and, later, Friends recovery.
- Derived keys:

| Key | Derivation | Used for |
|---|---|---|
| account key (ed25519 seed) | `KDF("account signing", ARK)` | signs the account ref under the locator; acts as caller identity during recovery |
| keyring key | `KDF("account keyring", ARK)` | encrypts the account keyring object |
| locator | `KDF("locator", account public key)` | public lookup key on nodes (protocol-shards.md §8.3) |

The ARK is high-entropy, so recovery needs no slow password hash. Losing both the recovery kit and all primary devices loses the account; that is the documented trade-off of decision 7.

## 4. Library secret (LS) and what hangs off it

Created at library creation, 32 bytes random.

**Derived from LS** (cannot be rotated without a new library):

| Key | Derivation | Used for |
|---|---|---|
| naming key | `KDF("object naming", LS)` | object ids (protocol-shards.md §2.1) |
| content key | `KDF("content", LS)` | Graviton objects with content: commit objects, engine names in the catalog |
| escape-hatch password | base32 of `KDF("restic password", LS)` | the one stock restic key file in the repository (`keys/`); lets stock `restic` open a reassembled repository (D7) |

**Random, stored in the library vault** (rotatable):

| Key | Created by | Used for |
|---|---|---|
| restic master key (64 B) | rustic at `init` (repository key file written with the escape-hatch password) | opening the repository with `Credentials::Masterkey`, no scrypt |
| K2 repair/verify key (32 B) | Graviton | catalog encryption; `catalog_key = KDF("catalog naming", K2)` (§5) |

The **library vault** is a Graviton object (replicated, kind `vault`) encrypted with `KDF("vault", LS)` and published through the library ref `vault` (signed by the admin key). Rotating K2 writes a new vault.

**The admin signing key is not in the vault** (changed in v0.3). Every enrolled device has LS and can read the vault, so a stolen device could have rewritten the member list and removed all others. The admin key is random, lives in the OS keystore of primary devices, and is backed up in the account keyring (§6, §8.1).

Why the restic key stays random and not derived: rustic creates it at init, and keeping the restic repository a normal restic repository is the escape hatch. Recovery can still reach it two ways: from the vault, or with the escape-hatch password through the restic key file (scrypt, recovery only).

## 5. K2: repair/verify capability

- Holder can: decrypt the catalog (object ids, sizes, EC parameters, shard locations, bao roots), read and challenge shards, re-encode missing shards from any k others, upload them, write its own catalog segments and ref `catalog/<agent id>`, and tombstone **shards** it has replaced.
- Holder cannot: decrypt any engine object or Graviton content object, learn file or object names (`engine_name_ct` is encrypted with the content key), sign commits or heads, tombstone **objects**.
- Delegation: the owner gives the repair agent K2 (HPKE-wrapped to the agent's KEM key) and adds the agent's signing key to the member list with role `repair`. In the prototype the agent is a separate node container; later the Cloud tier (decision 2).
- Revocation: remove the agent from the member list (nodes stop accepting its writes immediately), rotate K2 (new vault, catalog re-encrypted on next compaction).
- Leaks to the agent: object sizes, counts and shard locations. Accepted for an "honest but curious" party (architecture-risks, K2).

## 6. K4: write capability and the member list

Signing keys decide what nodes accept. Encryption is never used for that.

```
MemberList {
  lib, counter,
  admin: public key,                    // current admin
  admin_chain: [ {old, new, sig_by_old} ], // rotations since genesis; sig_by_old:
                                        // purpose "admin-rotation" over [lib, old, new]
  members: [ { key, role: writer | repair | account, added } ]
}  signed by the current admin key, purpose "members"
```

- **Library id** = `KDF("library id", genesis admin public key)`. A node receiving the first member list for a library checks that the genesis key (the first element of `admin_chain`, or `admin` if empty) hashes to the library id. No trust on first use; any later list must have a higher counter and a valid chain.
- There is no device label in the list, because nodes can read it. Device names belong into encrypted objects.
- Roles: `writer` (devices: shards, objects, own head and catalog refs, object tombstones), `repair` (§5), `account` (the account key: same rights as writer, used only during recovery until a new device key is enrolled).
- The **admin key** is held by the owner's primary devices and in the account keyring, so recovery restores it.
- Removing a device from the list stops its writes, ref updates and tombstones on all nodes as soon as they receive the new list.

## 7. Devices: enrollment and wrapping (K1)

Each device has:

- a **signing key** (ed25519), whose public key is the device id;
- a **KEM key pair** (X-Wing) for HPKE;

both created on the device and kept in the OS keystore (prototype: Windows Credential Manager, DPAPI-protected; later Android Keystore, macOS Keychain).

A **library keyset** (replicated Graviton object, kind `keyset`, one current version per library, published through the library ref `keyset` signed by the admin key) contains one entry per recipient:

```
KeysetEntry { recipient: device id | org recovery key id, kem_id, enc, wrapped_LS }
```

`wrapped_LS` is LS sealed with HPKE to the recipient's KEM public key, with `info = "graviton/v1/keyset" ‖ library id`.

**Enrolling a device** (prototype: second machine or a fresh VM): the device shows its public keys as a pairing string; a primary device adds a keyset entry for it and adds its signing key to the member list as `writer`. A device only gets the libraries it is enrolled in.

**Organization recovery key** (decision 7, company libraries only): an extra keyset recipient **from library creation**, marked visibly in the UI, never on private libraries. The format supports it now; the prototype does not implement the admin side.

## 8. Account keyring, recovery kit and locator (K3)

### 8.1 Account keyring

A replicated Graviton object (kind `keyring`), encrypted with the keyring key, pointed to by the account ref under the locator:

```
Keyring {
  format, counter,
  libraries: [ { lib, name, LS, admin_signing_key, org: bool, node_hints: [node_id] } ]
}
```

It holds the library secrets directly (the ARK "wraps the keys of all libraries", architecture-risks 9.6). Node hints are a convenience; they live here, not in the kit.

### 8.2 Recovery kit

Offered at setup and available any time later; **optional for private accounts, required for company accounts** (§8.4). Contents:

- **Recovery code: 24 words (decided 2026-12-04).** 256 bits of ARK plus an 8-bit checksum = 264 bits = 24 words of 11 bits each from a fixed list of 2,048 words. Same security as the 56-character form (the same 256 bits), easier to write down and to type back, and typos are easy to spot because only list words are valid.
  - Word list v1: the BIP-39 English list (well tested: words are unique in their first four letters). A German list can be added later as a second list version.
  - The checksum is **not** BIP-39's SHA-256 checksum but the first 8 bits of `KDF("recovery code v1", ARK)`. It catches typos, encodes the format version (a v2 code fails the v1 check), and stops the words from being accepted by cryptocurrency wallets by mistake.
- Human text: what this is, that it opens all libraries of the account, where to keep it, and that the recovering person needs the address of **one** node (a Friend's).
- No node list, no library list, no password (K3).

### 8.3 Recovery, step by step (demo step 5)

1. User types the 24 words on a fresh machine and the address of one node. The client checks the words and the checksum → ARK.
2. Derive account key and keyring key; compute the locator.
3. Handshake with the node (protocol-shards.md §7.2), `GET /v1/locators/{locator}` → account ref. Verify signature and locator binding.
4. Fetch the keyring object (from that node or the nodes in `hints`), decrypt it → list of libraries with LS and admin key.
5. Per library: fetch member list and refs from the nodes in the library's hints, verify them, derive naming and content keys, read the vault (restic master key, K2).
6. Restore works now, using the account key as caller (role `account`).
7. Enroll the new machine: create device keys, add a keyset entry and a member-list entry (signed with the admin key), publish. From now on it acts as a normal device.

No coordinator, no copied configuration. If the vault cannot be read for some reason, step 5 falls back to the escape-hatch password and the restic key file.

### 8.4 Recovery levels (decided 2026-12-04)

Michael's input: in a professional setting someone will write a code on paper; private users do not care about keys, and making them handle one raises the entry barrier too much. Therefore:

| Account type | ARK on devices | Paper kit (24 words) | Friends recovery (later) |
|---|---|---|---|
| Private | yes (default) | offered, optional | default once available |
| Company | yes | **required** at setup, plus org recovery key for company libraries (§7) | optional |

Consequence to show honestly in the UI: a private user **without** paper kit and without Friends recovery loses the account when **all** devices holding the ARK are lost. The app therefore nudges (without forcing) towards a second device or the paper kit, and shows the recovery state on the status screen.

**Friends recovery** (architecture-risks 9.6, not in the prototype): the ARK is split with Shamir t-of-m (e.g. 2-of-3) and each share is wrapped to one Friend's KEM key (X-Wing). A Friend releases the share only after confirming the request out of band (the user calls them). The share format gets its own Graviton object kind; adding it later needs no change to the formats in this document, because it only adds another copy of the ARK.

This changes decision 7 ("mandatory recovery code") for private accounts: the code becomes optional, the account keyring and organization recovery key stay as confirmed.

## 9. Lifecycle

| Event | What happens | Reversible? |
|---|---|---|
| Device lost or stolen | Remove from member list (stops writes and deletes at once), remove its keyset entry. It can still read what it already had and, with LS, shards it can obtain; **full read revocation = re-encrypt into a new library** (decision 1). | yes |
| Repair agent replaced | Remove from member list, rotate K2. | yes |
| Admin key rotation | New member list with `admin_chain` entry signed by the old key. Library id stays. | yes |
| Paper kit lost, device still there | Print a new kit (same ARK). For real rotation: new ARK, re-encrypt keyring, new locator. | yes |
| All devices holding the ARK lost, and no paper kit or Friends recovery | Account lost (shown as a risk in the app, §8.4). | no |
| ARK compromised | New ARK and keyring; libraries are safe only if LS is rotated too (new libraries). | partly |

## 10. Local key storage (prototype, Windows)

- Device signing and KEM keys, ARK (primary devices), LS per enrolled library, restic master key cache: Windows Credential Manager, protected by DPAPI for the user account.
- The agent process owns all keys; the tray app holds none (architecture-desktop.md).
- rustic's local cache contains only encrypted index and snapshot files; its location is chosen by the agent.
- **State after M2:** the core asks a `SecretStore` for keys. The only implementation so far writes plain files (mode 0600 on Unix), which is not suitable for real data. The OS keystore comes with the agent (M5). The device signing key, LS and the admin key exist; ARK, keyring, keysets, KEM keys and the recovery code follow in M3.

## 11. Decisions of 2026-12-04 and remaining open points

Decided (Michael, 2026-12-04):

1. **Post-quantum wraps: yes, hybrid from the start.** Content is encrypted symmetrically (AES-256, XChaCha20) and is considered safe against quantum computers. The wraps (keysets, K2 delegation, later Friends recovery shares) would otherwise be open to "harvest now, decrypt later". KEM: **X-Wing** (X25519 + ML-KEM-768); an attacker has to break both. The `kem_id` field keeps room for a successor. Before any real user data: review the Rust crates (`x-wing` follows an IETF draft, `ml-kem` implements FIPS 203) and pin a version with test vectors.
2. **Recovery code: 24 words** (§8.2).
3. **ARK on devices by default, paper kit optional for private and required for company accounts** (§8.4).

Still open:

- **Friends recovery** design details (threshold, how a Friend confirms a request). Not needed for the prototype.
- **German word list** for the recovery code, or English only.
