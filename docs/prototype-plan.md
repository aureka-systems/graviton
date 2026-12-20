# Friends Prototype: Plan and Milestones

> Version 0.3, December 2026 (v0.2: test setup on a single PC plus test server blossom, UI stack decided (Tauri 2 + Svelte), decisions 2 and 7 confirmed; v0.3: M0 spike done with a go for rustic_core, see [spike-results.md](spike-results.md); Android left out for now; v0.4: M1 specs drafted, rustic_core wrapped behind our own interfaces). Builds on [threat-model.md](threat-model.md), [evaluation-core.md](evaluation-core.md), [architecture-risks.md](architecture-risks.md) (v0.2) and [architecture-desktop.md](architecture-desktop.md).

## TL;DR

The first prototype proves the core promise on machines we control: **a backup that is encrypted on the device, erasure-coded across 3–4 Friends nodes, survives nodes going offline, is repaired when a node is lost, and restores without any coordinator.** On Windows it comes with a **small, polished tray app** that shows the protection status and lets the user start a backup and restore files.

- **Test setup:** only one PC (Mithra) is available, so the 4 nodes run as **separate containers on Mithra**, each with its own data directory and node key, with simulated network faults (section 2.1). One node and the repair agent move to Michael's existing test server **blossom** in M3 for a real internet path. Nodes are addressed by **public key** (rule D9); the transport is replaceable.
- **Client:** Rust (`graviton-core`) on top of `rustic_core`, own distribution layer: encrypt, then erasure-code with `reed-solomon-simd` (start with **4-of-8, 2 shards per node**, so any 2 of 4 nodes may be offline).
- **Node:** `graviton-node`, a small HTTP shard store that answers **BLAKE3 Merkle challenges** (bao-tree) and never deletes on request, only after a signed, delayed tombstone.
- **Frontends:** a CLI for development and tests, and a **Tauri 2 tray app for Windows** that talks to a background agent.
- **Not in the prototype:** Cloud and Peoples tiers, coordinator, credits, sync, files on demand, Android, sharing.

Rough effort for one developer: **9–12 weeks** including spike and specs (section 5). Estimates are guesses until the spike is done.

## 1. Goal and success criteria

The prototype succeeds when the following demo runs end to end, scripted and repeatable:

1. Back up a folder of about 10–50 GB (mixed: photos, documents, one large VM image) from Mithra to 4 nodes.
2. Switch off any 2 nodes. Restore the whole folder and single files. Byte-identical result.
3. Flip bytes in a shard on one node. `check` reports the node; restore still succeeds and never returns corrupted data.
4. Delete one node's data entirely ("Friend moved away"), add a replacement node. `repair` restores full redundancy (8 of 8 shards) without the owner's content key, using the repair capability (K2) held by a separate repair agent.
5. In a clean environment (Windows Sandbox or a fresh VM on Mithra) with **only the printed recovery kit** and the address of one node: find the repository and restore. No coordinator, no copied config.
6. After a restore, run **stock `restic check` and `restic restore`** on the reassembled repository (rule D7, escape hatch).
7. The tray app shows each of these states correctly (protected, degraded, backing up, restore progress, error) and lets a non-technical user start a backup and restore a file in under a minute.

## 2. Scope

| In | Out (later milestone) |
|---|---|
| Friends tier only, 4 nodes (containers on one PC, one on the test server blossom) | Cloud tier (OpenDAL/S3, Garage), Peoples tier |
| Local container network, optionally Headscale; nodes identified by ed25519 key | iroh, NAT traversal outside the tailnet |
| Snapshot backup of folders, single device writes | Sync (commits, heads, merge), multi-device writing |
| Restore of snapshots and single files | Files on demand (Windows Cloud Files API) |
| Repair and verify capability (K2), delegable to a separate repair agent node | Repair agent on the Cloud tier |
| Recovery kit (K3) with recovery code | Shamir among Friends, hardware tokens, org recovery key |
| Windows tray app (Tauri 2) | macOS/Linux tray polish, Android app |
| CLI for all operations | Coordinator, credits, reputation, matchmaking |
| Unsigned builds for our own machines | Code signing, auto-update, installer polish |

### 2.1 Test setup with one PC

Available hardware today: one Windows PC (Mithra) and two Android devices. The plan therefore does not depend on Friends' machines.

| Setup | What it proves | What it cannot prove | Cost |
|---|---|---|---|
| **A. 4 node containers on Mithra** (Docker Desktop/WSL 2), each with its own volume, ideally on two physical disks | Everything in the demo: EC, offline nodes, bit rot, repair, recovery, challenges, tray app | Real upstream bandwidth, NAT, independent failures (one PC failing takes all nodes) | none |
| **B. A + network simulation** (Toxiproxy or `tc netem` in WSL: latency, 20–40 Mbit/s limit, packet loss, disconnects) | Behaviour behind slow home upstreams, hedged reads, resumable uploads (D8) | Real-world NAT | none |
| **C. B + test server blossom** (Michael's existing server, no client workloads) as a "remote Friend" over Headscale | Real WAN, a node that really is elsewhere, Headscale setup, an always-on repair agent | Home NAT behind CGNAT | none (existing server) |
| ~~**D. Android device as a test node**~~ (dropped 2026-12-03) | – | – | – |

**Decided 2026-12-02:** A and B from M2 on, C with **blossom** in M3 (instead of renting servers). **Decided 2026-12-03:** Android is left out of the prototype entirely for now: no lab node (D), no Android build in the spike. Decision 3 (Android is a client only) stays.

**Formats are built for the full system even if the prototype uses a small part.** Shard headers, node ids, signed references and the key hierarchy follow the specs from M1, so prototype data does not force a format break later. Prototype repositories are still declared **throwaway**: no user data that exists only there.

## 3. Components

```
 Windows (Mithra)                                    Friends nodes (simulated)
┌──────────────────────────────┐                ┌──────────────────────────┐
│ graviton-tray  (Tauri 2)     │                │ graviton-node            │
│  tray icon + flyout window   │                │  HTTP: put/get range/    │
│  status · backup · restore   │                │  list/challenge/tombstone│
└──────────────┬───────────────┘                │  ed25519 node identity   │
               │ JSON-RPC over named pipe       │  shards on local disk    │
┌──────────────▼───────────────┐   HTTP over    └──────────────────────────┘
│ graviton-agent               │  local network     × 4 (containers on
│  scheduler, job queue,       ├──────────────►        Mithra, optionally
│  progress events             │                        1 on blossom)
├──────────────────────────────┤
│ graviton-core (library)      │  also used by graviton-cli
│  rustic_core backend         │
│  object layer (D1)           │
│  stripe + EC (reed-solomon-  │
│  simd) + BLAKE3/bao          │
│  placement, catalog, refs    │
│  keyring, recovery kit       │
└──────────────────────────────┘
```

### 3.1 graviton-core

- **rustic_core backend.** Implements rustic's backend trait (list, read, partial read, write, remove). Every repository file becomes an **opaque immutable object** in our object layer (D1). rustic types stay behind our own traits (D6).
- **Object layer.** put object, get byte range, list by prefix, tombstone, put/get signed reference. Encrypt-then-EC is automatic because restic files are already ciphertext (D3); our own objects (catalog, keyring) are encrypted with XChaCha20-Poly1305 before encoding.
- **Striping and EC.** Objects split into stripes of fixed size per object (e.g. 1 MiB), each stripe encoded 4-of-8 with `reed-solomon-simd`. Shard header per D2: format version, object id, storage class, codec id, k, n, stripe size, shard index, hash algorithm.
- **Small objects** (refs, catalog pointer, tiny index files) use the **replicated** storage class: full copy on 3 nodes instead of EC (architecture-risks section 3).
- **Placement.** Pure, tested function: at most 2 shards per node for 4-of-8 on 4 nodes; tier-aware signature already (all nodes are tier "Friends" for now).
- **Catalog.** Which shard is on which node id, plus the BLAKE3/bao root per shard. Encrypted with the **repair/verify key** (K2), not the content key, and stored as a replicated object.
- **Signed references (D4).** Catalog pointer and snapshot head: signed by the device key, monotonic counter, client remembers the highest counter seen and rejects rollbacks.
- **Keys (K1, K3).** Random library master key, wrapped for the device key (hybrid X-Wing: X25519 + ML-KEM-768, decided 2026-12-04). Account root key wraps the library keys (assumes decision 7). Recovery kit = account root key as 24-word recovery code, **no node list**; optional for private, required for company accounts (key-hierarchy.md §8.4). Discovery via a locator derived from the key that nodes index.
- **Resumable API (D8).** Every upload step idempotent, progress persisted in a local SQLite state file. Not needed for Windows, but cheap now and required for Android later.

### 3.2 graviton-node

- HTTP (axum) on the tailnet interface only. Every request carries the caller's node or device id and a signature; nodes keep an **allow-list of Friends keys**. Handshake with protocol version and capabilities (D5).
- Endpoints: `PUT shard`, `GET shard (byte range)`, `LIST by prefix`, `POST challenge`, `POST tombstone`, `GET/PUT ref`, `GET locator`.
- **Challenges:** verifier sends shard id, random chunk ranges and a nonce; node returns the ranges plus bao proof within a deadline. Verifier checks against the stored root.
- **No delete on request.** Tombstones must be signed by a key in the library's writer list (K4) and take effect after a grace period (prototype: 7 days, configurable). Protects against ransomware on the owner's device.
- Storage: plain files in a directory, one file per shard, plus a SQLite index. Quota per library.
- Runs on Windows, Linux and as a Docker container (the test setup on Mithra).

### 3.3 graviton-cli

`init`, `node add/list/remove`, `backup`, `snapshots`, `restore`, `check` (availability + challenges), `repair`, `recovery-kit print`, `recover` (from recovery code). Used for scripted tests and on headless nodes.

### 3.4 graviton-agent

Background process that owns the keys, runs scheduled backups, periodic checks and repair, and serves JSON-RPC to the tray app over a **Windows named pipe** (decides the open IPC question in architecture-desktop.md for the prototype; reversible). In the prototype it runs as a per-user process started by the tray app at login, not yet as a Windows service. Keys are stored in Windows Credential Manager (DPAPI).

## 4. Tray app (Windows)

Michael's requirement: **simple, but it has to look good.** The model is the OneDrive/kDrive flyout, not a full settings application.

### 4.1 Behaviour

- **Tray icon** with state overlay: protected (default), backing up (animated), degraded (yellow, fewer nodes than needed for full redundancy but restorable), at risk (red, fewer than k shards reachable for some data, or a failed challenge), paused (grey).
- **Left click** opens a frameless **flyout window** (about 380 × 560 px) anchored above the tray icon, closes when it loses focus. **Right click** opens a small native menu: Back up now, Pause for 1 h / until tomorrow, Open settings, Quit.
- **Windows 11 look:** Mica/acrylic background (`window-vibrancy`), rounded corners, Segoe UI Variable, follows system light/dark mode and accent color. Works on Windows 10 with a solid fallback background.
- **Toast notifications** only for things the user must know: backup failed twice, a node unreachable for more than 3 days, a challenge failed, restore finished.
- Starts with Windows (autostart entry), single instance.

### 4.2 Screens

The flyout has three tabs plus a settings window.

**Status (default)**

- Large status line with icon, e.g. "Protected: survives the loss of any 2 of 4 nodes" or "Degraded: Friend B offline for 2 days, repair runs tonight".
- Last backup (time, size, files changed), next scheduled backup, "Back up now" button with progress bar while running.
- Node list: name, owner, online dot, stored size, last successful challenge.

**Backup**

- Backed-up folders with size and an "Add folder" button.
- Schedule (hourly / daily at time / manual) and bandwidth limit.
- History: list of snapshots with time and size.

**Restore**

- Snapshot timeline (newest first) with search box over file names (from the local metadata cache, no network needed for browsing).
- Tree view to pick files and folders; "Restore to original location" (with overwrite prompt) or "Restore to…".
- Progress with shards fetched per node, so the demo visibly shows restore with nodes offline.

**Settings window** (separate, normal window): add node via pairing string (node id + tailnet name, shown by `graviton-node pair`), print recovery kit, repair delegation (owner or repair agent node), about/logs.

### 4.3 Technology

- **Tauri 2** with the built-in tray API and `tauri-plugin-positioner` (tray-relative positioning), `tauri-plugin-autostart`, `tauri-plugin-notification`, `tauri-plugin-single-instance`.
- Frontend: **Svelte + TypeScript** with a small hand-made component set in a Fluent-like style (no heavy UI framework, keeps the bundle small). The Sovereign Suite has no UI stack yet, so this choice may become its default.
- The tray app holds **no keys and no core logic**; it only renders agent state and sends commands (architecture-desktop.md principle "the agent runs without the UI").
- Design pass: one round of mockups (static HTML in the same stack) for Michael's review before wiring it to the agent.

### 4.4 UI stack options (decided 2026-12-02: Tauri 2 + Svelte)

| | **Tauri 2 + Svelte** (chosen) | **WinUI 3 (C#/.NET), native** |
|---|---|---|
| Look on Windows 11 | Close to native: Mica via `window-vibrancy`, Fluent-like components built by us | Fully native Fluent, Mica, system controls, accessibility for free |
| Platforms | Windows, macOS, Linux from one code base | Windows only; macOS/Linux need a second UI |
| Language | Rust + TypeScript, same language as the core | C#, a second language; talks to the agent over the same named pipe |
| Reuse | Web UI parts reusable for a later web access / Sovereign Suite UI | None outside Windows |
| Size | Small (uses WebView2, preinstalled on Windows 11) | Small to medium (Windows App SDK runtime) |
| Risk | Must take care to not look like a "web page in a window" | Windows App SDK packaging and deployment friction |

Because the agent holds all logic and the UI only talks JSON-RPC (section 3.4), the UI stack is **reversible**: a WinUI front end could replace or sit next to the Tauri one later. Android uses Kotlin either way (architecture-risks 9.3).

## 5. Milestones

Each milestone ends with something runnable and a short demo note in the repository.

### M0 Spike (2–3 days, from architecture-risks section 8)

- rustic_core with a custom backend writing to two local directories; partial reads; prune behaviour.
- Write trees/blobs and an own commit object without rustic's snapshot command; stock restic tolerates the extra objects.
- ~~One `aarch64-linux-android` build of the dependency tree (cargo-ndk).~~ Dropped 2026-12-03 (Android left out for now); stays an open risk before Android client work.
- Index memory for a repository with about one million blobs.
- **Exit:** go/no-go for rustic_core, written up in `docs/spike-results.md`.
- **Done 2026-12-03: GO.** Results and five inputs for M1 in [spike-results.md](spike-results.md); code in `spike/m0-rustic/`.

### M1 Specs (1 week)

- `docs/protocol-shards.md`: shard header (D2), object ids, stripe layout, node protocol with handshake and versioning (D5), node ids (D9), challenge format, tombstones.
- `docs/key-hierarchy.md`: library key, device wrapping, account root key, repair/verify capability, write capability, recovery kit and locator (K1–K4).
- **Exit:** Michael has reviewed both; prototype code starts only after that. These are the irreversible parts.
- **Drafted 2026-12-04:** [protocol-shards.md](protocol-shards.md), [key-hierarchy.md](key-hierarchy.md), plus [core-layers.md](core-layers.md) (the boundary around rustic_core: `BackupEngine` above, `ObjectStore` below; decided 2026-12-04: no rewrite from scratch, rustic_core stays swappable) and [data-path.md](data-path.md) (step-by-step walkthrough of backup and restore through rustic_core and our layers).

### M2 Core and node, local (2–3 weeks)

- Cargo workspace: `graviton-core`, `graviton-node`, `graviton-cli`.
- Object layer, striping, EC, shard header, placement function, BLAKE3/bao roots, catalog, signed refs.
- `graviton-node` with put/get/list/challenge/tombstone and signed requests.
- Integration tests with 4 nodes as local processes on different ports.
- **Exit:** CLI backup and restore against 4 local nodes, with 2 nodes killed.

### M3 Network conditions (1–2 weeks)

- Node containers on Mithra behind simulated links (setup B, section 2.1): latency, bandwidth limits, packet loss, disconnects.
- Node pairing; address book node id → transport address (container address, later tailnet name).
- Move one node to the test server **blossom** over Headscale (setup C). blossom runs other services, so the node runs as a container with CPU/memory/disk limits, its own volume and a dedicated data quota, reachable only over the tailnet.
- Measurements: time for 50 GB initial backup and full restore at simulated home upstream speeds.
- Key-derived locator and recovery from recovery code in Windows Sandbox or a fresh VM (demo step 5).
- **Exit:** demo steps 1, 2 and 5 under simulated network conditions.

### M4 Check and repair (1–2 weeks)

- Periodic challenges, node health, lazy repair threshold (repair when fewer than 7 of 8 shards are healthy).
- Repair/verify capability delegated to one node acting as repair agent (stands in for the Cloud tier, decision 2): it repairs while the owner's client is stopped. On one PC this is a separate container; in M3 and M4 it runs on blossom, which is always on.
- Fault injection scripts: kill nodes, flip bytes, wipe a node, replace a node.
- Stock `restic check`/`restore` in CI (D7).
- **Exit:** demo steps 3, 4 and 6.

### M5 Agent and tray app (2–3 weeks)

- `graviton-agent` with scheduler, job queue, progress events, named pipe JSON-RPC.
- Mockups → review with Michael → Tauri tray app as in section 4.
- **Exit:** demo step 7, the whole demo driven from the tray app on Mithra.

### M6 Demo and decision (2–3 days)

- Run the complete demo script, record it (screen capture) and write `docs/prototype-results.md`: what held, what did not, measured numbers.
- Decide the next step: sync layer (architecture-risks section 8, step 4) or Cloud tier.

**Total: about 9–12 weeks** for one developer, assuming the spike gives a "go".

## 6. Test plan (derived from threat-model.md section 2)

| Guarantee | Test |
|---|---|
| Confidentiality | Grep every shard and node database for file names and known plaintext; must find nothing. Node operator view shows only object ids and sizes. |
| Integrity | Bit flips, truncated shards, swapped shards between objects, rolled-back signed reference served by a node: all detected, never restored silently. |
| Recoverability | All combinations of 2 offline nodes out of 4; one node wiped; restore on a fresh machine from the recovery code. |
| Independence | No coordinator exists; the test is that nothing needs one. Restore with only one node address known. |
| Verifiability | Node that deleted half its shards fails challenges within one check cycle; the repair agent node as third-party verifier without the content key. |
| Ransomware | Owner device tries to delete or overwrite shards: refused; tombstone only takes effect after the grace period and can be cancelled. |
| Escape hatch | Stock restic reads the reassembled repository. |

## 7. Decisions from architecture-risks.md section 10

**Decisions 2 and 7 were confirmed by Michael on 2026-12-02**, with the explicit note that they are to be validated by the prototype first. The other five are still assumed as recommended. Where it matters for the prototype:

| # | Decision | Impact on the prototype |
|---|---|---|
| 1 | Sharing per library, revocation by re-encryption | **Low.** No sharing in the prototype, but the key hierarchy spec (M1) is written for libraries. |
| 2 | Repair by default on the Cloud tier (**confirmed**) | **Medium.** No Cloud tier yet; a separate node container on blossom plays the delegated repair agent. |
| 3 | Android client only | **None** for now. No Android in the prototype, also no Android build in the spike (2026-12-03). |
| 4 | Files on demand: Windows + Android first | **None** for the prototype; affects stripe size choices in M1. |
| 5 | Hot replica on Cloud | **None** for the prototype. |
| 6 | No cross-tier credits in v1 | **None.** The node protocol carries no credit semantics either way. |
| 7 | Account keyring, org recovery key (**confirmed**); recovery code mandatory only for company accounts, optional for private ones (changed 2026-12-04) | **High.** The recovery kit and account root key are part of M1 and demo step 5. |

## 8. Risks for the prototype itself

- **rustic_core API churn** (0.x): pin versions, keep it behind our traits (D6). The spike decides.
- **Single PC:** all nodes share one machine, one power supply and usually one disk, so failures are perfectly correlated and network numbers are simulated. Fine for proving the logic; real distribution needs setup C or real Friends before any user data.
- **Disk space:** 50 GB at 4-of-8 is 100 GB of shards on Mithra, plus the source data. Use a smaller data set (e.g. 10 GB) if space is tight.
- **Unsigned Windows binaries** trigger SmartScreen warnings. Fine for our own machines; code signing is a later milestone.
- **Tray app scope creep:** the flyout stays at three tabs. Anything else goes to the settings window or later.

## 9. Open points for Michael

None at the moment. (Android lab node: no, decided 2026-12-03.)
