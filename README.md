# Graviton

> Codename for **aureka.space**. Status: **prototype**. Backup and restore work from the command line against local storage nodes. Do not use it for data that exists nowhere else: keys are still stored as plain files, and there is no repair yet.

Graviton is a distributed, end-to-end encrypted backup system. Backups are encrypted on the user's own device, split into shards with erasure coding, and spread across three tiers of storage nodes. No node ever sees plaintext, and no single tier is required on its own.

## The problem

- **Local backups** are lost when the house burns down (or through theft, ransomware, water damage).
- **Cloud backups** are lost when the provider locks the account, goes bankrupt or shuts the service down.
- Anyone who has only one of the two can lose everything.

## The idea

Users share storage with each other. Backups are distributed across many nodes, similar to RAID. Everything is encrypted client-side; nodes only store random-looking data.

### Three tiers

| Tier | Role | Covers |
|---|---|---|
| **Friends** | People you trust and can call. Fast restore (even via USB drive), key backup. | Provider failure, account lockout |
| **Peoples** | Everyone contributes some throttled storage and gets space in return, without obligation. Many nodes, widely distributed, verified by audits. | Local disasters, loss of individual friends |
| **Cloud** | Rented nodes, location selectable (AT/DE/CH). Provide availability and are the business model. | Churn, availability, SLA |

**Guiding principle: no tier may be required on its own.**

Example (not fixed): erasure coding **6-of-12**, distributed as 3 shards with Friends, 5 with Peoples, 4 in the Cloud. If an entire tier fails, at least 7 shards remain and the backup can be restored.

## Decisions so far

- **No blockchain.** A signed credit ledger at the coordinator is sufficient.
- **Proofs of storage:** Merkle challenges on random blocks with a time limit. Verification can be done by a third party, not only by the owner. Results feed into reputation (uptime × GB).
- **No convergent encryption.** Random keys and random nonces (restic repository format: one random master key per repository, no cross-user deduplication). Metadata (file names, structure, sizes where possible) is encrypted as well.
- **Desktop client:** Tauri (Rust core + web UI), structured like kDrive but not a fork. See [docs/architecture-desktop.md](docs/architecture-desktop.md).

- **Key model:** one random master key per repository instead of per-file keys (per-file keys would still be wrapped by a master key). Separate repositories per device and for sensitive data limit the blast radius; sharing single files later via dedicated share repositories. See [docs/threat-model.md](docs/threat-model.md).

Idea, not yet decided: **key recovery via Shamir Secret Sharing** among Friends.

## Market

Consumer-only is probably not viable (Wuala, Symform and Space Monkey were shut down, Cubbit pivoted to business customers). Graviton is strong

- as part of the **Aureka Sovereign Suite**, e.g. as a backup target for Photon,
- for **SMEs in the DACH region**, driven by NIS2 and digital sovereignty.

Public page: [aureka.space](https://aureka.space) → `aureka.at/products/space`.

## Open fundamental questions

1. Where does the shard index live without becoming a single point of failure itself?
2. Are credits settled across tiers?
3. Are cloud nodes provided only by Aureka, or also by Infomaniak, Hetzner and other S3 providers?
4. Who is liable when storing third-party encrypted data that might be illegal (AT/EU, as a sole proprietorship / e.U.)? → clarify with a lawyer early.
5. How is the key recovered?

Details and how they relate to the threat model: [docs/threat-model.md](docs/threat-model.md).

## Approach: inside out

1. **Threat and trust model** (one page) → [docs/threat-model.md](docs/threat-model.md)
2. **Friends-only prototype:** encrypt, erasure-code, distribute to 3–5 own nodes connected via Headscale (solves CGNAT for now), with a Windows tray app. No reputation, no credits, no defense against strangers. Plan: [docs/prototype-plan.md](docs/prototype-plan.md). ← *we are here*
3. **Test restore and repair:** shut down nodes, verify restore and redistribution. This shows whether the concept holds.
4. **Evaluate reuse:** Tahoe-LAFS (splitting + distribution), Garage, restic/Kopia as a possible foundation. Done ahead of the prototype, see [docs/evaluation-core.md](docs/evaluation-core.md).
5. **Only then Cloud, Peoples last.** Peoples is the hardest tier (audits, Sybil attacks, churn).

In parallel: clarify liability with a lawyer before Peoples becomes concrete.

## Try the prototype

Needs a stable [Rust toolchain](https://rustup.rs) and a C compiler (Windows: Visual Studio Build Tools).

```sh
cargo build --release          # target/release/graviton and graviton-node
cargo test --workspace
```

A backup with the default 4-of-8 coding needs four nodes. On one machine, each with its own directory and port:

```sh
graviton device                                     # prints the id of this device
graviton-node --data node1 allow <device id>
graviton-node --data node1 run --listen 127.0.0.1:7421
graviton-node --data node1 pair 127.0.0.1:7421      # prints the pairing string
graviton node add node1 <pairing string>
# the same for node2 to node4, then:
graviton library create documents
graviton backup ~/Documents
graviton snapshots
graviton restore latest ./restored                  # works with any two nodes stopped
```

## Licensing & business model

Aureka sells **storage and operation** (the Cloud nodes, SLA, support), not the software.

| Component | Repository | License |
|---|---|---|
| Client (desktop, CLI, core library) | `graviton` (this repo) | AGPL-3.0-only |
| Node software (storage node, audits) | `graviton` (this repo) | AGPL-3.0-only |
| Protocol (shard format, Merkle challenges, coordinator interface) | `graviton` (this repo) | AGPL-3.0-only |
| Coordinator (credits, reputation, billing, matchmaking) | `graviton-coordinator` (separate, private for now) | proprietary for now |

Why this split:

- **Everything that touches user data is open.** Encryption, erasure coding and the node software must be auditable, otherwise "no node can read your data" is just a promise.
- **AGPL instead of a permissive license.** Anyone who runs a modified version as a network service must publish their changes. This keeps a large provider from turning Graviton into a closed service.
- **The coordinator can stay closed at little cost to trust.** Per the [threat model](docs/threat-model.md), the coordinator is "honest but curious", never sees plaintext, and **restore must work without it**. Closing it protects the operational business, not the user's data.
- **Opening later is easy, closing later is not.** The coordinator can be published at any time; the reverse is practically impossible.

The coordinator is reached only through a **documented interface** that is part of the open protocol (to be specified in `docs/`). This keeps the client and node software independent of Aureka's implementation and allows alternative coordinators.

Open points: a contributor license agreement (CLA) or DCO for outside contributions; "only" vs. "or-later" for the AGPL version.

Copyright (C) 2026 Aureka (aurekasystems). Licensed under the GNU Affero General Public License v3.0, see [LICENSE](LICENSE).

## Repository layout

```
README.md                     This overview
crates/graviton-proto         Formats and messages shared by client and node
crates/graviton-core          Client library: engine, erasure coding, placement, catalog, keys
crates/graviton-node          Storage node (Windows, Linux)
crates/graviton-cli           Command line client
spike/                        Throwaway code of milestone M0
LICENSE                       GNU AGPL-3.0
docs/threat-model.md          Threat and trust model (1 page)
docs/architecture-desktop.md  Desktop client sketch (Tauri)
docs/evaluation-core.md       Evaluation of reusable cores (Tahoe-LAFS, Garage, restic, ...)
docs/architecture-risks.md    Architecture risk review: irreversible decisions, sync, Android, recovery
docs/prototype-plan.md        Friends prototype: scope, components, tray app, milestones
```
