# M0 spike: rustic_core as the backup core

Throwaway code for milestone M0 of the Friends prototype. Results and the go/no-go are in [docs/spike-results.md](../../docs/spike-results.md).

Not part of any workspace and not the start of `graviton-core`. Linux only (memory numbers come from `/proc/self/status`).

| File | What it does |
|---|---|
| `src/backend.rs` | `DualDirBackend`: rustic_core `WriteBackend` that mirrors every file into two directories, falls back to the second on read errors and counts every call |
| `src/memsource.rs` | Virtual `ReadSource`s: in-memory trees (what a sync engine would feed) and a generator for one million tiny files |
| `src/main.rs` | Subcommands `backend`, `commit`, `index-gen`, `index-mem`, `cat-snap` |
| `run-spike.sh` | Runs everything, including the stock `restic` checks |

```
./run-spike.sh /tmp/graviton-m0        # RESTIC=/path/to/restic if not in PATH
```
