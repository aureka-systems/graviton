# Android feasibility spike (paused, incomplete)

Throwaway code. State of 2026-12-26; the results document and the update of `docs/prototype-plan.md` are not written yet.

| Part | State |
|---|---|
| `probe/` | Client stack in one library (rustic_core, 4-of-8 erasure coding, BLAKE3/bao, X-Wing, ed25519, SQLite, iroh). Builds for `aarch64-linux-android` and `x86_64-linux-android` without patches |
| `app/`, `build-apk.sh` | Tauri 2 app with folder picker, WorkManager backup and Android Keystore. The Rust part builds, **the APK has not been built or tested yet** |

Checked so far (NDK r28, API 28):

- All probe checks pass as x86_64 in the Android 15 emulator, and as arm64 under qemu user emulation on Linux. Not run on a real phone. Emulated speeds say nothing about real devices.
- iroh connects by node key without a VPN (loopback only so far). Without an Android context it panics internally and catches this, so the build must keep `panic = "unwind"`.
- `graviton-core` at b0db105 builds for arm64 without patches.
- rustic writes its index only after 50,000 blobs or 5 minutes. A backup killed after 250 of 301 files reused nothing on the next run. Commit 7874439 (PR 10) addresses this in the core; a check with a real process kill is open.

For the plan (from documentation, not tested):

- Apps that target API 37 need the `ACCESS_LOCAL_NETWORK` permission to reach nodes in the home network.
- `dataSync` foreground services are limited to 6 hours per day; user-initiated data transfer jobs (Android 14+) suit the first large backup.
- Developer verification for apps outside the Play Store is announced to go global in 2027; installing through ADB stays possible.

Next: build the APK (last attempts failed while fetching Gradle dependencies, one with HTTP 429 from Maven Central), test it in the emulator and on a phone, then write the results and update the plan.
