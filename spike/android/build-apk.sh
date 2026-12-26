#!/usr/bin/env bash
# Builds the spike APK.
#   ./build-apk.sh arm64    for a phone (default)
#   ./build-apk.sh x86_64   for the emulator
# Needs: Rust, Node, JDK 17+, ANDROID_HOME with platform 37 and build-tools,
# NDK_HOME (r28 or newer), and the matching Rust target:
#   rustup target add aarch64-linux-android x86_64-linux-android
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$PWD"
case "${1:-arm64}" in
  arm64) TARGET=aarch64 ;;
  x86_64) TARGET=x86_64 ;;
  *) echo "arm64 or x86_64" >&2; exit 2 ;;
esac
GEN="$ROOT/app/src-tauri/gen/android"
JAVA="$GEN/app/src/main/java"

cd "$ROOT/app"
[ -d node_modules ] || npm ci
# gen/ is generated; everything of ours is applied on top of it
[ -d "$GEN" ] || npx tauri android init --ci --skip-targets-install
cp "$ROOT"/app/kotlin/*.kt "$JAVA/space/aureka/graviton/spike/"
cp "$ROOT/app/kotlin/graviton.pro" "$GEN/app/graviton.pro"
if ! grep -q work-runtime "$GEN/app/build.gradle.kts"; then
  sed -i 's|^dependencies {|dependencies {\n    implementation("androidx.work:work-runtime-ktx:2.11.2")\n    implementation("net.java.dev.jna:jna:5.18.1@aar")|' \
    "$GEN/app/build.gradle.kts"
fi

# Kotlin bindings for the Rust code, read from a host build of the library
cd "$ROOT/probe"
cargo run -q --release --features bindgen --bin uniffi-bindgen -- \
  generate --language kotlin --no-format --out-dir "$JAVA" src:graviton_probe

cd "$ROOT/app"
npx tauri android build --apk --target "$TARGET" --ci
APK=$(find "$GEN/app/build/outputs/apk" -name '*-release-unsigned.apk' | head -1)
BT=$(ls -d "$ANDROID_HOME"/build-tools/* | sort -V | tail -1)
KS="$HOME/.android/debug.keystore"
if [ ! -f "$KS" ]; then
  mkdir -p "$(dirname "$KS")"
  keytool -genkeypair -keystore "$KS" -storepass android -keypass android -alias androiddebugkey \
    -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Android Debug"
fi
mkdir -p "$ROOT/out"
"$BT/zipalign" -f -P 16 4 "$APK" "$ROOT/out/aligned.apk"
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --out "$ROOT/out/graviton-spike-${1:-arm64}.apk" "$ROOT/out/aligned.apk"
rm -f "$ROOT/out/aligned.apk" "$ROOT"/out/*.idsig
ls -l "$ROOT/out"
