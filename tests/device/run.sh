#!/usr/bin/env bash
# Requires a booted, unlocked Android device/emulator, SDK Build Tools 35,
# and outbound DNS and HTTPS access to www.ycombinator.com.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
PLATFORM=${ANDROID_PLATFORM_DIR:-"$SDK/platforms/android-35"}
TOOLS=${ANDROID_BUILD_TOOLS_DIR:-"$SDK/build-tools/35.0.0"}
ADB=${ADB:-"$SDK/platform-tools/adb"}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/classes" "$TMP/dex"
keytool -genkeypair -keystore "$TMP/debug.jks" -storepass android -keypass android \
    -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 3650 \
    -dname 'CN=Link Check Smoke,O=Development,C=IN' >/dev/null 2>&1
export LINKCHECK_DEBUG_KEYSTORE="$TMP/debug.jks" LINKCHECK_APK="$TMP/app.apk"
bash "$ROOT/scripts/build-sdk.sh"
"$TOOLS/aapt2" link -I "$PLATFORM/android.jar" --manifest "$ROOT/tests/device/AndroidManifest.xml" -o "$TMP/test-unsigned.apk"
if command -v javac >/dev/null; then
    javac -source 8 -target 8 -encoding UTF-8 -bootclasspath "$PLATFORM/android.jar:$TOOLS/core-lambda-stubs.jar" \
        -d "$TMP/classes" "$ROOT/tests/device/SmokeRunner.java"
else
    java -m jdk.compiler/com.sun.tools.javac.Main -source 8 -target 8 -encoding UTF-8 \
        -bootclasspath "$PLATFORM/android.jar:$TOOLS/core-lambda-stubs.jar" \
        -d "$TMP/classes" "$ROOT/tests/device/SmokeRunner.java"
fi
find "$TMP/classes" -name '*.class' -print > "$TMP/classes.txt"
java -cp "$TOOLS/lib/d8.jar" com.android.tools.r8.D8 --min-api 26 \
    --lib "$PLATFORM/android.jar" --output "$TMP/dex" @"$TMP/classes.txt"
cp "$TMP/test-unsigned.apk" "$TMP/test-dex.apk"
python3 - "$TMP/test-dex.apk" "$TMP/dex/classes.dex" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], 'a') as apk:
    apk.write(sys.argv[2], 'classes.dex', compress_type=zipfile.ZIP_STORED)
PY
"$TOOLS/zipalign" -p -f 4 "$TMP/test-dex.apk" "$TMP/test-aligned.apk"
java -jar "$TOOLS/lib/apksigner.jar" sign --v4-signing-enabled false --ks "$TMP/debug.jks" \
    --ks-key-alias androiddebugkey --ks-pass pass:android --key-pass pass:android \
    --out "$TMP/test.apk" "$TMP/test-aligned.apk"
if [[ ${BUILD_ONLY:-0} == 1 ]]; then
    echo "Smoke APKs built successfully"
    exit 0
fi
"$ADB" wait-for-device
"$ADB" install -r "$TMP/app.apk"
"$ADB" install -r "$TMP/test.apk"
"$ADB" shell pm clear in.linkcheck.app
"$ADB" shell am instrument -w -r in.linkcheck.app.smoke/.SmokeRunner | tee "$TMP/result"
if ! grep -q 'LINKCHECK_SMOKE_OK:' "$TMP/result" || grep -q 'LINKCHECK_SMOKE_FAILED:' "$TMP/result"; then
    echo "Device smoke test failed. Live review requires working device DNS and HTTPS." >&2
    exit 1
fi
