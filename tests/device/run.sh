#!/usr/bin/env bash
# Requires a booted, unlocked Android device/emulator, SDK Build Tools 35,
# and outbound DNS and HTTPS access to Y Combinator, LinkedIn, and Amazon India.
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

# Capture only the synthetic screens used by this test on the fresh emulator.
# Screenshot collection is optional and does not change smoke-test assertions.
capture_screens() {
    local output="$ROOT/artifacts/android-smoke"
    mkdir -p "$output"
    ui_dump() {
        "$ADB" shell uiautomator dump /sdcard/linkcheck-smoke.xml >/dev/null 2>&1 || return 1
        "$ADB" exec-out cat /sdcard/linkcheck-smoke.xml > "$TMP/ui.xml" || return 1
    }
    wait_text() {
        local needle="$1" deadline=$((SECONDS + ${2:-30}))
        while (( SECONDS < deadline )); do
            if ui_dump && grep -Fq "$needle" "$TMP/ui.xml"; then return 0; fi
            sleep 1
        done
        return 1
    }
    save_screen() {
        if ! "$ADB" exec-out screencap -p > "$output/$1.png" || [[ ! -s "$output/$1.png" ]]; then
            rm -f "$output/$1.png"
        fi
    }
    "$ADB" shell am start -W -n in.linkcheck.app/.MainActivity >/dev/null || return
    if wait_text 'Check a link with confidence.'; then
        save_screen english-home
        local bounds
        bounds=$(python3 - "$TMP/ui.xml" <<'PY'
import re, sys, xml.etree.ElementTree as ET
for node in ET.parse(sys.argv[1]).iter('node'):
    if node.get('text') == 'हिन्दी':
        coords = list(map(int, re.findall(r'\d+', node.get('bounds', ''))))
        if len(coords) == 4:
            print((coords[0]+coords[2])//2, (coords[1]+coords[3])//2)
            break
PY
        )
        if [[ -n "$bounds" ]]; then
            "$ADB" shell input tap $bounds
            if wait_text 'लिंक जाँचें, फिर खोलें।'; then save_screen hindi-home; fi
        fi
    fi
    "$ADB" shell am force-stop in.linkcheck.app
    "$ADB" shell pm clear in.linkcheck.app >/dev/null
    "$ADB" shell am start -W -n in.linkcheck.app/.MainActivity -a android.intent.action.SEND \
        -t text/plain --es android.intent.extra.TEXT 'https://example.com/app.apk' >/dev/null
    if wait_text 'Something suspicious found'; then save_screen blocked-apk; fi
    "$ADB" shell am force-stop in.linkcheck.app
    "$ADB" shell am start -W -n in.linkcheck.app/.MainActivity -a android.intent.action.SEND \
        -t text/plain --es android.intent.extra.TEXT 'https://www.ycombinator.com/' >/dev/null
    if ui_dump && grep -Eq 'Checking the shared information|Reviewing the public page' "$TMP/ui.xml"; then
        save_screen scanning
    fi
    sleep 7
    save_screen ycombinator-result
    "$ADB" shell am force-stop in.linkcheck.app
    "$ADB" shell pm clear in.linkcheck.app >/dev/null
}
if [[ ${CAPTURE_SCREENS:-1} == 1 ]]; then capture_screens || echo 'Screenshot collection was incomplete.' >&2; fi
"$ADB" shell am instrument -w -r -e capture "${CAPTURE_SCREENS:-1}" \
    in.linkcheck.app.smoke/.SmokeRunner | tee "$TMP/result"
if [[ ${CAPTURE_SCREENS:-1} == 1 ]]; then
    output="$ROOT/artifacts/android-smoke"
    mkdir -p "$output"
    for screen in linkedin-share amazon-share missing-page-share suspicious-missing-page-share malformed-share; do
        if "$ADB" pull "/sdcard/Android/data/in.linkcheck.app/files/smoke/$screen.png" \
            "$TMP/$screen.png" >/dev/null 2>&1 && [[ -s "$TMP/$screen.png" ]]; then
            cp "$TMP/$screen.png" "$output/$screen.png"
        else
            echo "Screenshot unavailable: $screen" >&2
        fi
    done
fi
if ! grep -q 'LINKCHECK_SMOKE_OK:' "$TMP/result" || grep -q 'LINKCHECK_SMOKE_FAILED:' "$TMP/result"; then
    echo "Device smoke test failed. Live review requires working device DNS and HTTPS." >&2
    exit 1
fi
