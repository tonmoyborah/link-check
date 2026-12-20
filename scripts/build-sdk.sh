#!/bin/sh
# Build the dependency-free debug APK directly with Android SDK Build Tools.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
PLATFORM=${ANDROID_PLATFORM_DIR:-"$SDK/platforms/android-35"}
TOOLS=${ANDROID_BUILD_TOOLS_DIR:-"$SDK/build-tools/35.0.0"}
OUT=${LINKCHECK_APK:-"$ROOT/out/LinkCheck-debug.apk"}
[ -f "$PLATFORM/android.jar" ] || { echo "Android platform 35 missing: $PLATFORM" >&2; exit 1; }
[ -x "$TOOLS/aapt2" ] && [ -f "$TOOLS/lib/d8.jar" ] && [ -f "$TOOLS/lib/apksigner.jar" ] && [ -x "$TOOLS/zipalign" ] || { echo "Android Build Tools 35 missing: $TOOLS" >&2; exit 1; }
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
mkdir -p "$TMP/classes" "$TMP/dex" "$(dirname -- "$OUT")"
# AGP normally adds the package and SDK metadata during manifest merging.
python3 - "$ROOT/app/src/main/AndroidManifest.xml" "$TMP/AndroidManifest.xml" <<'PY'
import pathlib, sys
s=pathlib.Path(sys.argv[1]).read_text()
assert '<manifest ' in s and 'package=' not in s
pathlib.Path(sys.argv[2]).write_text(s.replace('<manifest ', '<manifest package="in.linkcheck.app" ', 1))
PY
"$TOOLS/aapt2" compile --dir "$ROOT/app/src/main/res" -o "$TMP/resources.zip"
"$TOOLS/aapt2" link -I "$PLATFORM/android.jar" --manifest "$TMP/AndroidManifest.xml" \
    --min-sdk-version 26 --target-sdk-version 35 --version-code 6 --version-name 0.5.0 \
    -A "$ROOT/app/src/main/assets" -o "$TMP/resources.apk" "$TMP/resources.zip"
find "$ROOT/app/src/main/java" -name '*.java' -print > "$TMP/sources.txt"
if command -v javac >/dev/null 2>&1; then
    javac -source 8 -target 8 -encoding UTF-8 -bootclasspath "$PLATFORM/android.jar:$TOOLS/core-lambda-stubs.jar" -d "$TMP/classes" @"$TMP/sources.txt"
else
    java -m jdk.compiler/com.sun.tools.javac.Main -source 8 -target 8 -encoding UTF-8 \
        -bootclasspath "$PLATFORM/android.jar:$TOOLS/core-lambda-stubs.jar" -d "$TMP/classes" @"$TMP/sources.txt"
fi
find "$TMP/classes" -name '*.class' -print > "$TMP/classes.txt"
java -cp "$TOOLS/lib/d8.jar" com.android.tools.r8.D8 --min-api 26 \
    --lib "$PLATFORM/android.jar" --output "$TMP/dex" @"$TMP/classes.txt"
python3 - "$TMP/resources.apk" "$TMP/dex/classes.dex" "$TMP/unaligned.apk" <<'PY'
import shutil,sys,zipfile
shutil.copyfile(sys.argv[1],sys.argv[3])
with zipfile.ZipFile(sys.argv[3],'a') as apk:
    apk.write(sys.argv[2],'classes.dex',compress_type=zipfile.ZIP_STORED)
PY
"$TOOLS/zipalign" -p -f 4 "$TMP/unaligned.apk" "$TMP/aligned.apk"
KEY=${LINKCHECK_DEBUG_KEYSTORE:-"$TMP/debug.jks"}
if [ ! -f "$KEY" ]; then
    [ -z "${LINKCHECK_DEBUG_KEYSTORE:-}" ] || { echo "Provided debug keystore missing" >&2; exit 1; }
    keytool -genkeypair -keystore "$KEY" -storepass android -keypass android -alias androiddebugkey \
        -keyalg RSA -keysize 2048 -validity 3650 -dname 'CN=Link Check Debug,O=Development,C=IN' >/dev/null 2>&1
fi
java -jar "$TOOLS/lib/apksigner.jar" sign --v4-signing-enabled false --ks "$KEY" --ks-key-alias androiddebugkey \
    --ks-pass pass:android --key-pass pass:android --out "$OUT" "$TMP/aligned.apk"
java -jar "$TOOLS/lib/apksigner.jar" verify --verbose "$OUT"
"$TOOLS/zipalign" -c 4 "$OUT"
printf 'Debug APK: %s\n' "$OUT"
