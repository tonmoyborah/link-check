# Build and test Link Check

Version 0.4.0 uses Android API 26 or newer, Java 8 source compatibility and Android SDK 35. JDK 17 or 21 is recommended.

## Android Studio or Gradle

Install Android SDK platform 35 and Build Tools 35.0.0. Open the project in Android Studio or use Gradle 8.9 with `ANDROID_HOME` set.

```sh
gradle --no-daemon :app:assembleDebug
```

The APK is at `app/build/outputs/apk/debug/app-debug.apk`.

## Direct SDK build

```sh
sh scripts/build-sdk.sh
```

The APK is at `out/LinkCheck-debug.apk`. Set `ANDROID_PLATFORM_DIR` and `ANDROID_BUILD_TOOLS_DIR` to override SDK locations. The script creates and discards a temporary debug signing key unless `LINKCHECK_DEBUG_KEYSTORE` points to an existing debug keystore. `LINKCHECK_APK` overrides the output path.

## Tests

```sh
sh tests/run.sh
```

The test-only JSON-java jar is included under `tests/lib`. Android supplies `org.json` at runtime. Tests cover URL parsing, the phishing index, registration evidence, page extraction policies, investigation decisions and manifest permissions. Browser extraction fixtures are documented in [tests/browser/README.md](tests/browser/README.md). Android WebView behavior and live connectivity require device verification.

## Installation

Debug builds signed with different keys cannot update each other. Preserve needed data before uninstalling an earlier debug installation. Production distribution requires a securely managed release signing key.

## Network and privacy

Public HTTPS review retrieves eligible pages and renders their HTML in a restricted WebView. The app extracts visible text and link and form evidence. Domain registration lookups send the registered domain to supported registries. Feed refreshes contact the public phishing feed host. Private links and unsupported pages may yield an incomplete result.
