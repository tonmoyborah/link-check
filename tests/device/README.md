# Android smoke tests

Run `bash tests/device/run.sh` from the repository root with a booted, unlocked
Android device or emulator, Java 17, Python 3, Android platform 35 and Build
Tools 35.0.0. Set `ANDROID_HOME` to the SDK root. The script uses `adb` from
platform-tools, or the path supplied in `ADB`.

The script installs two APKs signed with a temporary key, clears Link Check's
app data, and runs instrumentation. Use a test device because existing Link
Check data will be erased and a differently signed installation may prevent
installation. Tests exercise Android share resolution, clipboard paste,
language persistence, invalid and oversized input, result rendering, and an
isolated WebView fixture. The fixture runs without fetching its example page.
Some normal link checks may make public network requests.

For compilation and signing only, run `BUILD_ONLY=1 bash tests/device/run.sh`.
The GitHub Actions workflow runs the full suite on an API 35 emulator.
