# Link Check

Link Check is an Android app for reviewing links before opening them. Paste a link or share text to the app to inspect its address and available evidence. The interface supports English and Hindi.

## What it checks

- URL structure and selected signs of impersonation
- Matches against a bundled phishing-domain index, with an online feed refresh when available
- Public domain registration records where supported
- Public HTTP and HTTPS pages for selected warning signs, inspected automatically even when a link is flagged

Results explain the available evidence. A missing warning or a recognized address cannot guarantee that a page or payment is safe. Private links, unsupported responses and network failures can leave a review incomplete.

## Privacy

Public page reviews send the URL path and query, including any sensitive tokens, to the website. A request can trigger a one-time action or consume a link. Avoid submitting links when contacting the destination would be inappropriate. Page JavaScript is not run, and private network addresses are not accessed. Domain registration checks send the registered domain to the relevant supported registry. Feed refreshes contact the public phishing feed host.

Diagnostics stay private on the device. The app retains the 20 most recent diagnostic entries locally.

## Build and test

Install JDK 17 or 21, Android SDK platform 35, Android Build Tools 35.0.0 and Gradle 8.9. The app supports Android 8.0 (API 26) and newer.

```sh
gradle --no-daemon :app:assembleDebug
sh tests/run.sh
```

See [BUILD.md](BUILD.md) for SDK paths, direct builds and test details. Report security issues privately as described in [SECURITY.md](SECURITY.md).

## Third-party data and software

The bundled phishing index is derived from [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database). Its attribution and MIT license are in [app/src/main/assets](app/src/main/assets/PHISHING-ATTRIBUTION.txt) and [PHISHING-LICENSE.txt](app/src/main/assets/PHISHING-LICENSE.txt). Reports may be inaccurate or outdated.

The test-only JSON-java dependency and its license reference are documented in [tests/lib/README.txt](tests/lib/README.txt). Android provides `org.json` at runtime.
