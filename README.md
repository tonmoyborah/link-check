# Link Check

Link Check is an Android app for reviewing links before opening them. Paste a link or share text to the app to inspect its address and available evidence. The interface supports English and Hindi.

## Reading the result

Every completed scan answers one question. Did the checks find suspicious evidence?

- **Something suspicious found** shows the warning and the action to take. A later failure or an ordinary homepage cannot clear an earlier warning.
- **Nothing suspicious found** means the checks that ran found no warning signs. Check the coverage shown alongside it. A link-only check cannot establish what is behind a login, who controls an account, or whether a payment request is genuine.

A missing page, timeout or sign-in wall alone does not count as a scam signal. If a message contains no readable address, the app asks for a link.

## What it checks

- URL structure, embedded destinations, the shared message and selected signs of impersonation
- HTTP redirects, connection downgrades, certificate validation errors and Android installer indicators
- HTML refresh instructions and simple literal JavaScript navigation targets in the downloaded page, without executing site code
- Matches against a bundled phishing-domain index, with an online feed refresh when available
- Public domain registration records where supported
- Public HTTP and HTTPS pages for selected warning signs, inspected automatically even when a link is flagged

Results explain the available evidence. A missing warning or a recognized address cannot guarantee that a page or payment is safe. Private links, unsupported responses and network failures can leave a review incomplete.

## When the exact page is unavailable

Android shares can contain URLs in rich text, HTML, a separate URI or selected text. Link Check reads these fields and shows a choice if it finds several links. When a path is damaged, the app can still recover a site address. If the exact page cannot be reviewed, the app tries the public HTTPS homepage of the same host when available. That second request omits the original path and query. The result distinguishes homepage evidence from the unverified page.

An isolated WebView inspects the downloaded HTML. A sign-in screen, robot challenge or missing page can prevent the app from seeing the intended content. Recognizing a platform does not authenticate a seller, account or offer.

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
