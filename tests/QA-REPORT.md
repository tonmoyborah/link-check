# Automated checks

Run `sh tests/run.sh` from the project root using JDK 17 or 21 and Python 3.

The current suite covers URL parsing and brand checks, the bundled phishing feed, registration evidence, page inspection policy, investigation decisions and manifest permissions. Counts are printed by the runner. The JSON-java jar under tests/lib is test-only.

Fixtures exercise synthetic impersonation and cross-site forms, private URLs, sparse pages, Hindi results and X links. A successful run establishes behavior on these fixtures. Android WebView rendering and real network responses require separate device tests.

The direct SDK build verifies APK signatures and ZIP alignment. See BUILD.md for build and signing details.
