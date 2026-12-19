# Browser extraction regression tests

These synthetic fixtures exercise the actual DOM extractor with the same CSP used by the Android renderer. They check visibility, resolved URLs, submit overrides, sparse dynamic pages, form metadata without values, script blocking and blocked network requests. A dependency-free fixture also checks extraction logic using Node.js. They do not replace device tests of Android WebView.

From this directory, run

```sh
npm install
npx playwright install chromium
npm test
```

To use an existing Chromium executable, set `CHROME_PATH` before running the tests. The test pages themselves require no network access.

For the dependency-free checks alone, run `node extractor-unit.cjs`.
