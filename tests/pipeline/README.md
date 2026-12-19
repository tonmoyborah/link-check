# Offline pipeline tests

These tests render synthetic HTML with Chromium, use the production CSP and
extractor, then pass the resulting JSON to the production JVM investigator.
Requests are blocked. No example websites or phone numbers are contacted.

Install Python Playwright and its Chromium browser, plus a JDK and Python 3.

```sh
python3 -m pip install playwright
python3 -m playwright install chromium
python3 tests/pipeline/test_pipeline.py
```

Run from the LinkCheck directory. To use an existing Chromium executable, set
`CHROME_PATH` to its absolute path. The tests compile Java into a temporary
directory and use the JSON jar in `tests/lib`.
