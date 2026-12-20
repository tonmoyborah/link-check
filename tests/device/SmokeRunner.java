package in.linkcheck.app.smoke;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.net.Uri;
import android.os.Bundle;
import android.os.SystemClock;
import android.text.SpannableString;
import android.text.Spanned;
import android.text.style.URLSpan;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.TextView;
import java.lang.reflect.Proxy;
import java.lang.reflect.Method;
import java.io.File;
import java.io.FileOutputStream;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.json.JSONObject;

/** Runs against the installed app on a real Android runtime without test libraries. */
public final class SmokeRunner extends Instrumentation {
    private Activity activity;
    private int checks;
    private boolean capture;

    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        capture = args != null && "1".equals(args.getString("capture"));
        start();
    }

    private void launch(Intent intent) {
        if (Intent.ACTION_SEND.equals(intent.getAction())
                || Intent.ACTION_SEND_MULTIPLE.equals(intent.getAction())
                || Intent.ACTION_PROCESS_TEXT.equals(intent.getAction())) {
            // Exercise Android's implicit intent resolution for the share target.
            intent.setPackage("in.linkcheck.app");
            if (intent.resolveActivity(getTargetContext().getPackageManager()) == null)
                throw new AssertionError("Android did not resolve the share target");
        } else {
            intent.setClassName("in.linkcheck.app", "in.linkcheck.app.MainActivity");
        }
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
        activity = startActivitySync(intent);
        waitForIdleSync();
    }

    private View find(View v, String text, boolean button) {
        if (v instanceof TextView && (!button || v instanceof Button)
                && (text.contentEquals(((TextView) v).getText())
                || (!button && ((TextView) v).getText().length() == 0
                    && ((TextView) v).getHint() != null
                    && text.contentEquals(((TextView) v).getHint())))) return v;
        if (v instanceof ViewGroup) {
            ViewGroup g = (ViewGroup) v;
            for (int i = 0; i < g.getChildCount(); i++) {
                View found = find(g.getChildAt(i), text, button);
                if (found != null) return found;
            }
        }
        return null;
    }

    private boolean has(String text) {
        final boolean[] found = {false};
        runOnMainSync(() -> found[0] = find(activity.getWindow().getDecorView(), text, false) != null);
        return found[0];
    }

    private boolean contains(View v, String text) {
        if (v instanceof TextView && ((TextView) v).getText().toString().contains(text)) return true;
        if (v instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) v;
            for (int i = 0; i < group.getChildCount(); i++) {
                if (contains(group.getChildAt(i), text)) return true;
            }
        }
        return false;
    }

    private boolean hasPart(String text) {
        final boolean[] found = {false};
        runOnMainSync(() -> found[0] = contains(activity.getWindow().getDecorView(), text));
        return found[0];
    }

    private boolean hasLine(View v, String text) {
        if (v instanceof TextView) {
            for (String line : ((TextView) v).getText().toString().split("\\n")) {
                if (line.equals(text)) return true;
            }
        }
        if (v instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) v;
            for (int i = 0; i < group.getChildCount(); i++) {
                if (hasLine(group.getChildAt(i), text)) return true;
            }
        }
        return false;
    }

    private boolean hasReviewHost(String host) {
        final boolean[] found = {false};
        runOnMainSync(() -> found[0] = hasLine(activity.getWindow().getDecorView(),
                "Page reviewed at " + host));
        return found[0];
    }

    private void expect(String text) {
        long end = SystemClock.uptimeMillis() + 10000;
        while (SystemClock.uptimeMillis() < end) {
            if (has(text)) { checks++; return; }
            SystemClock.sleep(100);
        }
        throw new AssertionError("Missing UI text: " + text);
    }

    // This is deliberately a real share and public HTTPS fetch. The review label
    // is emitted only after the fetched HTML has passed through BrowserReview
    // and Investigator. Do not substitute the fixture for this check.
    private void expectPublicReview(String host) throws Exception {
        long end = SystemClock.uptimeMillis() + 150000;
        long finalDeadline = Long.MAX_VALUE;
        while (SystemClock.uptimeMillis() < end) {
            boolean reviewedTitle = has("Nothing suspicious found");
            boolean reviewedHost = hasReviewHost(host);
            if (reviewedTitle && reviewedHost && !has("Checking the shared information…")
                    && !has("Reviewing the public page…")) {
                checks++;
                return;
            }
            // FINAL is logged before the UI finishes rendering. Allow a short
            // rendering window, then report the terminal result immediately.
            if (finalDeadline == Long.MAX_VALUE && scanReport().contains("FINAL ")) {
                finalDeadline = SystemClock.uptimeMillis() + 5000;
            }
            if (SystemClock.uptimeMillis() >= finalDeadline) break;
            SystemClock.sleep(250);
        }
        // Report only fixed labels and booleans. Never dump arbitrary page
        // content, shared text, URLs, or account information.
        String[] labels = {
            "Site address", host, "Nothing suspicious found", "Public content reviewed",
            "Public page redirected", "Page review incomplete",
            "Page reviewed at " + host, "Page reviewed at ycombinator.com",
            "Public page unavailable, ineligible, or timed out.",
            "Browser review unavailable or timed out.", "Browser review unavailable.",
            "Checking the shared information…", "Reviewing the public page…",
            "Phishing feed · Listed", "Phishing feed · Current check unavailable",
            "Phishing feed · No matching entry"
        };
        StringBuilder states = new StringBuilder();
        for (String label : labels) {
            if (hasPart(label)) {
                if (states.length() > 0) states.append(" | ");
                states.append(label);
            }
        }
        throw new AssertionError("Live share review did not finish as REVIEWED. Visible known states: "
                + (states.length() == 0 ? "none" : states.toString()));
    }

    private void sendSanitizedReport() {
        try {
            StringBuilder events = new StringBuilder("\nLive scan diagnostics (events only)\n");
            for (String line : scanReport().split("\\n")) {
                if (line.matches("\\+[0-9]{1,12} ms [A-Z_]{1,32} [A-Z0-9_]{1,32}")) {
                    events.append(line).append('\n');
                }
            }
            Bundle progress = new Bundle();
            progress.putString("stream", events.toString());
            sendStatus(0, progress);
        } catch (Exception ignored) {
            // Diagnostics must not mask the original test failure.
        }
    }

    // Each marker and address is a fixed test case. Never print fetched content.
    private void liveShare(String address, String host, String marker) throws Exception {
        clearScanLog();
        Intent live = new Intent(Intent.ACTION_SEND);
        live.setType("text/plain");
        live.putExtra(Intent.EXTRA_TEXT, address);
        boolean reported = false;
        try {
            launch(live);
            expect("Site address");
            expect(host);
            expectPublicReview(host);
            sendSanitizedReport();
            reported = true;
            checkLiveDiagnostics();
        } finally {
            if (!reported) sendSanitizedReport();
            if (activity != null) runOnMainSync(() -> activity.finish());
        }
        Bundle progress = new Bundle();
        progress.putString("stream", "\n" + marker + "\n");
        sendStatus(0, progress);
    }

    private void saveReviewScreen(String name) throws Exception {
        if (!capture) return;
        waitForIdleSync();
        SystemClock.sleep(700);
        Bitmap screen = getUiAutomation().takeScreenshot();
        if (screen == null) throw new AssertionError("Could not capture review screen");
        File dir = getTargetContext().getExternalFilesDir("smoke");
        if (dir == null || (!dir.isDirectory() && !dir.mkdirs()))
            throw new AssertionError("Screenshot directory unavailable");
        try (FileOutputStream out = new FileOutputStream(new File(dir, name + ".png"))) {
            if (!screen.compress(Bitmap.CompressFormat.PNG, 100, out))
                throw new AssertionError("Could not save review screen");
        } finally {
            screen.recycle();
        }
    }

    private void expectPart(String text) {
        long end = SystemClock.uptimeMillis() + 10000;
        while (SystemClock.uptimeMillis() < end) {
            if (hasPart(text)) { checks++; return; }
            SystemClock.sleep(100);
        }
        throw new AssertionError("Missing review UI label: " + text);
    }

    private void expectReviewedWarning() {
        expect("Something suspicious found");
        String[] reasons = {
            "Credentials sent to another site", "A link shows a different address",
            "Possible business impersonation", "Request to share a banking code",
            "Payment requested to receive money", "App download with sensitive request",
            "Booking payment needs confirmation", "Pressured payment request"
        };
        long end = SystemClock.uptimeMillis() + 10000;
        while (SystemClock.uptimeMillis() < end) {
            for (String reason : reasons) {
                if (hasPart(reason)) { checks++; return; }
            }
            SystemClock.sleep(100);
        }
        throw new AssertionError("Reviewed warning detail was not displayed");
    }

    // Exercise the actual Android share payload and public retrieval. Only
    // fixed event codes are printed. An unavailable page must remain scoped.
    private void scopedShare(Intent share, String host, String name, boolean missingPage)
            throws Exception {
        clearScanLog();
        try {
            launch(share);
            expect("Site address");
            expect(host);
            String report = awaitFinalReport();
            checkPrivateReport(report);
            check(report.contains("SCAN STARTED") && report.contains("FINAL "),
                    "Share did not finish");
            check(report.contains("PAGE STARTED") || report.contains("PAGE SKIPPED_"),
                    "Share did not attempt page inspection or record privacy scope");
            boolean browserCompleted = report.contains(" ms PAGE OK")
                    && report.contains(" ms BROWSER COMPLETED");
            boolean reviewedClear = browserCompleted && report.contains(" ms ANALYZER REVIEWED");
            boolean reviewedWarning = browserCompleted &&
                    ((report.contains(" ms ANALYZER SUSPICIOUS") && report.contains(" ms FINAL SUSPICIOUS"))
                    || (report.contains(" ms ANALYZER STOP") && report.contains(" ms FINAL STOP")));
            boolean finalWarning = report.contains(" ms FINAL STOP")
                    || report.contains(" ms FINAL SUSPICIOUS");
            boolean exactReviewed = reviewedClear || reviewedWarning;
            if (!exactReviewed) {
                check(!report.contains(" ms FINAL REVIEWED"), "Unreviewed exact page received a reviewed verdict");
                check(report.contains(" ms HOMEPAGE STARTED"), "Homepage review was not attempted");
                expectPart("Exact page unverified");
                expectPart("Homepage review");
                if (report.contains(" ms HOMEPAGE OK")) {
                    check(report.contains(" ms HOME_BROWSER STARTED"),
                            "Retrieved homepage did not enter browser review");
                }
                expect(finalWarning ? "Something suspicious found" : "Nothing suspicious found");
                check(!has(finalWarning ? "Nothing suspicious found" : "Something suspicious found"),
                        "Conflicting verdicts were displayed");
            } else {
                expectPart("Page reviewed at ");
                expect(finalWarning ? "Something suspicious found" : "Nothing suspicious found");
                if (reviewedWarning) {
                    expectReviewedWarning();
                    check(!has("Nothing suspicious found"), "Reviewed warning showed a reassuring verdict");
                }
            }
            if (missingPage) {
                check(report.contains(" ms PAGE HTTP_404"), "Missing page did not return HTTP 404");
                check(report.contains(" ms HOMEPAGE OK") && report.contains(" ms HOME_BROWSER COMPLETED"),
                        "Missing page homepage review did not complete");
                expectPart("Homepage review");
            }
            if ("suspicious-missing-page-share".equals(name)) {
                check(report.contains(" ms FINAL STOP") || report.contains(" ms FINAL SUSPICIOUS"),
                        "Suspicious URL signal was lost after the 404");
                expect("Something suspicious found");
            }
            if ("malformed-share".equals(name)) {
                check(!exactReviewed && !report.contains(" ms FINAL REVIEWED"),
                        "Malformed path received an exact-page reviewed verdict");
                expectPart("Only the site address could be read");
            }
            saveReviewScreen(name);
        } finally {
            sendSanitizedReport();
            if (activity != null) runOnMainSync(() -> activity.finish());
        }
    }

    private void checkRealSharePayloads() throws Exception {
        Intent linkedin = new Intent(Intent.ACTION_SEND);
        linkedin.setType("text/plain");
        linkedin.setClipData(ClipData.newRawUri("LinkedIn", Uri.parse(
                "https://www.linkedin.com/company/linkedin/")));
        scopedShare(linkedin, "www.linkedin.com", "linkedin-share", false);

        Intent amazon = new Intent(Intent.ACTION_SEND);
        amazon.setType("text/plain");
        SpannableString label = new SpannableString("View product");
        label.setSpan(new URLSpan("https://www.amazon.in/dp/B09G9HD6PD?ref_=abc"),
                0, label.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        amazon.putExtra(Intent.EXTRA_TEXT, (CharSequence) label);
        scopedShare(amazon, "www.amazon.in", "amazon-share", false);

        Intent missing = new Intent(Intent.ACTION_SEND);
        missing.setType("text/plain");
        missing.putExtra(Intent.EXTRA_TEXT,
                "https://www.ycombinator.com/intentionally-missing-link-check-404");
        scopedShare(missing, "www.ycombinator.com", "missing-page-share", true);

        Intent suspiciousMissing = new Intent(Intent.ACTION_SEND);
        suspiciousMissing.setType("text/plain");
        suspiciousMissing.putExtra(Intent.EXTRA_TEXT,
                "https://www.ycombinator.com/intentionally-missing-link-check-404?next=https%3A%2F%2Fexample.com%2Fupdate.apk");
        scopedShare(suspiciousMissing, "www.ycombinator.com", "suspicious-missing-page-share", true);

        Intent malformed = new Intent(Intent.ACTION_SEND);
        malformed.setType("text/plain");
        malformed.putExtra(Intent.EXTRA_TEXT, "https://www.linkedin.com/posts/%broken");
        scopedShare(malformed, "www.linkedin.com", "malformed-share", false);
    }

    private void checkShareVariants() {
        Intent auxiliary = new Intent(Intent.ACTION_SEND);
        auxiliary.setType("text/plain");
        auxiliary.putExtra(Intent.EXTRA_TEXT, "https://example.com/");
        auxiliary.setClipData(ClipData.newRawUri("Duplicate", Uri.parse("https://example.com/")));
        StringBuilder large = new StringBuilder();
        for (int i = 0; i < 16001; i++) large.append('x');
        auxiliary.putExtra(Intent.EXTRA_SUBJECT, large.toString());
        auxiliary.putExtra(Intent.EXTRA_HTML_TEXT, large.toString());
        launch(auxiliary);
        expect("Site address");
        expect("example.com");
        runOnMainSync(() -> activity.finish());

        Intent multiple = new Intent(Intent.ACTION_SEND_MULTIPLE);
        multiple.setType("text/plain");
        java.util.ArrayList<CharSequence> links = new java.util.ArrayList<>();
        links.add("https://example.com/");
        links.add("https://example.org/");
        multiple.putCharSequenceArrayListExtra(Intent.EXTRA_TEXT, links);
        launch(multiple);
        expect("Which link?");
        expect("1  ·  example.com");
        expect("2  ·  example.org");
        runOnMainSync(() -> activity.finish());

        Intent process = new Intent(Intent.ACTION_PROCESS_TEXT);
        process.setType("text/plain");
        process.putExtra(Intent.EXTRA_PROCESS_TEXT, (CharSequence) "https://example.com/");
        launch(process);
        expect("Site address");
        expect("example.com");
        runOnMainSync(() -> activity.finish());
    }

    private void click(String text) {
        final boolean[] clicked = {false};
        runOnMainSync(() -> {
            View v = find(activity.getWindow().getDecorView(), text, true);
            if (v != null) clicked[0] = v.performClick();
        });
        if (!clicked[0]) throw new AssertionError("Could not click: " + text);
        waitForIdleSync();
    }

    private void clipboard(String text) {
        runOnMainSync(() -> {
            ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("Smoke test", text));
        });
    }

    private void browserFixture() throws Exception {
        CountDownLatch done = new CountDownLatch(1);
        AtomicReference<String> evidence = new AtomicReference<>("");
        runOnMainSync(() -> {
            try {
                ClassLoader loader = activity.getClassLoader();
                Class<?> review = loader.loadClass("in.linkcheck.app.BrowserReview");
                Class<?> callback = loader.loadClass("in.linkcheck.app.BrowserReview$Callback");
                Object listener = Proxy.newProxyInstance(loader, new Class<?>[]{callback}, (proxy, method, args) -> {
                    if ("done".equals(method.getName())) {
                        evidence.set((String) args[0]);
                        done.countDown();
                    }
                    return null;
                });
                review.getMethod("start", Activity.class, String.class, String.class, callback).invoke(null,
                    activity, "https://example.com/start",
                    "<html><head><title>Fixture</title></head><body><h1>Account notice</h1>"
                    + "<form action='/submit' method='post'><input name='code'><button>Continue</button></form>"
                    + "<script>document.body.innerHTML='SCRIPT RAN'</script></body></html>", listener);
            } catch (Exception e) {
                evidence.set("ERROR: " + e);
                done.countDown();
            }
        });
        if (!done.await(20, TimeUnit.SECONDS)) throw new AssertionError("WebView fixture timed out");
        JSONObject json = new JSONObject(evidence.get());
        if (!json.getString("text").contains("Account notice")
                || json.getString("text").contains("SCRIPT RAN")
                || json.getJSONArray("forms").length() != 1
                || !json.getJSONArray("forms").getJSONObject(0).getString("action").equals("https://example.com/submit"))
            throw new AssertionError("Unexpected WebView evidence: " + json);
        checks++;
    }

    private Class<?> scanLogClass() throws Exception {
        return activity.getClassLoader().loadClass("in.linkcheck.app.ScanLog");
    }

    private String scanReport() throws Exception {
        return (String) scanLogClass().getMethod("report", Context.class).invoke(null, activity);
    }

    private void clearScanLog() throws Exception {
        scanLogClass().getMethod("clear", Context.class).invoke(null, activity);
    }

    private void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
        checks++;
    }

    private void checkPrivateReport(String report) {
        check(!report.contains("://") && !report.contains("ycombinator.com")
                && !report.contains("example.com") && !report.contains("private.example.test")
                && !report.contains("PRIVATE_SMOKE_SECRET"),
                "Diagnostics contain shared address data");
    }

    private void checkLiveDiagnostics() throws Exception {
        String report = scanReport();
        checkPrivateReport(report);
        check(report.contains("SCAN STARTED") && report.contains("FINAL REVIEWED"),
                "Live scan diagnostics lack start or outcome");
        click("Diagnostics");
        expect("Diagnostics");
        check(hasPart("Link Check scan diagnostics"), "Diagnostics report was not displayed");
        click("Clear log");
        check(hasPart("No scans recorded."), "Clear did not refresh diagnostics");
        check(scanReport().contains("No scans recorded."), "Clear did not remove scan records");
        click("Back");
    }

    private String awaitFinalReport() throws Exception {
        long end = SystemClock.uptimeMillis() + 150000;
        while (SystemClock.uptimeMillis() < end) {
            String report = scanReport();
            if (report.contains("FINAL ")) return report;
            SystemClock.sleep(250);
        }
        throw new AssertionError("Scan did not finish");
    }

    private void checkSyntheticTokenDiagnostics() throws Exception {
        clearScanLog();
        Intent share = new Intent(Intent.ACTION_SEND);
        share.setType("text/plain");
        share.putExtra(Intent.EXTRA_TEXT, "https://www.ycombinator.com/?token=PRIVATE_SMOKE_SECRET");
        try {
            launch(share);
            expect("Site address");
            expectPublicReview("www.ycombinator.com");
            String report = awaitFinalReport();
            checkPrivateReport(report);
            check(report.contains("PAGE STARTED") && report.contains("PAGE OK")
                    && report.contains("FINAL REVIEWED"), "Synthetic token page was not reviewed");
        } finally {
            sendSanitizedReport();
            if (activity != null) runOnMainSync(() -> activity.finish());
        }
    }

    private void checkWarningDiagnostics() throws Exception {
        clearScanLog();
        Intent share = new Intent(Intent.ACTION_SEND);
        share.setType("text/plain");
        share.putExtra(Intent.EXTRA_TEXT, "https://example.com/app.apk");
        try {
            launch(share);
            expect("Something suspicious found");
            expectPart("Don’t install this file");
            String report = awaitFinalReport();
            checkPrivateReport(report);
            check(report.contains("PAGE STARTED") && (report.contains("PAGE HTTP_404") || report.contains("PAGE OK")),
                    "Warning page did not receive a public HTTP response");
            check(report.contains("FINAL STOP"), "Page retrieval lost the initial stop warning");
            expect("Something suspicious found");
        } finally {
            sendSanitizedReport();
            if (activity != null) runOnMainSync(() -> activity.finish());
        }
    }

    private void checkLogBounds() throws Exception {
        clearScanLog();
        Class<?> log = scanLogClass();
        Method begin = log.getMethod("begin", Context.class);
        Method event = log.getMethod("event", String.class, String.class);
        Object old = begin.invoke(null, activity);
        event.invoke(old, "https://example.com/PRIVATE_SMOKE_SECRET", "PRIVATE_SMOKE_SECRET");
        String redacted = scanReport();
        checkPrivateReport(redacted);
        check(redacted.contains("UNKNOWN UNKNOWN"), "Unrecognized event values were not redacted");
        for (int i = 0; i < 25; i++) {
            Object current = begin.invoke(null, activity);
            for (int j = 0; j < 70; j++) event.invoke(current, "PAGE", "OK");
        }
        String bounded = scanReport();
        int scans = 0, events = 0;
        for (String line : bounded.split("\\n")) {
            if (line.startsWith("Scan ")) scans++;
            if (line.startsWith("+") && line.contains(" ms ")) events++;
        }
        check(scans == 20 && events == 20 * 64, "Diagnostics exceeded or lost bounded history");
        clearScanLog();
        event.invoke(old, "FINISH", "COMPLETE");
        check(scanReport().contains("No scans recorded."), "Late event recreated cleared history");
    }

    @Override public void onStart() {
        Bundle result = new Bundle();
        try {
            launch(new Intent(Intent.ACTION_MAIN));
            // The script clears app data before starting.
            expect("Check a link with confidence.");
            click("हिन्दी");
            expect("लिंक जाँचें, फिर खोलें।");
            runOnMainSync(() -> activity.finish());
            launch(new Intent(Intent.ACTION_MAIN));
            expect("लिंक जाँचें, फिर खोलें।");
            click("English");
            expect("Check a link with confidence.");

            clipboard("This message contains no website address.");
            click("Paste from clipboard");
            expect("No link found");
            click("Enter a link");
            expect("Paste or type a link");

            clipboard("https://example.com and https://example.org");
            click("Paste from clipboard");
            expect("Which link?");
            expect("1  ·  example.com");
            click("1  ·  example.com");
            expect("Site address");
            click("Choose another link");
            expect("Which link?");
            runOnMainSync(() -> activity.finish());

            Intent share = new Intent(Intent.ACTION_SEND);
            share.setType("text/plain");
            share.putExtra(Intent.EXTRA_TEXT, "Shared https://example.com and https://example.org");
            launch(share);
            expect("Which link?");
            expect("2  ·  example.org");
            runOnMainSync(() -> activity.finish());

            Intent single = new Intent(Intent.ACTION_SEND);
            single.setType("text/plain");
            single.putExtra(Intent.EXTRA_TEXT, "https://example.com/app.apk");
            launch(single);
            expect("Something suspicious found");
            expect("Site address");
            browserFixture();
            runOnMainSync(() -> activity.finish());

            Bundle progress = new Bundle();
            progress.putString("stream", "\nChecking live public share review (network required)\n");
            sendStatus(0, progress);
            liveShare("https://www.ycombinator.com/", "www.ycombinator.com",
                    "LINKCHECK_LIVE_YC_HOME_OK");
            liveShare("https://news.ycombinator.com/item?id=8863", "news.ycombinator.com",
                    "LINKCHECK_LIVE_HN_ITEM_OK");
            liveShare("https://www.ycombinator.com/companies/stripe", "www.ycombinator.com",
                    "LINKCHECK_LIVE_YC_STRIPE_OK");

            checkShareVariants();
            checkRealSharePayloads();
            checkSyntheticTokenDiagnostics();
            checkWarningDiagnostics();
            checkLogBounds();

            Intent empty = new Intent(Intent.ACTION_SEND);
            empty.setType("text/plain");
            empty.putExtra(Intent.EXTRA_TEXT, "A shared message without a link");
            launch(empty);
            expect("No link found");
            runOnMainSync(() -> activity.finish());

            StringBuilder oversized = new StringBuilder();
            for (int i = 0; i < 16001; i++) oversized.append('x');
            Intent large = new Intent(Intent.ACTION_SEND);
            large.setType("text/plain");
            large.putExtra(Intent.EXTRA_TEXT, oversized.toString());
            launch(large);
            expect("Please share one link");
            runOnMainSync(() -> activity.finish());
            result.putString("stream", "\nLINKCHECK_SMOKE_OK: " + checks + " UI assertions\n");
            finish(Activity.RESULT_OK, result);
        } catch (Throwable failure) {
            fail(result, failure);
        }
    }

    private void fail(Bundle result, Throwable failure) {
        result.putString("stream", "\nLINKCHECK_SMOKE_FAILED: " + android.util.Log.getStackTraceString(failure));
        finish(Activity.RESULT_CANCELED, result);
    }
}
