package in.linkcheck.app.smoke;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.os.SystemClock;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.TextView;
import java.lang.reflect.Proxy;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.json.JSONObject;

/** Runs against the installed app on a real Android runtime without test libraries. */
public final class SmokeRunner extends Instrumentation {
    private Activity activity;
    private int checks;

    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        start();
    }

    private void launch(Intent intent) {
        if (Intent.ACTION_SEND.equals(intent.getAction())) {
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

    private void expect(String text) {
        long end = SystemClock.uptimeMillis() + 10000;
        while (SystemClock.uptimeMillis() < end) {
            if (has(text)) { checks++; return; }
            SystemClock.sleep(100);
        }
        throw new AssertionError("Missing UI text: " + text);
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

    @Override public void onStart() {
        Bundle result = new Bundle();
        try {
            launch(new Intent(Intent.ACTION_MAIN));
            // The script clears app data before starting.
            expect("A moment to check a link.");
            click("हिन्दी");
            expect("लिंक जाँचें, फिर खोलें।");
            runOnMainSync(() -> activity.finish());
            launch(new Intent(Intent.ACTION_MAIN));
            expect("लिंक जाँचें, फिर खोलें।");
            click("English");
            expect("A moment to check a link.");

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
            expect("Don’t install this file");
            expect("Site address");
            browserFixture();
            runOnMainSync(() -> activity.finish());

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
