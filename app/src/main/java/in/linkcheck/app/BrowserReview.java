package in.linkcheck.app;

import android.app.Activity;
import android.graphics.Color;
import android.os.Handler;
import android.os.Looper;
import android.webkit.WebResourceRequest;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import org.json.JSONTokener;
import org.json.JSONObject;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/** Renders previously retrieved HTML with network access and page scripts disabled. */
public final class BrowserReview {
    public interface Callback { void done(String evidenceJson); }
    private BrowserReview() {}
    private static final int MAX_EXTRACTOR_BYTES = 256 * 1024;
    private static final String POLICY = "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src 'none'; connect-src 'none'; frame-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'\">";
    private static String extractor(Activity activity) throws Exception {
        try (InputStream in = activity.getAssets().open("extract.js"); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int count;
            while ((count = in.read(buffer)) != -1) {
                if (count > MAX_EXTRACTOR_BYTES - out.size()) throw new java.io.IOException("Extractor too large");
                out.write(buffer, 0, count);
            }
            return out.toString("UTF-8");
        }
    }
    public static void start(Activity activity, String finalUrl, String html, Callback callback) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            new Handler(Looper.getMainLooper()).post(() -> start(activity, finalUrl, html, callback));
            return;
        }
        // UTF-8 decoding cannot produce more UTF-16 code units than input bytes.
        if (activity.isFinishing() || activity.isDestroyed() || html == null || html.length() > PageCheck.MAX_HTML_BYTES) {
            callback.done("");
            return;
        }
        try {
            String quotedUrl = JSONObject.quote(finalUrl == null ? "" : finalUrl)
                .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029");
            String script = extractor(activity) + "(" + quotedUrl + ")";
            WebView view = new WebView(activity);
            Handler handler = new Handler(Looper.getMainLooper());
            FrameLayout root = activity.findViewById(android.R.id.content);
            // A transparent, noninteractive view remains laid out for DOM measurement.
            view.setAlpha(0f);
            view.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS);
            view.setClickable(false);
            view.setOnTouchListener((v, event) -> false);
            view.setFocusable(false);
            view.setDownloadListener((url, agent, disposition, mime, length) -> { });
            view.setBackgroundColor(Color.WHITE);
            WebSettings settings = view.getSettings();
            settings.setJavaScriptEnabled(true);
            settings.setBlockNetworkLoads(true);
            settings.setBlockNetworkImage(true);
            settings.setAllowFileAccess(false);
            settings.setAllowContentAccess(false);
            settings.setDomStorageEnabled(false);
            settings.setDatabaseEnabled(false);
            settings.setGeolocationEnabled(false);
            settings.setJavaScriptCanOpenWindowsAutomatically(false);
            settings.setSupportMultipleWindows(false);
            settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
            final boolean[] finished = {false};
            Runnable timeout = new Runnable() {
                @Override public void run() {
                    if (finished[0]) return;
                    finished[0] = true;
                    if (view.getParent() instanceof ViewGroup) ((ViewGroup) view.getParent()).removeView(view);
                    view.stopLoading();
                    view.destroy();
                    callback.done("");
                }
            };
            view.setWebViewClient(new WebViewClient() {
                @Override public boolean shouldOverrideUrlLoading(WebView v, String url) { return true; }
                @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest request) { return true; }
                @Override public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest request) {
                    return new WebResourceResponse("text/plain", "UTF-8", new ByteArrayInputStream(new byte[0]));
                }
                @Override public boolean onRenderProcessGone(WebView v, RenderProcessGoneDetail detail) {
                    timeout.run();
                    return true;
                }
                @Override public void onPageFinished(WebView v, String url) {
                    if (finished[0]) return;
                    v.evaluateJavascript(script, value -> {
                        if (finished[0]) return;
                        String evidence = "";
                        try {
                            Object decoded = new JSONTokener(value).nextValue();
                            if (decoded instanceof String && ((String) decoded).startsWith("{")) evidence = (String) decoded;
                        } catch (Exception ignored) { }
                        finished[0] = true;
                        handler.removeCallbacks(timeout);
                        if (view.getParent() instanceof ViewGroup)
                            ((ViewGroup) view.getParent()).removeView(view);
                        view.stopLoading();
                        view.destroy();
                        callback.done(evidence);
                    });
                }
            });
            root.addView(view, 0, new FrameLayout.LayoutParams(Math.max(1, activity.getResources().getDisplayMetrics().widthPixels), 900));
            handler.postDelayed(timeout, 6000);
            view.loadDataWithBaseURL("https://review.invalid/", POLICY + html, "text/html", "UTF-8", null);
        } catch (Exception ignored) { callback.done(""); }
    }
}
