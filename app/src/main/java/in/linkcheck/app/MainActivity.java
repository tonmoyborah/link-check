package in.linkcheck.app;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.WindowInsets;
import android.content.res.Configuration;
import android.widget.FrameLayout;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public final class MainActivity extends Activity {
    private static final int BG = 0xff090f1d, INK = 0xffedf5ff, MUTED = 0xffa7b9ce;
    private static final int TEAL = 0xff70eee2, PALE = 0xff142b3b, LINE = 0xff30455a;
    private static final int WHITE = 0xff142134, RED = 0xffff9c98, RED_BG = 0xff321e2b;
    private static final int AMBER = 0xffffce78, AMBER_BG = 0xff32291e;
    private static final int MATCH = 0xff70eee2;
    private static final int ON_ACCENT = 0xff08232b;
    private Typeface regularFace, boldFace;
    private Typeface face(boolean bold) {
        if (bold && boldFace != null) return boldFace;
        if (!bold && regularFace != null) return regularFace;
        try {
            Typeface f = Typeface.createFromAsset(getAssets(), bold ? "type/Manrope_700Bold.ttf" : "type/Manrope_400Regular.ttf");
            if (bold) boldFace = f; else regularFace = f;
            return f;
        } catch (RuntimeException e) {
            return Typeface.create(bold ? "sans-serif-medium" : "sans-serif", Typeface.NORMAL);
        }
    }
    private static final int MAX_INPUT = 16000;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private static final ExecutorService feedWorker = Executors.newSingleThreadExecutor();
    private final ExecutorService historyWorker = Executors.newSingleThreadExecutor();
    private Future<?> pending;
    private int generation;
    private boolean hindi;
    private String shared = "";
    private List<String> targets = Collections.emptyList();
    private int selected = -1;
    private Checker.Result result;
    private Checker.Result addressResult;
    private final List<Checker.Result> warnings = new ArrayList<>();
    private boolean addressChecked, publicReviewed, exactIncomplete;
    private boolean checking;
    private boolean reviewing;
    private int scanStage;
    private boolean animateResult;
    private boolean reviewed;
    private String reputation = "";
    private String history = "";
    private String platform = "";
    private String pageEvidence = "";
    private String homeEvidence = "";
    private boolean hostRecovery, scopeOnly, homeAttempted;
    private boolean destinationChanged;
    private ScanLog activeLog;
    private boolean diagnostics;
    private boolean selectionScreen;
    private boolean inputScreen = true;
    private boolean oversized;
    private String draft = "";
    private FrameLayout contentShell;
    private ScrollView scroll;
    private LinearLayout page;
    private EditText input;

    private int dp(float v) { return (int) (v * getResources().getDisplayMetrics().density + .5f); }
    private String tr(String en, String hi) { return hindi ? hi : en; }
    private int width() { return ViewGroup.LayoutParams.MATCH_PARENT; }
    private void pad(View v, int l, int t, int r, int b) { v.setPadding(dp(l), dp(t), dp(r), dp(b)); }
    private GradientDrawable shape(int color, int radius, int border) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(radius));
        if (border != 0) d.setStroke(dp(1), border);
        return d;
    }
    private TextView text(String s, float size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(size);
        t.setTextColor(color);
        t.setIncludeFontPadding(true);
        t.setTypeface(face(bold));
        t.setBreakStrategy(android.text.Layout.BREAK_STRATEGY_HIGH_QUALITY);
        return t;
    }
    private LinearLayout column() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }
    private LinearLayout row() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.HORIZONTAL);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }
    private void add(LinearLayout p, View v) {
        p.addView(v, new LinearLayout.LayoutParams(width(), ViewGroup.LayoutParams.WRAP_CONTENT));
    }
    private void space(LinearLayout p, int h) {
        p.addView(new View(this), new LinearLayout.LayoutParams(1, dp(h)));
    }
    private void weight(LinearLayout p, View v) {
        p.addView(v, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
    }
    private Button button(String s, boolean primary, Runnable action) {
        Button b = new ActionButton(this, primary && inputScreen && !diagnostics);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextSize(16);
        b.setTypeface(face(true));
        b.setTextColor(primary ? ON_ACCENT : INK);
        android.graphics.drawable.Drawable fill;
        if (primary) {
            GradientDrawable gradient = new GradientDrawable(GradientDrawable.Orientation.LEFT_RIGHT,
                    new int[]{0xff72f0dc, 0xff65d9f0});
            gradient.setCornerRadius(dp(16));
            fill = gradient;
        } else fill = shape(WHITE, 16, LINE);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(primary ? 0x330d4350 : 0x336feee2), fill, null));
        b.setStateListAnimator(null);
        b.setMinHeight(dp(52));
        b.setMinimumHeight(dp(52));
        pad(b, 16, 10, 16, 10);
        b.setOnClickListener(v -> ((ActionButton) v).activate(action));
        return b;
    }
    private static final class ActionButton extends Button {
        private final boolean pulse;
        private android.animation.ObjectAnimator animator;
        private boolean activating;
        ActionButton(Context context, boolean pulse) { super(context); this.pulse = pulse; }
        @Override protected void onAttachedToWindow() {
            super.onAttachedToWindow();
            if (pulse && (android.os.Build.VERSION.SDK_INT < 26 || android.animation.ValueAnimator.areAnimatorsEnabled())) {
                android.animation.PropertyValuesHolder x = android.animation.PropertyValuesHolder.ofFloat(View.SCALE_X, 1f, 1.025f);
                android.animation.PropertyValuesHolder y = android.animation.PropertyValuesHolder.ofFloat(View.SCALE_Y, 1f, 1.04f);
                animator = android.animation.ObjectAnimator.ofPropertyValuesHolder(this, x, y);
                animator.setDuration(1400);
                animator.setRepeatCount(android.animation.ValueAnimator.INFINITE);
                animator.setRepeatMode(android.animation.ValueAnimator.REVERSE);
                animator.start();
            }
        }
        void activate(Runnable action) {
            if (activating) return;
            if (!pulse || (android.os.Build.VERSION.SDK_INT >= 26 && !android.animation.ValueAnimator.areAnimatorsEnabled())) {
                action.run();
                return;
            }
            activating = true;
            if (animator != null) animator.cancel();
            animate().scaleX(.97f).scaleY(.96f).setDuration(90).withEndAction(() -> {
                if (isAttachedToWindow()) action.run();
            }).start();
        }
        @Override protected void onDetachedFromWindow() {
            if (animator != null) animator.cancel();
            animate().cancel();
            activating = false;
            setScaleX(1f); setScaleY(1f);
            super.onDetachedFromWindow();
        }
    }
    private void addButton(LinearLayout p, String label, boolean primary, Runnable action) {
        add(p, button(label, primary, action));
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        SharedPreferences prefs = getSharedPreferences("display", MODE_PRIVATE);
        hindi = prefs.getBoolean("hindi", false);
        // Prevent private links or text from appearing in the system recents preview.
        if (android.os.Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false);
        else getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        if (android.os.Build.VERSION.SDK_INT >= 30) getWindow().setDecorFitsSystemWindows(false);
        if (android.os.Build.VERSION.SDK_INT >= 29) {
            getWindow().setNavigationBarContrastEnforced(false);
        }
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        int flags = 0;
        getWindow().getDecorView().setSystemUiVisibility(flags);
        receive(getIntent());
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        receive(intent);
    }

    private void receive(Intent intent) {
        if (intent != null && (Intent.ACTION_SEND.equals(intent.getAction())
                || Intent.ACTION_SEND_MULTIPLE.equals(intent.getAction())
                || Intent.ACTION_PROCESS_TEXT.equals(intent.getAction()))) {
            String raw = ShareInput.read(intent);
            accept(raw == null ? "" : raw);
            // The activity keeps the selected material only in memory.
            setIntent(new Intent(this, MainActivity.class));
            return;
        }
        home("");
    }

    private void cancelWork() {
        if (activeLog != null && checking) activeLog.event("SCAN", "CANCELLED");
        activeLog = null;
        generation++;
        if (pending != null) pending.cancel(true);
        pending = null;
    }

    private void home(String initial) {
        diagnostics = false;
        cancelWork();
        shared = "";
        targets = Collections.emptyList();
        selected = -1;
        result = null;
        checking = false;
        selectionScreen = false;
        inputScreen = true;
        oversized = false;
        draft = initial;
        render();
    }

    private void accept(String value) {
        diagnostics = false;
        cancelWork();
        shared = value == null ? "" : value;
        oversized = shared.length() > MAX_INPUT;
        targets = Collections.emptyList();
        selected = -1;
        result = null;
        checking = false;
        inputScreen = false;
        selectionScreen = false;
        draft = "";
        if (!oversized) {
            try { targets = new ArrayList<>(Checker.links(shared)); }
            catch (RuntimeException ignored) { targets = Collections.emptyList(); }
        }
        hostRecovery = false;
        if (!oversized && targets.isEmpty()) {
            String recovered = HomeReview.recover(shared);
            if (recovered != null && !recovered.isEmpty()) {
                targets = Collections.singletonList(recovered);
                hostRecovery = true;
            }
        }
        if (targets.isEmpty() || oversized) {
            ScanLog log = ScanLog.begin(this);
            log.event("INPUT", oversized ? "TOO_LARGE" : "NO_LINK");
            log.event("SCAN", "INVALID");
        }
        if (targets.size() >= 13) {
            oversized = true;
            targets = Collections.emptyList();
            shared = "";
            selectionScreen = true;
            render();
        } else if (targets.size() == 1) {
            startCheck(0);
        } else {
            selectionScreen = true;
            render();
        }
    }

    private int severity(String level) {
        if ("STOP".equals(level)) return 4;
        if ("SUSPICIOUS".equals(level)) return 3;
        if ("INVALID".equals(level)) return 2;
        if ("MATCH".equals(level)) return 1;
        return 0;
    }

    private static boolean isWarning(Checker.Result finding) {
        return finding != null && ("STOP".equals(finding.level) || "SUSPICIOUS".equals(finding.level));
    }

    private void rememberWarning(Checker.Result finding) {
        if (!isWarning(finding)) return;
        for (Checker.Result previous : warnings) {
            if (previous.title.equals(finding.title) && previous.reason.equals(finding.reason)) return;
        }
        int index = 0;
        while (index < warnings.size() && severity(warnings.get(index).level) >= severity(finding.level)) index++;
        warnings.add(index, finding);
    }

    private void mergeFinding(Checker.Result finding) {
        if (finding == null) return;
        rememberWarning(finding);
        if (result == null || severity(finding.level) > severity(result.level)) result = finding;
    }

    private void startCheck(int index) {
        if (index < 0 || index >= targets.size()) return;
        cancelWork();
        selected = index;
        selectionScreen = false;
        inputScreen = false;
        final String link = targets.get(index);
        final String context = targets.size() > 1 ? link : shared;
        final String fallbackLink = hostRecovery ? shared : link;
        final boolean hostOnly = hostRecovery || Checker.partialLink(link) || malformedHostLink(link);
        final String address = malformedHostLink(link) ? HomeReview.origin(link) : link;
        scopeOnly = hostOnly;
        final boolean language = hindi;
        final int ticket = generation;
        final ScanLog log = ScanLog.begin(this);
        activeLog = log;
        log.event("SCAN", "STARTED");
        log.event("INPUT", "RECOGNIZED");
        try { result = Checker.quick(address, language); }
        catch (RuntimeException ignored) { result = null; }
        warnings.clear();
        rememberWarning(result);
        addressChecked = result != null && !"INVALID".equals(result.level);
        publicReviewed = false;
        exactIncomplete = true;
        log.event("QUICK", resultCode(result));
        addressResult = result;
        checking = true;
        scanStage = 0;
        animateResult = false;
        reviewing = false;
        reviewed = false;
        reputation = "";
        history = "";
        platform = "";
        pageEvidence = "";
        homeEvidence = "";
        homeAttempted = false;
        destinationChanged = false;
        render();
        pending = worker.submit(() -> {
            Checker.Result deep = null;
            Checker.Result fallback = null;
            String rep = "UNAVAILABLE", platformName = "";
            String site = displaySite(address);
            try { deep = Checker.deep(address, context, language); } catch (RuntimeException ignored) { }
            log.event("DEEP", resultCode(deep));
            try {
                fallback = Fallback.check(fallbackLink, context, language);
                log.event("FALLBACK", fallback == null ? "CLEAR" : resultCode(fallback));
            } catch (RuntimeException ignored) { log.event("FALLBACK", "ERROR"); }
            try (java.io.InputStream bundled = getAssets().open("phishing-sha256.bin")) {
                rep = Reputation.check(new java.io.File(getFilesDir(), "phishing-index.bin"), bundled, site);
            } catch (Exception ignored) { }
            log.event("REPUTATION", reputationCode(rep));
            final Checker.Result localResult = deep;
            final Checker.Result fallbackResult = fallback;
            final String localReputation = rep;
            runOnUiThread(() -> {
                if (ticket != generation || isFinishing() || isDestroyed()) return;
                mergeFinding(localResult);
                // A direct installer already has a specific warning from the address check.
                boolean directInstaller = link.matches("(?i).*\\.(?:apk|xapk|apks)(?:[?#].*)?");
                boolean duplicateInstaller = directInstaller && isWarning(addressResult) && fallbackResult != null
                    && (fallbackResult.title.equals("Don’t open this link") || fallbackResult.title.equals("यह लिंक न खोलें"));
                if (!duplicateInstaller) mergeFinding(fallbackResult);
                if ("HIT".equals(localReputation) || "STALE_HIT".equals(localReputation)) {
                    mergeFinding(new Checker.Result("STOP",
                        language ? "इस साइट की फ़िशिंग रिपोर्ट मिली" : "This site has a phishing report",
                        language ? "साइट फ़िशिंग सूची में है।" : "The site name appears in a phishing feed.",
                        language ? "इस लिंक को न खोलें।" : "Avoid this link.", "", ""));
                }
                reputation = localReputation;
                render();
            });
            scheduleFeedRefresh();
            if (Thread.currentThread().isInterrupted()) return;
            try (java.io.InputStream bundled = getAssets().open("phishing-sha256.bin")) {
                String updated = Reputation.check(new java.io.File(getFilesDir(), "phishing-index.bin"), bundled, site);
                if ("HIT".equals(updated) || !"HIT".equals(rep)) rep = updated;
            } catch (Exception ignored) { }
            final String finalRep = rep;
            log.event("REPUTATION_UPDATED", reputationCode(finalRep));
            historyWorker.submit(() -> {
                String checked = "";
                try { if (PageCheck.eligible(address)) checked = DomainHistory.check(site, language); } catch (RuntimeException ignored) { }
                log.event("DOMAIN", checked.isEmpty() ? "UNAVAILABLE" : "FOUND");
                final String value = checked;
                runOnUiThread(() -> {
                    if (ticket == generation && !isFinishing() && !isDestroyed()) {
                        history = value;
                        // Preserve the attached review view until the browser callback completes.
                        if (!reviewing) render();
                    }
                });
            });
            try { platformName = Checker.platform(site); } catch (RuntimeException ignored) { }
            final String finalPlatform = platformName;
            String[] obtained = null;
            Checker.Result routeWarning = null;
            String inspectionDetail = "";
            runOnUiThread(() -> {
                if (ticket == generation && !isDestroyed()) {
                    reviewing = true;
                    scanStage = 1;
                    if (!diagnostics) render();
                }
            });
            log.event("PAGE", hostOnly ? "SKIPPED_PARTIAL" : "STARTED");
            try {
                PageCheck.Outcome outcome = hostOnly ? null : PageCheck.inspect(link, language);
                if (hostOnly) {
                    inspectionDetail = language ? "पूरा पेज पता उपलब्ध नहीं है। केवल होस्ट पहचाना गया है।"
                            : "The full page address is unavailable. Only the host was identified.";
                } else
                if (outcome != null) {
                    if (outcome.hops != null) {
                        for (String hop : outcome.hops) log.event("PAGE_HOP", hop);
                    }
                    log.event("PAGE", outcome.code);
                    obtained = outcome.data;
                    routeWarning = outcome.routeWarning;
                    log.event("ROUTE", resultCode(routeWarning));
                    inspectionDetail = outcome.detail == null ? "" : outcome.detail;
                } else log.event("PAGE", "UNAVAILABLE");
            } catch (RuntimeException ignored) { log.event("PAGE", "ERROR"); }
            final String[] pageData = obtained;
            final Checker.Result finalRouteWarning = routeWarning;
            final String inspectionFailure = inspectionDetail;
            Checker.Result redirected = null;
            if (pageData != null && pageData.length >= 2 && !pageData[0].equals(link)) {
                try {
                    redirected = Checker.quick(pageData[0], language);
                    String finalHost = Checker.displayHost(pageData[0]);
                    try (java.io.InputStream bundled = getAssets().open("phishing-sha256.bin")) {
                        String finalReport = Reputation.check(new java.io.File(getFilesDir(), "phishing-index.bin"), bundled, finalHost);
                        if ("HIT".equals(finalReport) || "STALE_HIT".equals(finalReport)) {
                            redirected = new Checker.Result("STOP",
                                language ? "अंतिम साइट की फ़िशिंग रिपोर्ट मिली" : "Destination has a phishing report",
                                language ? "अंतिम पते की फ़िशिंग सूची में रिपोर्ट है।" : "The destination appears in a phishing list.",
                                language ? "लिंक न खोलें।" : "Avoid this link.", "", "");
                        }
                    }
                } catch (Exception ignored) { }
            }
            if (redirected != null) log.event("REDIRECT", resultCode(redirected));
            final Checker.Result finalRedirect = redirected;
            runOnUiThread(() -> {
                if (ticket != generation || isFinishing() || isDestroyed()) return;
                reputation = finalRep;
                
                destinationChanged = pageData != null && pageData.length >= 2 &&
                        !Checker.displayHost(pageData[0]).equalsIgnoreCase(Checker.displayHost(link));
                platform = !destinationChanged && addressResult != null && "MATCH".equals(addressResult.level)
                        && finalPlatform != null ? finalPlatform : "";
                mergeFinding(finalRouteWarning);
                if ("HIT".equals(finalRep) || "STALE_HIT".equals(finalRep)) {
                    boolean old = "STALE_HIT".equals(finalRep);
                    mergeFinding(new Checker.Result("STOP",
                        old ? tr("Older phishing report", "पुरानी फ़िशिंग रिपोर्ट") : tr("Phishing report found", "फ़िशिंग रिपोर्ट मिली"),
                        old ? tr("An older list reported this site.", "पुरानी सूची में यह साइट दर्ज है।") : tr("This site appears in a phishing report.", "इस साइट की फ़िशिंग रिपोर्ट मिली है।"),
                        tr("Avoid this link.", "इस लिंक से बचें।"), "", ""));
                }
                if (finalRedirect != null) {
                    pageEvidence = tr("Destination · ", "अंतिम पता · ") + Checker.displayHost(pageData[0]);
                    mergeFinding(finalRedirect);
                }
                if (pageData == null || pageData.length < 2) {
                    finishReview(ticket, log, null, !inspectionFailure.isEmpty() ? inspectionFailure : tr("Public page inspection could not finish.", "सार्वजनिक पेज की जाँच पूरी नहीं हो सकी।"));
                    return;
                }
                try {
                    scanStage = 2;
                    if (!diagnostics) render();
                    log.event("BROWSER", "STARTED");
                    BrowserReview.start(this, pageData[0], pageData[1], evidence -> {
                        if (ticket != generation || isDestroyed()) return;
                        log.event("BROWSER", evidence == null || evidence.isEmpty() ? "UNAVAILABLE" : "COMPLETED");
                        pending = worker.submit(() -> {
                            Checker.Result finding = null;
                            try { if (evidence != null && !evidence.isEmpty()) finding = Investigator.assess(link, pageData[0], evidence, language); }
                            catch (RuntimeException ignored) { }
                            log.event("ANALYZER", resultCode(finding));
                            final Checker.Result reviewedResult = finding;
                            boolean routeUnreviewed = fragmentRoute(link) || fragmentRoute(pageData[0]);
                            runOnUiThread(() -> finishReview(ticket, log, reviewedResult,
                                routeUnreviewed ? tr("The fragment route remains unverified. Only the base page can be inspected.", "फ़्रैगमेंट का मार्ग अपुष्ट है। केवल मूल पेज की जाँच संभव है।") : evidence == null || evidence.isEmpty() || reviewedResult == null
                                ? tr("Browser review unavailable or timed out.", "ब्राउज़र जाँच उपलब्ध नहीं है या समय समाप्त हुआ।")
                                : tr("Page reviewed at ", "पेज की जाँच हुई ") + Checker.displayHost(pageData[0]), routeUnreviewed));
                        });
                    });
                } catch (RuntimeException ignored) {
                    log.event("BROWSER", "ERROR");
                    finishReview(ticket, log, null, tr("Browser review unavailable.", "ब्राउज़र जाँच उपलब्ध नहीं है।"));
                }
            });
        });
    }

    private static String resultCode(Checker.Result r) {
        if (r == null || r.level == null) return "UNAVAILABLE";
        switch (r.level) {
            case "STOP": case "SUSPICIOUS": case "INVALID": case "MATCH":
            case "UNKNOWN": case "INCOMPLETE": case "REVIEWED": return r.level;
            default: return "OTHER";
        }
    }

    private static String reputationCode(String value) {
        if ("HIT".equals(value)) return "HIT";
        if ("STALE_HIT".equals(value)) return "STALE_HIT";
        if ("CLEAR".equals(value)) return "CLEAR";
        return "UNAVAILABLE";
    }

    private static boolean fragmentRoute(String link) {
        try {
            String fragment = new java.net.URI(link).getFragment();
            return fragment != null && (fragment.startsWith("/") || fragment.startsWith("!/"));
        } catch (Exception ignored) { return false; }
    }

    private static boolean malformedHostLink(String link) {
        if (!Checker.displayHost(link).isEmpty()) return false;
        String origin = HomeReview.origin(link);
        return origin != null && !origin.isEmpty();
    }

    private static String displaySite(String link) {
        String host = Checker.displayHost(link);
        if (host == null || host.isEmpty()) {
            String origin = HomeReview.origin(link);
            if (origin != null && !origin.isEmpty()) host = Checker.displayHost(origin);
        }
        return host == null ? "" : host;
    }

    private void finishReview(int ticket, ScanLog log, Checker.Result finding, String detail) {
        finishReview(ticket, log, finding, detail, false);
    }

    private void finishReview(int ticket, ScanLog log, Checker.Result finding, String detail, boolean routeUnreviewed) {
        if (ticket != generation || isFinishing() || isDestroyed()) return;
        exactIncomplete = routeUnreviewed || finding == null || "INCOMPLETE".equals(finding.level);
        publicReviewed = finding != null && "REVIEWED".equals(finding.level) && !routeUnreviewed;
        String origin = exactIncomplete ? HomeReview.origin(targets.get(selected)) : "";
        boolean homePossible = !homeAttempted && origin != null && !origin.isEmpty()
                && (scopeOnly || !sameRoot(targets.get(selected), origin));
        if (finding != null && "INCOMPLETE".equals(finding.level)) {
            detail = finding.reason;
            finding = null;
        }
        if (routeUnreviewed && finding != null && "REVIEWED".equals(finding.level)) finding = null;
        checking = false;
        reviewing = false;
        reviewed = true;
        if (detail != null && !detail.isEmpty()) {
            pageEvidence = pageEvidence.isEmpty() ? detail : pageEvidence + "\n" + detail;
        }
        if (finding != null) {
            if (isWarning(finding)) mergeFinding(finding);
            if (!isWarning(finding) && !"REVIEWED".equals(finding.level) && !finding.reason.isEmpty()) {
                pageEvidence += "\n" + finding.reason;
            }
        }
        if (homePossible) {
            startHomepageReview(ticket, log, origin);
            return;
        }
        logVerdict(log);
        animateResult = !diagnostics;
        render();
    }

    private static boolean sameRoot(String link, String origin) {
        if (link == null || origin == null) return false;
        return link.equalsIgnoreCase(origin) || (origin.endsWith("/") && link.equalsIgnoreCase(origin.substring(0, origin.length() - 1)));
    }

    private void startHomepageReview(int ticket, ScanLog log, String origin) {
        homeAttempted = true;
        checking = true;
        reviewing = true;
        scanStage = 1;
        homeEvidence = tr("Homepage review · In progress", "होमपेज की जाँच · जारी है");
        if (!diagnostics) render();
        final boolean language = hindi;
        pending = worker.submit(() -> {
            PageCheck.Outcome outcome = null;
            log.event("HOMEPAGE", "STARTED");
            try { outcome = PageCheck.inspect(origin, language); }
            catch (RuntimeException ignored) { }
            if (outcome != null) {
                if (outcome.hops != null) for (String hop : outcome.hops) log.event("PAGE_HOP", hop);
                log.event("HOMEPAGE", outcome.code);
                log.event("ROUTE", resultCode(outcome.routeWarning));
            } else log.event("HOMEPAGE", "UNAVAILABLE");
            final PageCheck.Outcome home = outcome;
            runOnUiThread(() -> {
                if (ticket != generation || isFinishing() || isDestroyed()) return;
                if (home != null) mergeFinding(home.routeWarning);
                if (home != null && isWarning(home.routeWarning) && !diagnostics) render();
                if (home == null || home.data == null || home.data.length < 2) {
                    String detail = home != null && home.detail != null && !home.detail.isEmpty()
                            ? home.detail : tr("Homepage retrieval unavailable.", "होमपेज प्राप्त नहीं हो सका।");
                    finishHomepageReview(ticket, log, null, detail, Checker.displayHost(origin));
                    return;
                }
                try {
                    log.event("HOME_BROWSER", "STARTED");
                    BrowserReview.start(this, home.data[0], home.data[1], evidence -> {
                        if (ticket != generation || isFinishing() || isDestroyed()) return;
                        boolean available = evidence != null && !evidence.isEmpty();
                        log.event("HOME_BROWSER", available ? "COMPLETED" : "UNAVAILABLE");
                        pending = worker.submit(() -> {
                            Checker.Result assessed = null;
                            try {
                                if (available) assessed = Investigator.assess(origin, home.data[0], evidence, language);
                            } catch (RuntimeException ignored) { }
                            log.event("HOME_ANALYZER", resultCode(assessed));
                            final Checker.Result finding = assessed;
                            runOnUiThread(() -> finishHomepageReview(ticket, log, finding,
                                finding == null ? tr("Browser review unavailable or timed out.", "ब्राउज़र जाँच उपलब्ध नहीं है या समय समाप्त हुआ।") : "",
                                Checker.displayHost(home.data[0])));
                        });
                    });
                } catch (RuntimeException ignored) {
                    log.event("HOME_BROWSER", "ERROR");
                    finishHomepageReview(ticket, log, null, tr("Browser review unavailable.", "ब्राउज़र जाँच उपलब्ध नहीं है।"), Checker.displayHost(origin));
                }
            });
        });
    }

    private void finishHomepageReview(int ticket, ScanLog log, Checker.Result finding, String failure, String host) {
        if (ticket != generation || isFinishing() || isDestroyed()) return;
        checking = false;
        reviewing = false;
        reviewed = true;
        String detail = finding == null ? failure : finding.reason;
        homeEvidence = tr("Homepage review", "होमपेज की जाँच") + " · " + host + "\n" + detail;
        if (isWarning(finding)) mergeFinding(finding);
        logVerdict(log);
        animateResult = !diagnostics;
        render();
    }

    private void logVerdict(ScanLog log) {
        log.event("VERDICT", isWarning(result) ? "WARNING" : addressChecked || publicReviewed ? "CLEAR" : "UNAVAILABLE");
        log.event("FINAL", isWarning(result) ? resultCode(result) : publicReviewed ? "REVIEWED" : "INCOMPLETE");
    }

    private void scheduleFeedRefresh() {
        SharedPreferences refresh = getSharedPreferences("feed", MODE_PRIVATE);
        long now = System.currentTimeMillis();
        synchronized (feedWorker) {
            long last = refresh.getLong("attempt", 0);
            if (last > 0 && now >= last && now - last < 24L * 60 * 60 * 1000) return;
            refresh.edit().putLong("attempt", now).apply();
            java.io.File indexFile = new java.io.File(getFilesDir(), "phishing-index.bin");
            feedWorker.submit(() -> Reputation.update(indexFile));
        }
    }

    private void toggleLanguage() {
        if (inputScreen && input != null) draft = input.getText().toString();
        hindi = !hindi;
        getSharedPreferences("display", MODE_PRIVATE).edit().putBoolean("hindi", hindi).apply();
        if (diagnostics || inputScreen || selectionScreen || selected < 0) render();
        else startCheck(selected);
    }

    private void render() {
        input = null;
        scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        GradientDrawable backdrop = new GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{0xff101d30, BG, 0xff0c1424});
        scroll.setBackground(backdrop);
        scroll.setVerticalScrollBarEnabled(false);
        LinearLayout outer = column();
        outer.setGravity(Gravity.CENTER_HORIZONTAL);
        page = column();
        // Constrain reading width on tablets while filling a phone screen.
        int screen = getResources().getDisplayMetrics().widthPixels;
        int max = Math.min(screen, dp(560));
        outer.addView(page, new LinearLayout.LayoutParams(max, ViewGroup.LayoutParams.WRAP_CONTENT));
        pad(page, 20, 12, 20, 28);
        scroll.addView(outer);
        if (contentShell == null) {
            contentShell = new FrameLayout(this);
            contentShell.setBackgroundColor(BG);
            setContentView(contentShell);
        }
        // Keep the activity content root attached while a browser review is running.
        // BrowserReview attaches its temporary WebView to that root.
        contentShell.removeAllViews();
        if (android.os.Build.VERSION.SDK_INT >= 30) {
            FrameLayout frame = new FrameLayout(this);
            frame.setBackgroundColor(BG);
            frame.addView(scroll, new FrameLayout.LayoutParams(width(), width()));
            frame.setOnApplyWindowInsetsListener((v, insets) -> {
                android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars()
                        | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
                return WindowInsets.CONSUMED;
            });
            contentShell.addView(frame, new FrameLayout.LayoutParams(width(), width()));
            frame.requestApplyInsets();
        } else contentShell.addView(scroll, new FrameLayout.LayoutParams(width(), width()));
        header();
        space(page, 24);
        if (diagnostics) renderDiagnostics();
        else if (inputScreen) renderHome();
        else if (selectionScreen) renderSelection();
        else renderResult();
    }

    private void header() {
        LinearLayout h = row();
        h.addView(new Symbol(this, "SHIELD", ON_ACCENT, TEAL),
                new LinearLayout.LayoutParams(dp(43), dp(43)));
        LinearLayout brand = column();
        pad(brand, 11, 0, 4, 0);
        TextView name = text("Link Check", 21, INK, true);
        name.setIncludeFontPadding(false);
        add(brand, name);
        TextView sub = text(tr("LINK SAFETY", "लिंक सुरक्षा"), 10, MUTED, true);
        sub.setLetterSpacing(.12f);
        add(brand, sub);
        weight(h, brand);
        Button language = button(hindi ? "English" : "हिन्दी", false, this::toggleLanguage);
        language.setTextSize(14);
        language.setTextColor(TEAL);
        language.setContentDescription(tr("Switch to Hindi", "अंग्रेज़ी में बदलें"));
        language.setBackground(new RippleDrawable(ColorStateList.valueOf(0x336feee2), shape(WHITE, 30, LINE), null));
        language.setMinHeight(dp(44));
        language.setMinimumHeight(dp(44));
        pad(language, 15, 5, 15, 5);
        h.addView(language, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        add(page, h);
    }

    private void renderHome() {
        LinearLayout hero = column();
        GradientDrawable surface = new GradientDrawable(GradientDrawable.Orientation.TL_BR,
                new int[]{0xff19344a, 0xff17273c, 0xff19233d});
        surface.setCornerRadius(dp(24));
        surface.setStroke(dp(1), 0xff37536a);
        hero.setBackground(surface);
        hero.setClipToOutline(true);
        hero.addView(new AuroraArt(this), new LinearLayout.LayoutParams(width(), dp(132)));
        LinearLayout copy = column();
        pad(copy, 20, 0, 20, 20);
        TextView title = text(tr("Check a link with confidence.", "लिंक जाँचें, फिर खोलें।"), 27, INK, true);
        title.setIncludeFontPadding(false);
        add(copy, title);
        space(copy, 7);
        add(copy, text(tr("Inspect a link before you open it.", "लिंक खोलने से पहले उसकी जाँच करें।"), 15, MUTED, false));
        add(hero, copy);
        add(page, hero);
        space(page, 18);
        LinearLayout form = column();
        form.setBackground(shape(WHITE, 22, LINE));
        pad(form, 18, 16, 18, 16);
        add(form, text(tr("Link address", "लिंक का पता"), 20, INK, true));
        space(form, 10);
        input = new EditText(this);
        input.setTextSize(16);
        input.setTypeface(face(false));
        input.setTextColor(INK);
        input.setHintTextColor(MUTED);
        input.setHint(tr("Paste or type a link", "लिंक पेस्ट करें या लिखें"));
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI |
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setFilters(new android.text.InputFilter[] {
                new android.text.InputFilter.LengthFilter(MAX_INPUT + 1)
        });
        input.setMinLines(1);
        input.setMaxLines(4);
        input.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        input.setBackground(shape(BG, 14, LINE));
        input.setSaveEnabled(false);
        input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        pad(input, 14, 12, 14, 12);
        input.setMinHeight(dp(52));
        input.setText(draft);
        add(form, input);
        space(form, 10);
        addButton(form, tr("Check link", "लिंक जाँचें"), true, () -> {
            String value = input.getText().toString();
            hideKeyboard();
            accept(value);
        });
        space(form, 7);
        addButton(form, tr("Paste from clipboard", "क्लिपबोर्ड से पेस्ट करें"), false, this::paste);
        add(page, form);
        space(page, 17);
        add(page, text(tr("Share from another app", "दूसरे ऐप से साझा करें"), 17, INK, true));
        space(page, 3);
        add(page, text(tr("On a message or link, choose Share, then Link Check.",
                "मैसेज या लिंक पर साझा करें चुनें, फिर Link Check चुनें।"), 14, MUTED, false));
        space(page, 12);
        add(page, text(tr("Checks use a downloaded phishing list and public domain records. Only the registered domain is sent for the domain record check. Automatic visits can send URL paths and queries to websites, expose your IP address, and trigger one-time actions.",
                "जाँच में फ़िशिंग सूची और सार्वजनिक डोमेन रिकॉर्ड का उपयोग होता है। डोमेन रिकॉर्ड जाँचने के लिए केवल पंजीकृत डोमेन भेजा जाता है। अपने आप खुलने पर वेबसाइट को URL का पथ, क्वेरी और आपका IP पता दिख सकता है और एक बार होने वाली कार्रवाई शुरू हो सकती है।"), 13, MUTED, false));
        space(page, 10);
        addButton(page, tr("Diagnostics", "निदान लॉग"), false, this::openDiagnostics);
    }

    private void openDiagnostics() {
        if (inputScreen && input != null) draft = input.getText().toString();
        hideKeyboard();
        diagnostics = true;
        render();
    }

    private void closeDiagnostics() {
        diagnostics = false;
        render();
    }

    private void renderDiagnostics() {
        add(page, text(tr("Diagnostics", "निदान लॉग"), 26, INK, true));
        space(page, 8);
        add(page, text(tr("Recent scan stages and outcomes. Link addresses and shared text are excluded.",
                "हाल की जाँच के चरण और परिणाम। लिंक के पते और साझा टेक्स्ट शामिल नहीं हैं।"), 17, MUTED, false));
        space(page, 12);
        space(page, 12);
        addButton(page, tr("Copy log", "लॉग कॉपी करें"), false, () -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("Link Check diagnostics", ScanLog.report(this)));
                Toast.makeText(this, tr("Log copied", "लॉग कॉपी हुआ"), Toast.LENGTH_SHORT).show();
            }
        });
        space(page, 8);
        addButton(page, tr("Clear log", "लॉग मिटाएँ"), false, () -> {
            ScanLog.clear(this);
            render();
        });
        space(page, 8);
        addButton(page, tr("Back", "वापस"), true, this::closeDiagnostics);
        space(page, 12);
        TextView report = text(ScanLog.report(this), 15, INK, false);
        report.setTypeface(Typeface.MONOSPACE);
        report.setTextIsSelectable(true);
        report.setBackground(shape(WHITE, 16, LINE));
        pad(report, 14, 14, 14, 14);
        add(page, report);
    }

    @Override public void onBackPressed() {
        if (diagnostics) closeDiagnostics();
        else super.onBackPressed();
    }

    private void hideKeyboard() {
        View focus = getCurrentFocus();
        if (focus != null) {
            InputMethodManager ime = (InputMethodManager) getSystemService(INPUT_METHOD_SERVICE);
            if (ime != null) ime.hideSoftInputFromWindow(focus.getWindowToken(), 0);
        }
    }

    private void paste() {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            ClipData clip = cm == null ? null : cm.getPrimaryClip();
            String raw = ShareInput.clipboard(clip);
            if (raw == null || raw.isEmpty()) {
                Toast.makeText(this, tr("No link or text to paste", "पेस्ट करने के लिए लिंक या टेक्स्ट नहीं है"), Toast.LENGTH_SHORT).show();
                return;
            }
            hideKeyboard();
            accept(raw);
        } catch (RuntimeException ignored) {
            Toast.makeText(this, tr("Could not read clipboard", "क्लिपबोर्ड नहीं पढ़ पाए"), Toast.LENGTH_SHORT).show();
        }
    }

    private String host(int index) {
        String h;
        try { h = displaySite(targets.get(index)); }
        catch (RuntimeException ignored) { h = ""; }
        return h == null || h.trim().isEmpty() ? tr("Unknown site", "अज्ञात साइट") : h;
    }

    private void renderSelection() {
        if (oversized) {
            add(page, text(tr("Please share one link", "कृपया एक लिंक साझा करें"), 26, INK, true));
            space(page, 8);
            add(page, text(tr("Share just the link you want to check.", "केवल वह लिंक साझा करें जिसे जाँचना है।"), 17, MUTED, false));
        } else if (targets.isEmpty()) {
            add(page, text(tr("No link found", "कोई लिंक नहीं मिला"), 26, INK, true));
            space(page, 8);
            add(page, text(tr("Share or paste the full website address. A button name alone does not show its destination.",
                    "पूरे वेबसाइट पते को साझा या पेस्ट करें। केवल बटन के नाम से उसका पता नहीं मिलता।"), 17, MUTED, false));
        } else {
            add(page, text(tr("Which link?", "कौन सा लिंक?"), 26, INK, true));
            space(page, 6);
            add(page, text(tr("This message has more than one link. Choose the link in the order it appeared.",
                    "इस मैसेज में कई लिंक हैं। जिस क्रम में लिंक आए हैं, उसी के अनुसार चुनें।"), 17, MUTED, false));
            for (int i = 0; i < targets.size(); i++) {
                final int index = i;
                space(page, 10);
                addButton(page, (i + 1) + "  ·  " + host(i), false, () -> startCheck(index));
            }
            space(page, 8);
            add(page, text(tr("If the sites look the same, share the specific link by itself.",
                    "यदि साइटें एक जैसी दिखें, तो केवल चुना हुआ लिंक साझा करें।"), 14, MUTED, false));
        }
        space(page, 20);
        addButton(page, tr("Enter a link", "लिंक दर्ज करें"), true, () -> home(""));
    }

    private void addSiteAddress() {
        LinearLayout site = column();
        site.setBackground(shape(WHITE, 18, LINE));
        pad(site, 16, 12, 16, 12);
        add(site, text(tr("Site address", "साइट का पता"), 14, MUTED, true));
        TextView hostname = text(host(selected), 20, INK, true);
        hostname.setTextDirection(View.TEXT_DIRECTION_LTR);
        hostname.setSingleLine(true);
        hostname.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        add(site, hostname);
        add(page, site);
    }

    private void renderScanning() {
        LinearLayout card = column();
        GradientDrawable surface = new GradientDrawable(GradientDrawable.Orientation.TL_BR,
                new int[]{0xff19344a, 0xff17273c, 0xff19233d});
        surface.setCornerRadius(dp(24));
        surface.setStroke(dp(1), 0xff37536a);
        card.setBackground(surface);
        card.setClipToOutline(true);
        AuroraArt radar = new AuroraArt(this);
        radar.setScanning(true);
        card.addView(radar, new LinearLayout.LayoutParams(width(), dp(132)));
        LinearLayout copy = column();
        pad(copy, 20, 0, 20, 20);
        String status = scanStage == 0 ? tr("Checking address…", "पते की जाँच हो रही है…")
                : scanStage == 1 ? tr("Fetching public page…", "सार्वजनिक पेज लाया जा रहा है…")
                : tr("Reading public page…", "सार्वजनिक पेज पढ़ा जा रहा है…");
        TextView label = text(status, 23, INK, true);
        label.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        add(copy, label);
        space(copy, 5);
        add(copy, text(tr("Checking the shared information…", "साझा की गई जानकारी की जाँच हो रही है…"), 15, MUTED, false));
        add(card, copy);
        add(page, card);
        space(page, 18);
        addSiteAddress();
        space(page, 18);
        if (targets.size() > 1) {
            addButton(page, tr("Choose another link", "दूसरा लिंक चुनें"), false, () -> {
                cancelWork();
                selected = -1;
                result = null;
                checking = false;
                selectionScreen = true;
                render();
            });
            space(page, 8);
        }
        addButton(page, tr("Check another link", "दूसरा लिंक जाँचें"), false, () -> home(""));
        space(page, 8);
        addButton(page, tr("Diagnostics", "निदान लॉग"), false, this::openDiagnostics);
    }

    private void renderResult() {
        if (selected < 0 || selected >= targets.size()) { home(""); return; }
        String level = result == null ? "UNKNOWN" : result.level;
        boolean warning = isWarning(result);
        if (checking && !warning) {
            renderScanning();
            return;
        }
        if (!checking && !warning && !addressChecked && !publicReviewed) {
            add(page, text(tr("Share the full website address", "वेबसाइट का पूरा पता साझा करें"), 25, INK, true));
            space(page, 8);
            add(page, text(tr("The link could not be checked. Copy the full address and try again.",
                    "लिंक की जाँच नहीं हो सकी। पूरा पता कॉपी करके फिर कोशिश करें।"), 17, MUTED, false));
            space(page, 16);
            addButton(page, tr("Edit link", "लिंक बदलें"), true, () -> home(shared));
            space(page, 8);
            addButton(page, tr("Diagnostics", "निदान लॉग"), false, this::openDiagnostics);
            return;
        }
        int tone = warning ? ("STOP".equals(level) ? RED : AMBER) : MUTED;
        int light = warning ? ("STOP".equals(level) ? RED_BG : AMBER_BG) : WHITE;
        String icon = warning ? ("STOP".equals(level) ? "STOP" : "WARN") : "INFO";
        LinearLayout card = column();
        card.setBackground(shape(light, 24, warning ? 0 : LINE));
        pad(card, 22, 22, 22, 22);
        card.addView(new Symbol(this, icon, ON_ACCENT, tone), new LinearLayout.LayoutParams(dp(52), dp(52)));
        space(card, 14);
        String headline = warning
            ? tr("Something suspicious found", "कुछ संदिग्ध मिला")
            : tr("Nothing suspicious found", "कुछ संदिग्ध नहीं मिला");
        add(card, text(headline, 27, INK, true));
        if (warning) {
            // Keep each warning and its actionable advice visible, including during review.
            for (Checker.Result item : warnings) {
                space(card, 10);
                add(card, text(item.title, 20, INK, true));
                space(card, 4);
                add(card, text(item.reason, 17, INK, false));
                space(card, 4);
                add(card, text(item.advice, 17, INK, true));
            }
        } else if (!exactIncomplete) {
            space(card, 8);
            add(card, text(tr("We checked the address and visible page. Confirm who you’re paying before sending money.",
                    "हमने पता और दिखाई देने वाला पेज जाँचा। पैसे भेजने से पहले पाने वाले की पहचान जाँचें।"), 17, INK, false));
        }
        if (exactIncomplete || checking) {
            space(card, 10);
            add(card, text(addressChecked
                ? tr("Checked the address and available evidence only. The exact page is unverified.",
                    "केवल पते और उपलब्ध जानकारी की जाँच हुई। पूरे पेज की पुष्टि बाकी है।")
                : tr("Only available evidence was checked. The exact page is unverified.",
                    "केवल उपलब्ध जानकारी की जाँच हुई। पूरे पेज की पुष्टि बाकी है।"), 16, INK, true));
        }
        add(page, card);
        space(page, 12);
        LinearLayout scope = column();
        scope.setBackground(shape(WHITE, 18, LINE));
        pad(scope, 16, 14, 16, 14);
        add(scope, text(exactIncomplete || checking
            ? tr("Exact page unverified", "पूरे पेज की पुष्टि नहीं हुई")
            : tr("Check coverage", "जाँच का दायरा"), 19, warning ? AMBER : INK, true));
        space(scope, 5);
        if (scopeOnly) {
            add(scope, text(tr("Only the site address could be read", "केवल साइट का पता पढ़ा जा सका"), 16, INK, true));
            space(scope, 5);
        }
        if (!pageEvidence.isEmpty()) {
            space(scope, 5);
            add(scope, text(pageEvidence, 15, MUTED, false));
        }
        if (!homeEvidence.isEmpty()) {
            space(scope, 8);
            add(scope, text(homeEvidence, 16, INK, true));
        }
        add(page, scope);
        if (animateResult && !checking) {
            animateResult = false;
            if (android.os.Build.VERSION.SDK_INT < 26 || android.animation.ValueAnimator.areAnimatorsEnabled()) {
                card.setAlpha(0f);
                card.setTranslationY(dp(10));
                card.animate().alpha(1f).translationY(0f).setDuration(280).start();
            }
        }
        space(page, 18);
        addSiteAddress();
        space(page, 18);
        add(page, text(tr("What to do next", "अब क्या करें"), 21, INK, true));
        space(page, 4);
        add(page, text(warning ? result.advice : tr("Confirm through the service's official app before paying or sharing codes.",
                "भुगतान या कोड साझा करने से पहले सेवा के आधिकारिक ऐप में पुष्टि करें।"), 17, warning ? INK : MUTED, false));
        if (checking) {
            space(page, 12);
            LinearLayout progress = row();
            android.widget.ProgressBar spinner = new android.widget.ProgressBar(this);
            spinner.setIndeterminateTintList(ColorStateList.valueOf(TEAL));
            spinner.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            progress.addView(spinner, new LinearLayout.LayoutParams(dp(22), dp(22)));
            TextView status = text(tr("Checking the shared information…", "साझा की गई जानकारी की जाँच हो रही है…"), 15, TEAL, true);
            pad(status, 9, 0, 0, 0);
            status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
            weight(progress, status);
            add(page, progress);
        }
        if (!destinationChanged && !"REVIEWED".equals(level) && addressResult != null && "MATCH".equals(addressResult.level) && (result == null || !"MATCH".equals(result.level))
                && !("INCOMPLETE".equals(level) && !platform.isEmpty())) {
            space(page, 10);
            String platformName = Checker.platform(host(selected));
            add(page, text(platformName.isEmpty() ? tr("Published address recognised · Page unverified", "प्रकाशित पता पहचाना गया · पेज अपुष्ट")
                : tr(platformName + " address recognised · Post unverified", platformName + " का पता पहचाना गया · पोस्ट अपुष्ट"), 15, MUTED, true));
        }
        Checker.Result routeResult = result != null && validOfficial(result.officialUrl) ? result : addressResult;
        if (!checking && routeResult != null && validOfficial(routeResult.officialUrl)) {
            space(page, 16);
            String label = routeResult.officialLabel == null || routeResult.officialLabel.isEmpty()
                    ? tr("Open official site", "आधिकारिक साइट खोलें")
                    : tr("Open " + routeResult.officialLabel, routeResult.officialLabel + " खोलें");
            addButton(page, label, true, () -> openOfficial(routeResult.officialUrl));
        }
        space(page, 12);
        if (targets.size() > 1) {
            addButton(page, tr("Choose another link", "दूसरा लिंक चुनें"), false, () -> {
                cancelWork();
                selected = -1;
                result = null;
                checking = false;
                selectionScreen = true;
                render();
            });
            space(page, 8);
        }
        addButton(page, tr("Check another link", "दूसरा लिंक जाँचें"), false, () -> home(""));
        space(page, 8);
        addButton(page, tr("Diagnostics", "निदान लॉग"), false, this::openDiagnostics);
        space(page, 16);
        if (!platform.isEmpty()) {
            add(page, text(tr("Platform address · " + platform + ". Individual posts and external links may differ.",
                "प्लेटफ़ॉर्म का पता · " + platform + "। पोस्ट और बाहरी लिंक अलग हो सकते हैं।"), 15, MUTED, false));
            space(page, 8);
        }
        String report;
        if ("STALE_HIT".equals(reputation)) {
            report = tr("Older phishing list · Listed", "पुरानी फ़िशिंग सूची · दर्ज");
        } else if ("HIT".equals(reputation)) {
            report = tr("Phishing feed · Listed", "फ़िशिंग सूची · दर्ज");
        } else if ("CLEAR".equals(reputation)) {
            report = tr("Phishing feed · No matching entry", "फ़िशिंग सूची · कोई मेल नहीं");
        } else {
            report = tr("Phishing feed · Current check unavailable", "फ़िशिंग सूची · ताज़ा जाँच उपलब्ध नहीं");
        }
        add(page, text(report, 15, MUTED, true));
        if (!history.isEmpty()) {
            space(page, 6);
            add(page, text(history, 15, MUTED, false));
        }
        if (reviewing) {
            space(page, 10);
            add(page, text(tr("Reviewing the public page…", "सार्वजनिक पेज की जाँच हो रही है…"), 16, TEAL, true));
        } else if (reviewed && ("UNKNOWN".equals(level) || "INCOMPLETE".equals(level))) {
            space(page, 10);
            addButton(page, tr("Retry check", "फिर जाँचें"), false, () -> startCheck(selected));
        }
        space(page, 12);
        add(page, text(tr("A matching address or an unlisted site cannot guarantee a payment is safe.",
                "पते का मेल या सूची में न होना भुगतान की सुरक्षा की गारंटी नहीं है।"), 14, MUTED, false));
    }

    private boolean validOfficial(String url) {
        if (url == null || url.isEmpty()) return false;
        try {
            Uri u = Uri.parse(url);
            // The core supplies curated constants. Reject unexpected schemes and credentials.
            return "https".equalsIgnoreCase(u.getScheme()) && u.getHost() != null &&
                    u.getUserInfo() == null && u.getPort() == -1;
        } catch (RuntimeException ignored) { return false; }
    }
    private void openOfficial(String url) {
        if (!validOfficial(url)) return;
        try {
            Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
            i.addCategory(Intent.CATEGORY_BROWSABLE);
            startActivity(i);
        } catch (RuntimeException ignored) {
            Toast.makeText(this, tr("No browser available", "ब्राउज़र उपलब्ध नहीं है"), Toast.LENGTH_SHORT).show();
        }
    }

    @Override public void onConfigurationChanged(Configuration config) {
        super.onConfigurationChanged(config);
        if (inputScreen && input != null) draft = input.getText().toString();
        render();
    }

    @Override protected void onDestroy() {
        cancelWork();
        worker.shutdownNow();
        historyWorker.shutdownNow();
        shared = "";
        draft = "";
        targets = Collections.emptyList();
        super.onDestroy();
    }

    // Decorative symbols carry shape as well as colour. Text supplies the accessible status.
    private static final class Symbol extends View {
        private final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final String type;
        private final int foreground, background;
        Symbol(Context c, String type, int foreground, int background) {
            super(c);
            this.type = type; this.foreground = foreground; this.background = background;
            setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        }
        private void line(Canvas c, float... xy) {
            Path path = new Path();
            path.moveTo(xy[0], xy[1]);
            for (int i = 2; i < xy.length; i += 2) path.lineTo(xy[i], xy[i+1]);
            c.drawPath(path, p);
        }
        @Override protected void onDraw(Canvas c) {
            super.onDraw(c);
            float size = Math.min(getWidth(), getHeight());
            c.save();
            c.translate((getWidth()-size)/2, (getHeight()-size)/2);
            c.scale(size/52f, size/52f);
            p.setStyle(Paint.Style.FILL);
            p.setColor(background);
            c.drawRoundRect(0, 0, 52, 52, 15, 15, p);
            p.setColor(foreground);
            p.setStyle(Paint.Style.STROKE);
            p.setStrokeWidth(2.7f);
            p.setStrokeCap(Paint.Cap.ROUND);
            p.setStrokeJoin(Paint.Join.ROUND);
            if ("SHIELD".equals(type)) {
                Path shield = new Path();
                shield.moveTo(26, 9); shield.lineTo(40, 15); shield.lineTo(39, 26);
                shield.quadTo(37, 36, 26, 42); shield.quadTo(15, 36, 13, 26);
                shield.lineTo(12, 15); shield.close(); c.drawPath(shield, p);
                line(c, 19, 26, 24, 31, 34, 21);
            } else if ("CHECK".equals(type)) {
                line(c, 15, 27, 23, 35, 38, 18);
            } else if ("STOP".equals(type)) {
                line(c, 18, 18, 34, 34); line(c, 34, 18, 18, 34);
            } else if ("WARN".equals(type)) {
                line(c, 26, 10, 42, 39, 10, 39, 26, 10);
                line(c, 26, 20, 26, 28); line(c, 26, 33, 26, 34);
            } else {
                c.drawCircle(26, 26, 15, p);
                line(c, 26, 24, 26, 33); line(c, 26, 18, 26, 19);
            }
            c.restore();
        }
    }
}
