package in.linkcheck.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.os.SystemClock;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

/** Private, bounded diagnostics. Never accepts URLs, exception text or device identifiers. */
public final class ScanLog {
    private static final String PREFS = "scan_diagnostics";
    private static final String RECORDS = "records";
    private static final int MAX_SCANS = 20;
    private static final int MAX_EVENTS = 64;
    private static final Object LOCK = new Object();
    private static final Set<String> STAGES = new HashSet<>(Arrays.asList(
        "START", "VALIDATE", "REPUTATION", "PAGE", "DOMAIN", "FINISH", "CANCEL", "ERROR",
        "SCAN", "INPUT", "QUICK", "DEEP", "REPUTATION_UPDATED", "BROWSER", "ANALYZER",
        "FINAL", "REDIRECT", "DOMAIN", "PAGE_HOP", "HOMEPAGE", "HOME_BROWSER", "HOME_ANALYZER", "FALLBACK", "ROUTE", "VERDICT"
    ));
    private static final Set<String> CODES = new HashSet<>(Arrays.asList(
        "STARTED", "OK", "SKIPPED", "TIMEOUT", "FAILED", "SAFE", "WARNING",
        "BLOCKED", "UNKNOWN", "INVALID", "UNAVAILABLE", "COMPLETE", "CANCELLED",
        "SKIPPED_PRIVACY", "SKIPPED_UNSUPPORTED", "SKIPPED_PARTIAL", "DNS_FAILURE", "TLS_FAILURE",
        "SIZE_LIMIT", "UNSUPPORTED_CONTENT", "REDIRECT_LIMIT", "FETCH_FAILURE",
        "TOO_LARGE", "NO_LINK", "RECOGNIZED", "STOP", "SUSPICIOUS", "MATCH",
        "INCOMPLETE", "REVIEWED", "OTHER", "HIT", "STALE_HIT", "CLEAR", "FOUND",
        "SKIPPED_WARNING", "ERROR", "COMPLETED", "FETCH_FAILURE", "INVALID_URL",
        "UNSUPPORTED_SCHEME", "UNSUPPORTED_PORT", "RESTRICTED_ADDRESS", "USERINFO_UNSUPPORTED"
    ));

    private final SharedPreferences preferences;
    private final String id;
    private final long started;

    private ScanLog(SharedPreferences preferences, String id) {
        this.preferences = preferences;
        this.id = id;
        this.started = SystemClock.elapsedRealtime();
    }

    private static SharedPreferences preferences(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static JSONArray read(SharedPreferences preferences) {
        try {
            return new JSONArray(preferences.getString(RECORDS, "[]"));
        } catch (JSONException | ClassCastException ignored) {
            return new JSONArray();
        }
    }

    private static void save(SharedPreferences preferences, JSONArray records) {
        preferences.edit().putString(RECORDS, records.toString()).apply();
    }

    private static String version(Context context) {
        try {
            PackageInfo info = context.getPackageManager().getPackageInfo(context.getPackageName(), 0);
            String name = info.versionName;
            return name != null && name.matches("[0-9]{1,6}(\\.[0-9]{1,6}){0,4}")
                ? name : "UNKNOWN";
        } catch (Exception ignored) {
            return "UNKNOWN";
        }
    }

    public static ScanLog begin(Context context) {
        SharedPreferences preferences = preferences(context);
        String id = UUID.randomUUID().toString();
        ScanLog log = new ScanLog(preferences, id);
        synchronized (LOCK) {
            JSONArray old = read(preferences);
            JSONArray records = new JSONArray();
            int first = Math.max(0, old.length() - MAX_SCANS + 1);
            for (int i = first; i < old.length(); i++) {
                JSONObject record = old.optJSONObject(i);
                if (record != null) records.put(record);
            }
            try {
                JSONObject record = new JSONObject();
                record.put("id", id);
                record.put("version", version(context));
                record.put("events", new JSONArray());
                records.put(record);
                save(preferences, records);
            } catch (JSONException ignored) {
                // Diagnostics must never interrupt a scan.
            }
        }
        return log;
    }

    public void event(String stage, String code) {
        String safeStage = STAGES.contains(stage) ? stage : "UNKNOWN";
        String safeCode = CODES.contains(code) || (code != null && code.matches("HTTP_[1-5][0-9]{2}"))
            ? code : "UNKNOWN";
        synchronized (LOCK) {
            JSONArray records = read(preferences);
            for (int i = 0; i < records.length(); i++) {
                JSONObject record = records.optJSONObject(i);
                if (record == null || !id.equals(record.optString("id"))) continue;
                JSONArray events = record.optJSONArray("events");
                if (events == null || events.length() >= MAX_EVENTS) return;
                try {
                    JSONObject entry = new JSONObject();
                    entry.put("ms", Math.max(0L, SystemClock.elapsedRealtime() - started));
                    entry.put("stage", safeStage);
                    entry.put("code", safeCode);
                    events.put(entry);
                    save(preferences, records);
                } catch (JSONException ignored) {
                    // Diagnostics must never interrupt a scan.
                }
                return;
            }
            // Cleared or evicted scans are never recreated by late callbacks.
        }
    }

    public static String report(Context context) {
        synchronized (LOCK) {
            JSONArray records = read(preferences(context));
            StringBuilder out = new StringBuilder("Link Check scan diagnostics\nTimes are elapsed since each scan began.\n");
            if (records.length() == 0) return out.append("\nNo scans recorded.\n").toString();
            for (int i = records.length() - 1; i >= 0; i--) {
                JSONObject record = records.optJSONObject(i);
                if (record == null) continue;
                out.append("\nScan ").append(record.optString("id", "UNKNOWN"))
                    .append(" | app ").append(record.optString("version", "UNKNOWN")).append('\n');
                JSONArray events = record.optJSONArray("events");
                if (events == null) continue;
                for (int j = 0; j < events.length(); j++) {
                    JSONObject entry = events.optJSONObject(j);
                    if (entry == null) continue;
                    out.append('+').append(entry.optLong("ms")).append(" ms ")
                        .append(entry.optString("stage", "UNKNOWN")).append(' ')
                        .append(entry.optString("code", "UNKNOWN")).append('\n');
                }
            }
            return out.toString();
        }
    }

    public static void clear(Context context) {
        synchronized (LOCK) {
            preferences(context).edit().remove(RECORDS).apply();
        }
    }
}
