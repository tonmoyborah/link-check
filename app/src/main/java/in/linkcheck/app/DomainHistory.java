package in.linkcheck.app;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Public RDAP registration dates. Only a validated domain is transmitted. */
public final class DomainHistory {
    private DomainHistory() {}
    private static final Pattern LABEL = Pattern.compile("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?");
    private static final Pattern OBJECT = Pattern.compile("\\{[^{}]{0,4096}\\}");
    private static final Pattern ACTION = Pattern.compile("\"eventAction\"\\s*:\\s*\"registration\"");
    private static final Pattern DATE = Pattern.compile("\"eventDate\"\\s*:\\s*\"([^\"]+)\"");

    static String endpoint(String host) {
        if (host == null || host.length() > 253) return "";
        String[] labels = host.toLowerCase(Locale.ROOT).split("\\.", -1);
        if (labels.length < 2) return "";
        for (String label : labels) if (!LABEL.matcher(label).matches()) return "";
        String tld = labels[labels.length - 1];
        // Limit to known single-label public suffixes and explicitly handled Indian second-level suffixes.
        int suffix = 1;
        String base;
        if ("com".equals(tld)) base = "https://rdap.verisign.com/com/v1/domain/";
        else if ("net".equals(tld)) base = "https://rdap.verisign.com/net/v1/domain/";
        else if ("org".equals(tld)) base = "https://rdap.publicinterestregistry.org/rdap/domain/";
        else if ("in".equals(tld) && labels.length == 2)
            base = "https://rdap.nixiregistry.in/rdap/domain/";
        else return "";
        String domain = labels[labels.length - suffix - 1] + "." + tld;
        return base + domain;
    }

    static String describe(String json, boolean hindi) {
        Matcher objects = OBJECT.matcher(json);
        Matcher match = null;
        while (objects.find()) {
            String object = objects.group();
            if (ACTION.matcher(object).find()) {
                Matcher date = DATE.matcher(object);
                if (date.find()) { match = date; break; }
            }
        }
        if (match == null) return "";
        try {
            long days = ChronoUnit.DAYS.between(Instant.parse(match.group(1)), Instant.now());
            if (days < 0) return "";
            long years = days / 365;
            String age = days >= 365 ? years + (hindi ? " साल" : years == 1 ? " year" : " years")
                : days + (hindi ? " दिन" : days == 1 ? " day" : " days");
            return hindi
                ? "डोमेन पंजीकरण को लगभग " + age + " हुए हैं। उम्र से वेबसाइट की विश्वसनीयता तय नहीं होती।"
                : "Domain registration was about " + age + " ago. Age alone cannot establish trust.";
        } catch (RuntimeException ignored) { return ""; }
    }

    public static String check(String host, boolean hindi) {
        String address = endpoint(host);
        if (address.isEmpty()) return "";
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(address).openConnection();
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(3500);
            connection.setReadTimeout(3500);
            connection.setRequestProperty("Accept", "application/rdap+json, application/json");
            if (connection.getResponseCode() != 200) return "";
            try (InputStream in = connection.getInputStream()) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buffer = new byte[4096];
                int n;
                while ((n = in.read(buffer)) != -1) {
                    if (out.size() + n > 131072) return "";
                    out.write(buffer, 0, n);
                }
                return describe(out.toString("UTF-8"), hindi);
            }
        } catch (Exception ignored) { return ""; }
        finally { if (connection != null) connection.disconnect(); }
    }
}
