package in.linkcheck.app;

import java.net.IDN;
import java.net.URI;
import java.net.URISyntaxException;
import java.text.Normalizer;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Produces a minimal public HTTPS homepage address for an optional separate review. */
public final class HomeReview {
    private HomeReview() {}

    private static final Pattern LABEL = Pattern.compile("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?");
    private static final Pattern UNSAFE_SCHEME = Pattern.compile(
        "(?i)(?<![a-z0-9+.-])(?!(?:https?)[:/])(?:[a-z][a-z0-9+.-]*):");
    private static final Pattern DAMAGED = Pattern.compile(
        "(?i)^(https?)(?::/{1,2}|//)([^/].*)$");
    private static final Pattern TOKEN = Pattern.compile("[^\\s<>]+");

    private static final class Parsed {
        String host = "";
    }

    private static Parsed parse(String link) {
        Parsed p = new Parsed();
        if (link == null || link.isEmpty() || link.length() > 8192
            || !link.equals(link.trim()) || link.matches("(?s).*[\\s\\p{Cntrl}\\\\].*")) return p;
        try {
            // Only the authority is needed. A damaged escape in the path or
            // query must never change the host selected for the homepage.
            int separator = link.indexOf("://");
            if (separator < 0) return p;
            int end = link.length();
            for (char delimiter : new char[] {'/', '?', '#'}) {
                int i = link.indexOf(delimiter, separator + 3);
                if (i >= 0 && i < end) end = i;
            }
            URI u = new URI(link.substring(0, end));
            String scheme = u.getScheme();
            if (scheme == null || !(scheme.equalsIgnoreCase("https") || scheme.equalsIgnoreCase("http"))) return p;
            String authority = u.getRawAuthority();
            if (authority == null || authority.isEmpty() || authority.indexOf('%') >= 0
                || authority.indexOf('[') >= 0 || authority.indexOf(']') >= 0) return p;
            int at = authority.indexOf('@');
            if (at >= 0) {
                if (at == 0 || at != authority.lastIndexOf('@')) return p;
                authority = authority.substring(at + 1);
            }
            int colon = authority.indexOf(':');
            if (colon >= 0) {
                String port = authority.substring(colon + 1);
                if (!port.matches("[0-9]{1,5}")) return p;
                int n = Integer.parseInt(port);
                if (n < 1 || n > 65535) return p;
                authority = authority.substring(0, colon);
            }
            if (authority.endsWith(".")) authority = authority.substring(0, authority.length() - 1);
            String host = IDN.toASCII(authority, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
            // Java's IDNA mapping can change a Unicode hostname into a different
            // hostname under browser IDNA rules. Reject lossy mappings.
            String normalized = Normalizer.normalize(authority.replace('\u3002', '.')
                .replace('\uff0e', '.').replace('\uff61', '.'), Normalizer.Form.NFC)
                .toLowerCase(Locale.ROOT);
            String roundTrip = Normalizer.normalize(IDN.toUnicode(host), Normalizer.Form.NFC)
                .toLowerCase(Locale.ROOT);
            if (!normalized.equals(host) && !normalized.equals(roundTrip)) return p;
            if (host.length() > 253 || host.indexOf('.') < 0) return p;
            String[] labels = host.split("\\.", -1);
            for (String label : labels) {
                if (!LABEL.matcher(label).matches()) return p;
                if (label.startsWith("xn--") && IDN.toUnicode(label).equalsIgnoreCase(label)) return p;
            }
            // Exclude IP literals, numeric browser address forms and local naming spaces.
            String tld = labels[labels.length - 1];
            if (!tld.matches("[a-z][a-z0-9-]*") || host.matches("(?i)(?:0x[0-9a-f]+|[0-9]+)(?:\\.(?:0x[0-9a-f]+|[0-9]+))*")) return p;
            if (tld.equals("localhost") || tld.equals("local") || tld.equals("internal")
                || tld.equals("lan") || tld.equals("home") || tld.equals("arpa")
                || tld.equals("onion") || tld.equals("invalid") || tld.equals("test")
                || tld.equals("example") || tld.equals("localdomain") || tld.equals("intranet")
                || tld.equals("private") || tld.equals("corp")) return p;
            p.host = host;
        } catch (IllegalArgumentException | URISyntaxException ignored) {}
        return p;
    }

    /** Return an HTTPS root without user information, port, path, query or fragment. */
    public static String origin(String link) {
        Parsed p = parse(link);
        return p.host.isEmpty() ? "" : "https://" + p.host + "/";
    }

    /**
     * Recover a single clearly delimited damaged web address when the normal link
     * extractor found nothing. Never infer a hostname from a path or an email.
     */
    public static String recover(String shared) {
        if (shared == null || shared.length() > 65536 || UNSAFE_SCHEME.matcher(shared).find()) return "";
        Matcher tokens = TOKEN.matcher(shared);
        String found = "";
        while (tokens.find()) {
            String token = tokens.group();
            while (token.length() > 1 && "(\"'“‘[".indexOf(token.charAt(0)) >= 0)
                token = token.substring(1);
            while (token.length() > 1 && ")\"'”’],;!।".indexOf(token.charAt(token.length() - 1)) >= 0)
                token = token.substring(0, token.length() - 1);
            Matcher damaged = DAMAGED.matcher(token);
            String candidate;
            if (damaged.matches()) candidate = damaged.group(1) + "://" + damaged.group(2);
            else if (token.indexOf('\u3002') >= 0 || token.indexOf('\uff0e') >= 0 || token.indexOf('\uff61') >= 0)
                candidate = "https://" + token;
            else continue;
            // Recovery never accepts user information or encoded authority.
            int start = candidate.indexOf("://") + 3;
            int end = candidate.length();
            for (char delimiter : new char[] {'/', '?', '#'}) {
                int i = candidate.indexOf(delimiter, start);
                if (i >= 0 && i < end) end = i;
            }
            String authority = candidate.substring(start, end);
            if (authority.indexOf('@') >= 0 || authority.indexOf('%') >= 0) return "";
            Parsed p = parse(candidate);
            if (p.host.isEmpty()) return "";
            String result = "https://" + p.host + "/";
            if (!found.isEmpty() && !found.equals(result)) return "";
            found = result;
        }
        return found;
    }
}
