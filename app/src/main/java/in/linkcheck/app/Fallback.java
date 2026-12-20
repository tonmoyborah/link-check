package in.linkcheck.app;

import java.net.URLDecoder;
import java.util.ArrayDeque;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Offline evidence from the shared address and message when a page cannot be inspected. */
public final class Fallback {
    private Fallback() {}
    private static final int MAX_LENGTH = 8192;
    private static final int MAX_NODES = 64;
    private static final int MAX_DEPTH = 4;
    private static final Pattern URL = Pattern.compile(
        "(?i)(?<![a-z0-9+.-])(?=((?:https?://|(?:intent|javascript|data|file|content):)[^\\s<>]+))");
    private static final Pattern INSTALLER = Pattern.compile(
        "(?i)\\.(?:apk|xapk|apks)(?:$|/|[?#&])");
    private static final Pattern REQUEST = Pattern.compile(
        "(?iu)\\b(?:send|share|tell|forward|provide|reply with)\\b.{0,45}\\b(?:otp|one.time password|password|passcode|banking pin|upi pin|cvv)\\b"
        + "|(?:ओटीपी|OTP|पासवर्ड|पिन|सीवीवी|CVV).{0,25}(?:भेजें|भेजो|बताएँ|बताएं|बताओ|साझा करें|शेयर करें)");
    private static final Pattern NEGATIVE = Pattern.compile(
        "(?iu)\\b(?:never|don.t|do not|avoid|not to|shouldn.t|cannot|can.t|warning|scam|fraud|beware)\\b|नहीं|मत|कभी|चेतावनी|धोखाधड़ी|सावधान");

    private static Checker.Result warning(boolean hi, boolean code) {
        if (code) return new Checker.Result("STOP",
            hi ? "पासवर्ड या कोड साझा न करें" : "Don’t share passwords or codes",
            hi ? "साझा पते या संदेश में गोपनीय जानकारी माँगने का संकेत है।"
               : "The shared address or message contains a request for secret information.",
            hi ? "जानकारी न दें। सेवा के आधिकारिक ऐप से पुष्टि करें।"
               : "Do not enter or send it. Check through the service’s official app.", "", "");
        return new Checker.Result("STOP",
            hi ? "यह लिंक न खोलें" : "Don’t open this link",
            hi ? "पते में जोखिम भरे गंतव्य या ऐप इंस्टॉलर का संकेत है।"
               : "The address contains a risky destination or an Android installer.",
            hi ? "भेजने वाले से आधिकारिक वेबसाइट का पता अलग से लें।"
               : "Get the official website address through a trusted channel.", "", "");
    }

    private static String decode(String s) {
        try { return URLDecoder.decode(s.replace("+", "%2B").replaceAll("%(?![0-9a-fA-F]{2})", "%25"), "UTF-8"); }
        catch (Exception e) { return s; }
    }
    private static final class Node {
        final String value;
        final int depth;
        Node(String value, int depth) { this.value = value; this.depth = depth; }
    }
    private static void add(ArrayDeque<Node> queue, String value, int depth) {
        if (depth <= MAX_DEPTH && value != null && !value.isEmpty()
                && value.length() <= MAX_LENGTH && queue.size() < MAX_NODES)
            queue.addLast(new Node(value, depth));
    }
    private static boolean request(String value) {
        for (String sentence : value.split("[.!?।\\n,;]+")) {
            if (!NEGATIVE.matcher(sentence).find() && REQUEST.matcher(sentence).find()) return true;
        }
        return false;
    }
    private static boolean installer(String value) {
        // The match must occur in the URL path, not merely in a query parameter.
        int start = value.indexOf("://");
        if (start < 0) return false;
        start = value.indexOf('/', start + 3);
        if (start < 0) return false;
        int end = value.length();
        int q = value.indexOf('?', start), f = value.indexOf('#', start);
        if (q >= 0) end = Math.min(end, q);
        if (f >= 0) end = Math.min(end, f);
        return INSTALLER.matcher(value.substring(start, end)).find();
    }

    public static Checker.Result check(String link, String sharedText, boolean hindi) {
        if (link == null || link.length() > MAX_LENGTH) return null;
        ArrayDeque<Node> queue = new ArrayDeque<Node>();
        Set<String> seen = new HashSet<String>();
        add(queue, link, 0);
        int visited = 0;
        while (!queue.isEmpty() && visited < MAX_NODES) {
            Node node = queue.removeFirst();
            String value = node.value;
            if (!seen.add(value)) continue;
            visited++;
            // Inspect every discovered URL independently of the wrapper's reputation.
            Matcher urls = URL.matcher(value);
            while (urls.find()) {
                String target = urls.group(1);
                if (installer(target)) return warning(hindi, false);
                if (!target.equals(link)) {
                    String lower = target.toLowerCase(Locale.ROOT);
                    if (!lower.startsWith("http://") && !lower.startsWith("https://"))
                        return warning(hindi, false);
                    Checker.Result verdict = Checker.quick(target, hindi);
                    if ("STOP".equals(verdict.level) || "SUSPICIOUS".equals(verdict.level))
                        return warning(hindi, false);
                }
            }
            if (node.depth >= MAX_DEPTH) continue;
            // Encoded form values can carry explicit requests without a URL.
            if (node.depth > 0 && !value.contains("://") && request(value.replace('+', ' ')))
                return warning(hindi, true);
            if (value.equals(link) || value.startsWith("http://") || value.startsWith("https://")) {
                int authority = value.indexOf("://") + 3;
                int path = value.indexOf('/', authority);
                int query = value.indexOf('?'), fragment = value.indexOf('#');
                if (path >= authority && (query < 0 || path < query) && (fragment < 0 || path < fragment)) {
                    int end = value.length();
                    if (query >= 0) end = Math.min(end, query);
                    if (fragment >= 0) end = Math.min(end, fragment);
                    String pathText = value.substring(path, end).replace('-', ' ').replace('_', ' ').replace('/', ' ');
                    String lowerPath = pathText.toLowerCase(Locale.ROOT);
                    if (!lowerPath.contains("how to") && !lowerPath.contains("guide")
                            && !lowerPath.contains("article") && request(pathText))
                        return warning(hindi, true);
                }
            }
            String decoded = decode(value);
            // Decode the complete address before processing individual fields. This
            // keeps a long list of harmless parameters from hiding a nested target.
            if (!decoded.equals(value) && decoded.length() <= MAX_LENGTH && queue.size() < MAX_NODES)
                queue.addFirst(new Node(decoded, node.depth + 1));
            // Query and fragment fields may themselves contain encoded addresses.
            int split = value.indexOf('?');
            int fragment = value.indexOf('#');
            if (split < 0 || (fragment >= 0 && fragment < split)) split = fragment;
            if (split >= 0) {
                String tail = value.substring(split + 1);
                for (String field : tail.split("[&#]", 64)) {
                    int equals = field.indexOf('=');
                    add(queue, equals < 0 ? field : field.substring(equals + 1), node.depth + 1);
                }
            }
        }
        String message = sharedText == null || sharedText.length() > 65536 ? ""
            : sharedText.replace(link, " ");
        if (request(message)) return warning(hindi, true);
        return null;
    }
}
