package in.linkcheck.app;

import java.net.IDN;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Offline, deliberately limited link checks. No DNS, HTTP, clipboard or filesystem access.
 * A domain match concerns the host only. These checks cannot establish page contents,
 * ownership of a subdomain, reputation, or the identity of a payment recipient.
 */
public final class Checker {
    private Checker() {}
    public static final class Result {
        public final String level, title, reason, advice, officialUrl, officialLabel;
        Result(String level, String title, String reason, String advice, String url, String label) {
            this.level = level;
            this.title = title;
            this.reason = reason;
            this.advice = advice;
            this.officialUrl = url;
            this.officialLabel = label;
        }
    }

    // Locate starts only. Consume the entire address separately so nested URLs and
    // deceptive suffixes cannot become independent, apparently trusted targets.
    private static final Pattern LINK_START = Pattern.compile(
        "(?iu)(?<![\\p{L}\\p{N}\\p{M}_@./-])(?:"
        + "[a-z][a-z0-9+.-]{0,63}://"
        + "|(?:javascript|data|file|content|intent|upi|mailto|tel|sms|smsto|geo|market):"
        + "|[a-z][a-z0-9+.-]{0,63}:(?!(?:[a-z][a-z0-9+.-]*)://)[\\p{L}/]"
        + "|((?:[\\p{L}\\p{N}][\\p{L}\\p{N}\\p{M}-]{0,62}\\.){1,127}"
        + "(?:xn--[a-z0-9-]+|[\\p{L}\\p{M}]{2,63}))(?![\\p{L}\\p{N}\\p{M}_@-]))");
    private static boolean copyMark(char c) {
        return c == '\u200b' || c == '\u200c' || c == '\u200d' || c == '\ufeff'
            || c == '\u200e' || c == '\u200f' || (c >= '\u202a' && c <= '\u202e')
            || (c >= '\u2060' && c <= '\u2069');
    }
    private static boolean space(char c) {
        return Character.isWhitespace(c) || Character.isSpaceChar(c);
    }
    private static char closingQuote(char c) {
        switch (c) {
            case '<': return '>';
            case '"': return '"';
            case '\'': return '\'';
            case '“': return '”';
            case '‘': return '’';
            default: return 0;
        }
    }
    private static String encodeSpace(char c) {
        StringBuilder out = new StringBuilder();
        byte[] bytes = String.valueOf(c).getBytes(java.nio.charset.StandardCharsets.UTF_8);
        final String hex = "0123456789ABCDEF";
        for (byte value : bytes) {
            int v = value & 255;
            out.append('%').append(hex.charAt(v >> 4)).append(hex.charAt(v & 15));
        }
        return out.toString();
    }
    // Unquoted continuation is accepted only when it visibly contains URL
    // syntax. Ordinary words after a link belong to the surrounding message.
    private static boolean urlContinuation(String text, int start) {
        int end = start;
        while (end < text.length() && !space(text.charAt(end)) &&
               !copyMark(text.charAt(end)) && "<>\"“”‘’".indexOf(text.charAt(end)) < 0) end++;
        if (end == start) return false;
        String word = text.substring(start, end);
        if (word.contains("://") || LINK_START.matcher(word).find()) return false;
        return word.indexOf('=') >= 0 || word.startsWith("&") || word.startsWith("?")
            || word.startsWith("/") || word.startsWith("#") || word.startsWith("%");
    }
    private static final class Candidate {
        final int start, end;
        final String link;
        Candidate(int start, int end, String link) {
            this.start = start; this.end = end; this.link = link;
        }
    }
    private static List<Candidate> candidates(String text) {
        List<Candidate> found = new ArrayList<Candidate>();
        Matcher matcher = LINK_START.matcher(text);
        int offset = 0;
        while (offset < text.length() && matcher.find(offset)) {
            int start = matcher.start(), end = matcher.end();
            char quote = start > 0 ? closingQuote(text.charAt(start - 1)) : 0;
            int quoteEnd = quote == 0 ? -1 : text.indexOf(quote, end);
            // Only a clearly delimited URL may contain literal spaces.
            boolean quoted = quoteEnd >= 0 && quoteEnd - start <= MAX_LINK
                && text.substring(end, quoteEnd).indexOf('\n') < 0
                && text.substring(end, quoteEnd).indexOf('\r') < 0;
            while (end < text.length()) {
                char c = text.charAt(end);
                if (quoted && end == quoteEnd) break;
                if (space(c)) {
                    if (quoted && end < quoteEnd && c != '\n' && c != '\r') { end++; continue; }
                    int next = end;
                    while (next < text.length() && space(text.charAt(next)) &&
                           text.charAt(next) != '\n' && text.charAt(next) != '\r') next++;
                    String prefix = text.substring(start, end);
                    if (next > end && (prefix.indexOf('/') >= 0 || prefix.indexOf('?') >= 0)
                        && urlContinuation(text, next)) { end = next; continue; }
                    break;
                }
                if (copyMark(c)) {
                    // Copy marks bordering the URL are common in Android shares.
                    // An embedded mark stays in the address and fails validation.
                    int next = end + 1;
                    while (next < text.length() && copyMark(text.charAt(next))) next++;
                    if (next == text.length() || space(text.charAt(next)) ||
                        "<>\"“”‘’".indexOf(text.charAt(next)) >= 0) break;
                }
                if (c < 32 || c == 127 || "<>\"“”‘’".indexOf(c) >= 0) break;
                if (quoted && c == quote) break;
                end++;
            }
            String raw = text.substring(start, end);
            boolean standalone = text.trim().equals(raw);
            boolean wrapped = quote != 0 || (start > 0 && "([{".indexOf(text.charAt(start - 1)) >= 0);
            boolean data = raw.indexOf('?') >= 0 || raw.indexOf('#') >= 0;
            String candidate;
            if (quoted || standalone || (data && !wrapped)) candidate = raw;
            else if (start > 0 && "([{".indexOf(text.charAt(start - 1)) >= 0)
                candidate = trimWrapped(raw, text.charAt(start - 1));
            else candidate = trimPunctuation(raw);
            int actualEnd = start + candidate.length();
            {
                StringBuilder encoded = new StringBuilder();
                for (int i = 0; i < candidate.length(); i++) {
                    char c = candidate.charAt(i);
                    encoded.append(space(c) ? encodeSpace(c) : String.valueOf(c));
                }
                candidate = encoded.toString();
            }
            if (matcher.group(1) != null) candidate = "https://" + candidate;
            if (!candidate.isEmpty()) found.add(new Candidate(start, actualEnd, candidate));
            // Skip the complete token, including punctuation, before searching again.
            offset = Math.max(end, matcher.end());
        }
        return found;
    }
    public static List<String> links(String sharedText) {
        if (sharedText == null || sharedText.length() > MAX_TEXT) return Collections.emptyList();
        Set<String> unique = new LinkedHashSet<String>();
        for (Candidate candidate : candidates(sharedText)) {
            unique.add(candidate.link);
            if (unique.size() >= 13) break;
        }
        return new ArrayList<String>(unique);
    }
    private static final Pattern SCHEME = Pattern.compile("(?i)^[a-z][a-z0-9+.-]*:");
    private static final Pattern LABEL = Pattern.compile("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?");
    private static final Pattern IPV4 = Pattern.compile("[0-9]+(?:\\.[0-9]+){3}");
    private static final int MAX_TEXT = 65536;
    private static final int MAX_LINK = 8192;
    private static String trimPunctuation(String s) {
        int paren = 0, square = 0, brace = 0;
        for (int i = 0; i < s.length(); i++) {
            switch (s.charAt(i)) {
                case '(': paren++; break;
                case ')': paren--; break;
                case '[': square++; break;
                case ']': square--; break;
                case '{': brace++; break;
                case '}': brace--; break;
                default: break;
            }
        }
        int end = s.length();
        while (end > 0) {
            char c = s.charAt(end - 1);
            if (".,;!।'\"".indexOf(c) >= 0) end--;
            else if (c == ')' && paren < 0) { paren++; end--; }
            else if (c == ']' && square < 0) { square++; end--; }
            else if (c == '}' && brace < 0) { brace++; end--; }
            else break;
        }
        return s.substring(0, end);
    }
    private static String trimWrapped(String raw, char opener) {
        char closer = opener == '(' ? ')' : opener == '[' ? ']' : '}';
        int last = raw.length() - 1;
        while (last >= 0 && ".,;!।".indexOf(raw.charAt(last)) >= 0) last--;
        if (last >= 0 && raw.charAt(last) == closer) {
            int balance = 0;
            for (int i = 0; i <= last; i++) {
                if (raw.charAt(i) == opener) balance++;
                if (raw.charAt(i) == closer) balance--;
            }
            if (balance < 0) return raw.substring(0, last);
        }
        return trimPunctuation(raw);
    }
    private static final class Address {
        String scheme = "", host = "", path = "";
        boolean valid, userInfo, unusualPort, encodedHost, ip;
    }
    private static Address parse(String link) {
        Address a = new Address();
        if (link == null || link.length() > MAX_LINK || link.isEmpty()) return a;
        for (int i = 0; i < link.length(); i++) {
            char c = link.charAt(i);
            if (space(c) || Character.isISOControl(c) || copyMark(c) || c == '\\') return a;
        }
        try {
            // URI rejects raw square brackets in paths. Encode them for validation
            // after the authority, while preserving the shared address itself.
            int authorityStart = link.indexOf("://");
            int pathStart = authorityStart < 0 ? -1 : authorityStart + 3;
            if (pathStart >= 0) {
                while (pathStart < link.length() && "/?#".indexOf(link.charAt(pathStart)) < 0) pathStart++;
            }
            String parsed = pathStart < 0 ? link : link.substring(0, pathStart)
                + link.substring(pathStart).replace("[", "%5B").replace("]", "%5D");
            URI uri = new URI(parsed);
            a.scheme = lower(uri.getScheme());
            if (!a.scheme.equals("https") && !a.scheme.equals("http")) return a;
            String authority = uri.getRawAuthority();
            if (authority == null || authority.isEmpty()) return a;
            int at = authority.lastIndexOf('@');
            if (at >= 0) {
                a.userInfo = true;
                authority = authority.substring(at + 1);
            }
            // Do not decode the host or accept encoded authority delimiters.
            if (authority.indexOf('%') >= 0 || authority.indexOf('[') >= 0) {
                a.encodedHost = true;
                return a;
            }
            int colon = authority.lastIndexOf(':');
            if (colon >= 0) {
                String port = authority.substring(colon + 1);
                if (!port.matches("[0-9]{1,5}")) return a;
                int n = Integer.parseInt(port);
                if (n < 1 || n > 65535) return a;
                a.unusualPort = n != (a.scheme.equals("https") ? 443 : 80);
                authority = authority.substring(0, colon);
            }
            if (authority.endsWith(".")) authority = authority.substring(0, authority.length() - 1);
            String host = IDN.toASCII(authority, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
            if (host.length() > 253 || host.isEmpty() || host.indexOf('.') < 0) return a;
            for (String label : host.split("\\.", -1)) if (!LABEL.matcher(label).matches()) return a;
            a.ip = IPV4.matcher(host).matches();
            if (a.ip) {
                for (String part : host.split("\\.")) {
                    if (part.length() > 3 || Integer.parseInt(part) > 255) return a;
                }
            }
            a.host = host;
            a.path = lower(uri.getRawPath());
            // Decode once for file-extension recognition. URLDecoder treats plus specially,
            // so preserve literal plus signs in paths.
            try { a.path = lower(URLDecoder.decode(a.path.replace("+", "%2B"), "UTF-8")); }
            catch (Exception ignored) { return a; }
            a.valid = true;
        } catch (IllegalArgumentException | URISyntaxException ignored) { /* malformed input */ }
        return a;
    }
    private static String lower(String s) { return s == null ? "" : s.toLowerCase(Locale.ROOT); }
    public static String displayHost(String link) {
        Address a = parse(link);
        return a.valid ? a.host : "";
    }
    private static boolean under(String host, String domain) {
        return host.equals(domain) || host.endsWith("." + domain);
    }
    private static boolean has(String s, String... needles) {
        for (String n : needles) if (s.contains(n)) return true;
        return false;
    }
    private static String tr(boolean hi, String en, String hindi) { return hi ? hindi : en; }
    private static Result result(String level, String title, String reason, String advice) {
        return new Result(level, title, reason, advice, "", "");
    }
    private static Result withRoute(Result r, String url, String label) {
        return new Result(r.level, r.title, r.reason, r.advice, url, label);
    }

    // Reviewed public sources, retrieved 19 Dec 2026.
    // IHCL links Taj reservations to https://www.tajhotels.com in
    // https://www.ihcltata.com/press-room/iconic-taj-hotels
    // and publishes reservations@ihcltata.com at https://www.ihcltata.com/contact-us
    // ITC fraud notice https://www.itchotels.com/in/en/welcomhoteljimcorbett/hotel-information
    // describes its policy on WhatsApp payment and booking verification links.
    // Transport portal https://echallan.parivahan.gov.in/ (CERT-In eChallan advisory)
    // https://www.cert-in.org.in/s2cMainServlet?CACODE=CICA-2026-3492&pageid=PUBADV01
    // Booking.com publishes traveller advice at
    // https://www.booking.com/trust_and_safety/travellers.en-gb.html
    // These routes are fixed in code and cannot be supplied by a shared link.
    private static final String TAJ = "https://www.tajhotels.com/";
    private static final String ITC = "https://www.itchotels.com/";
    private static final String ECHALLAN = "https://echallan.parivahan.gov.in/";
    private static final String BOOKING = "https://www.booking.com/";
    private static final class Brand {
        final String token, domain, route, label;
        Brand(String token, String domain, String route, String label) {
            this.token = token; this.domain = domain; this.route = route; this.label = label;
        }
    }
    private static final Brand[] BRANDS = {
        new Brand("tajhotels", "tajhotels.com", TAJ, "Taj Hotels"),
        new Brand("itchotels", "itchotels.com", ITC, "ITC Hotels"),
        new Brand("echallan", "echallan.parivahan.gov.in", ECHALLAN, "eChallan"),
        new Brand("booking.com", "booking.com", BOOKING, "Booking.com")
    };
    private static final Set<String> SHORTENERS;
    static {
        Set<String> names = new LinkedHashSet<String>();
        Collections.addAll(names, "bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly",
            "is.gd", "shorturl.at", "rb.gy", "rebrand.ly", "lnkd.in", "amzn.in", "amzn.to", "a.co");
        SHORTENERS = Collections.unmodifiableSet(names);
    }
    private static Brand official(String host) {
        // Restrict positive matches to the published hostname and common www variant.
        // A subdomain can be delegated to another party.
        for (Brand b : BRANDS)
            if (host.equals(b.domain) || host.equals("www." + b.domain)) return b;
        if (host.equals("ihcltata.com") || host.equals("www.ihcltata.com")) return BRANDS[0];
        return null;
    }
    private static boolean brandLabel(String host, String token) {
        // A brand must start a DNS label. "myroombooking.com" is an unrelated
        // name, while "booking.com.attacker.example" imitates a full hostname.
        return host.startsWith(token + ".") || host.startsWith(token + "-")
            || host.contains("." + token + ".") || host.contains("." + token + "-");
    }
    private static Brand mentionedInHost(String host) {
        if (brandLabel(host, "tajhotels")) return BRANDS[0];
        if (brandLabel(host, "itchotels")) return BRANDS[1];
        if (brandLabel(host, "echallan")) return BRANDS[2];
        if (host.startsWith("booking.com.") || host.contains(".booking.com.")
            || host.startsWith("bookingcom.")) return BRANDS[3];
        return null;
    }
    private static Result route(Result r, Brand b) { return withRoute(r, b.route, b.label); }

    /** Identifies a published platform host only. User posts remain unverified. */
    public static String platform(String host) {
        String h = lower(host);
        if (h.equals("ycombinator.com") || h.equals("www.ycombinator.com")) return "Y Combinator";
        if (h.equals("news.ycombinator.com")) return "Hacker News";
        String[][] platforms = {
            {"x.com", "X"}, {"twitter.com", "X"}, {"instagram.com", "Instagram"},
            {"facebook.com", "Facebook"}, {"youtube.com", "YouTube"},
            {"youtu.be", "YouTube"}, {"linkedin.com", "LinkedIn"},
            {"in.linkedin.com", "LinkedIn"}, {"amazon.in", "Amazon"}, {"amazon.com", "Amazon"},
            {"reddit.com", "Reddit"}, {"whatsapp.com", "WhatsApp"}
        };
        for (String[] entry : platforms) {
            if (h.equals(entry[0]) || (!entry[0].equals("in.linkedin.com") && h.equals("www." + entry[0])))
                return entry[1];
        }
        return "";
    }

    /**
     * A shared platform root or visibly truncated address may be a preview rather
     * than the intended post or product. A malformed scoped address also needs
     * recovery, including bad percent escapes. Never infer the missing destination.
     */
    public static boolean partialLink(String link) {
        if (link == null || link.isEmpty()) return true;
        if (link.endsWith("…") || link.endsWith("...")) return true;
        String s = lower(link);
        if (!s.startsWith("https://") && !s.startsWith("http://")) return false;
        int start = s.indexOf("://") + 3, end = start;
        while (end < s.length() && "/?#".indexOf(s.charAt(end)) < 0) end++;
        String host = s.substring(start, end);
        if (host.isEmpty()) return true;
        boolean scoped = host.equals("linkedin.com") || host.equals("www.linkedin.com")
            || host.equals("in.linkedin.com") || host.equals("amazon.in") || host.equals("www.amazon.in")
            || host.equals("amazon.com") || host.equals("www.amazon.com")
            || host.equals("lnkd.in") || host.equals("amzn.in") || host.equals("amzn.to") || host.equals("a.co");
        if (!scoped) return false;
        if (!parse(link).valid) return true;
        return false;
    }

    private static String platformImitation(String host) {
        String[][] brands = {
            {"x.com", "X"}, {"twitter.com", "X"}, {"instagram.com", "Instagram"},
            {"facebook.com", "Facebook"}, {"youtube.com", "YouTube"},
            {"linkedin.com", "LinkedIn"}, {"amazon.in", "Amazon"}, {"amazon.com", "Amazon"},
            {"lnkd.in", "LinkedIn"}, {"amzn.in", "Amazon"}, {"amzn.to", "Amazon"}, {"a.co", "Amazon"}, {"reddit.com", "Reddit"},
            {"ycombinator.com", "Hacker News"}
        };
        for (String[] brand : brands) {
            if (host.startsWith(brand[0] + ".") || host.contains("." + brand[0] + "."))
                return brand[1];
        }
        return "";
    }

    // RBI's Banks In India grievance directory lists these bank.in hosts:
    // https://www.rbi.org.in/Scripts/ComplaintBank.aspx
    private static String bank(String host) {
        if (host.equals("sbi.bank.in")) return "State Bank of India";
        if (host.equals("hdfc.bank.in") || host.equals("www.hdfc.bank.in")) return "HDFC Bank";
        if (host.equals("icici.bank.in") || host.equals("www.icici.bank.in") ||
            host.equals("nli.icici.bank.in")) return "ICICI Bank";
        return "";
    }

    public static Result quick(String link, boolean hindi) {
        boolean h = hindi;
        Address a = parse(link);
        if (!a.valid) {
            String s = lower(link);
            if (SCHEME.matcher(s).find() && !s.startsWith("https:") && !s.startsWith("http:"))
                return result("STOP", tr(h,"Don’t open this action","यह कार्रवाई न खोलें"),
                    tr(h,"This address can trigger an app or local action instead of opening a web page.",
                        "यह पता वेब पेज की जगह ऐप या फ़ोन की कोई कार्रवाई शुरू कर सकता है।"),
                    tr(h,"Ask the sender for a normal website address.","भेजने वाले से सामान्य वेबसाइट का पता माँगें।"));
            return result("INVALID", tr(h,"Address couldn’t be read","पता पढ़ा नहीं जा सका"),
                tr(h,"This is not a complete supported web address.","यह पूरा समर्थित वेब पता नहीं है।"),
                tr(h,"Share the full link again. Don’t enter passwords or codes.","पूरा लिंक फिर साझा करें। पासवर्ड या कोड न दें।"));
        }
        if (a.userInfo) return result("STOP", tr(h,"Don’t open this link","यह लिंक न खोलें"),
            tr(h,"The address contains a misleading @ section. The actual site is " + a.host + ".",
                "पते में @ वाला भ्रामक हिस्सा है। असली वेबसाइट का पता " + a.host + " है।"),
            tr(h,"Use the service’s app or a website you already know.","सेवा का ऐप या अपना जाना-पहचाना पता इस्तेमाल करें।"));
        if (a.path.matches("(?s).*\\.(apk|xapk|apks)(?:/.*)?$"))
            return result("STOP", tr(h,"Don’t install this file","यह फ़ाइल इंस्टॉल न करें"),
                tr(h,"The address points to an Android app installer. Its contents haven’t been checked.",
                    "यह पता Android ऐप की इंस्टॉलेशन फ़ाइल की ओर है। फ़ाइल की जाँच नहीं हुई है।"),
                tr(h,"Check the request in the official service app. Use the Play Store for apps.",
                    "आधिकारिक सेवा ऐप में अनुरोध जाँचें। ऐप के लिए Play Store इस्तेमाल करें।"));
        String bankName = bank(a.host);
        if (!bankName.isEmpty() && a.scheme.equals("https") && !a.unusualPort)
            return result("MATCH", tr(h,"Recognised bank address","बैंक का पता पहचाना गया"),
                tr(h,"The host matches a published " + bankName + " address. The request and account remain unverified.",
                    "होस्ट " + bankName + " के प्रकाशित पते से मेल खाता है। अनुरोध और खाते की पुष्टि बाकी है।"),
                tr(h,"Use the bank’s official app to confirm any request.",
                    "किसी भी अनुरोध की पुष्टि बैंक के आधिकारिक ऐप में करें।"));
        String[] bankBrands = {"sbi", "hdfc", "icici"};
        for (String name : bankBrands) {
            if ((a.host.startsWith(name + ".bank.in.") || a.host.contains("." + name + ".bank.in."))
                && !a.host.endsWith("." + name + ".bank.in"))
                return result("SUSPICIOUS", tr(h,"This bank address looks suspicious","बैंक का यह पता संदिग्ध लगता है"),
                    tr(h,"The address contains a bank domain inside another host: " + a.host + ".",
                        "पते में दूसरे होस्ट के भीतर बैंक का डोमेन है: " + a.host + "।"),
                    tr(h,"Open your bank’s official app to check the request.",
                        "अनुरोध जाँचने के लिए बैंक का आधिकारिक ऐप खोलें।"));
        }
        String imitation = platformImitation(a.host);
        if (!imitation.isEmpty()) return result("SUSPICIOUS",
            tr(h,"This address looks suspicious","यह पता संदिग्ध लगता है"),
            tr(h,"The address includes " + imitation + " but the actual host is " + a.host + ".",
                "पते में " + imitation + " है, लेकिन असली होस्ट " + a.host + " है।"),
            tr(h,"Open the service’s official app to find the page.",
                "पेज देखने के लिए सेवा का आधिकारिक ऐप खोलें।"));
        String platformName = platform(a.host);
        if (!platformName.isEmpty() && a.scheme.equals("https") && !a.unusualPort) {
            return result("MATCH", tr(h,"Recognised platform address","प्लेटफ़ॉर्म का पता पहचाना गया"),
                tr(h,"This address belongs to " + platformName + ". Posts, accounts and external links remain unverified.",
                    "यह पता " + platformName + " का है। पोस्ट, खाते और बाहरी लिंक की पुष्टि नहीं हुई है।"),
                tr(h,"Check the account and any external destination before sharing information.",
                    "जानकारी साझा करने से पहले खाते और बाहरी वेबसाइट की जाँच करें।"));
        }
        Brand exact = official(a.host);
        Brand look = mentionedInHost(a.host);
        if (exact == null && look != null && !under(a.host, look.domain)) {
            return route(result("SUSPICIOUS", tr(h,"This address looks suspicious","यह पता संदिग्ध लगता है"),
                tr(h,"It includes a familiar brand name, but the actual site is " + a.host + ".",
                    "इसमें परिचित ब्रांड का नाम है, लेकिन वेबसाइट का असली पता " + a.host + " है।"),
                tr(h,"Check through the brand’s published site before sharing details or paying.",
                    "जानकारी देने या पैसे भेजने से पहले ब्रांड की प्रकाशित वेबसाइट पर जाँचें।")), look);
        }
        if (exact != null && !a.unusualPort && a.scheme.equals("https")) {
            return route(result("MATCH", tr(h,"Address matches a published domain","पता प्रकाशित डोमेन से मेल खाता है"),
                tr(h,"The site name matches a domain associated with " + exact.label + ". The page and recipient weren’t checked.",
                    "वेबसाइट का नाम " + exact.label + " के प्रकाशित डोमेन से मेल खाता है। पेज और पैसे पाने वाले की जाँच नहीं हुई है।"),
                tr(h,"Use the published site to confirm the details before acting.",
                    "बुकिंग और भुगतान का विवरण प्रकाशित वेबसाइट पर जाँचें।")), exact);
        }
        if (SHORTENERS.contains(a.host)) return result("UNKNOWN",
            tr(h,"Destination is hidden","असली गंतव्य छिपा है"),
            tr(h,"This is a short link. The final website wasn’t opened or checked.","यह छोटा लिंक है। अंतिम वेबसाइट खोली या जाँची नहीं गई है।"),
            tr(h,"Ask for the full website address through a trusted channel.","भरोसेमंद माध्यम से पूरा वेबसाइट पता माँगें।"));
        if (a.ip || a.unusualPort || a.scheme.equals("http")) {
            return result("UNKNOWN", tr(h,"Address needs confirmation","पते की पुष्टि करें"),
                tr(h,"This address has no verified business match. It may use an IP address, a custom port or an unencrypted connection.",
                    "इस पते का किसी व्यवसाय से सत्यापित मेल नहीं मिला। इसमें IP पता, अलग पोर्ट या बिना एन्क्रिप्शन का कनेक्शन हो सकता है।"),
                tr(h,"Use a known official app or confirm the address independently.","जाना-पहचाना आधिकारिक ऐप इस्तेमाल करें या पता अलग से जाँचें।"));
        }
        return result("UNKNOWN", tr(h,"Couldn’t verify this site","इस वेबसाइट की पुष्टि नहीं हुई"),
            tr(h,"No published business match was found in the offline records. The page hasn’t been inspected.",
                "ऑफ़लाइन रिकॉर्ड में व्यवसाय का प्रकाशित मेल नहीं मिला। पेज की जाँच नहीं हुई है।"),
            tr(h,"Confirm the address with the organisation before sharing personal details or paying.",
                "निजी जानकारी देने या पैसे भेजने से पहले संस्था से पता अलग से जाँचें।"));
    }

    private static final Pattern OTP = Pattern.compile("(?iu)\\b(?:send|share|tell|forward|provide)\\b.{0,45}\\b(?:otp|one.time password|banking pin|upi pin|cvv)\\b");
    private static final Pattern OTP_HI = Pattern.compile("(?:ओटीपी|OTP|पिन|सीवीवी|CVV).{0,25}(?:भेजें|भेजो|बताएँ|बताएं|बताओ|साझा करें|शेयर करें)");
    private static final Pattern NEGATION = Pattern.compile("(?iu)\\b(?:never|don.t|do not|avoid|not to|shouldn.t|cannot|can.t|warning|scam|fraud|beware)\\b|(?:नहीं|मत|कभी|चेतावनी|धोखाधड़ी|सावधान)");
    private static final Pattern PAYMENT = Pattern.compile("(?iu)\\b(?:pay|send|transfer|deposit)\\b|(?:पैसे|भुगतान).{0,20}(?:भेजें|भेजो|करें|करो)|(?:भेजें|भेजो|करें).{0,20}(?:पैसे|भुगतान)");
    private static final Pattern WHATSAPP = Pattern.compile("(?iu)whats.?app|व्हाट्स.?ऐप|व्हाट्सअप");
    private static boolean positive(String sentence, Pattern p) {
        return p.matcher(sentence).find() && !NEGATION.matcher(sentence).find();
    }
    private static final Pattern TAJ_CLAIM = Pattern.compile(
        "(?iu)\\bofficial\\s+taj\\s*hotels?\\s+(?:booking|reservations?)\\s+(?:site|desk|page|office)\\b"
        + "|\\bofficial\\s+(?:booking|reservations?)\\s+(?:site|desk|page|office)\\s+(?:of|for)\\s+taj\\s*hotels?\\b"
        + "|(?:ताज|टाज)\\s*होटल(?:्स|्स्)?\\s*(?:की|का|के)?\\s*आधिकारिक\\s*(?:बुकिंग|आरक्षण)\\s*(?:साइट|पेज|डेस्क)");
    private static final Pattern DEPOSIT_REQUEST = Pattern.compile(
        "(?iu)\\b(?:pay|send|transfer|make|deposit)\\b.{0,45}\\b(?:deposit|advance|booking amount|booking fee)\\b"
        + "|\\b(?:deposit|advance)\\b.{0,25}\\b(?:pay|send|transfer)\\b"
        + "|(?:अग्रिम|एडवांस|जमा|बुकिंग राशि).{0,20}(?:भेजें|भेजो|करें|करो)"
        + "|(?:भेजें|भेजो|करें).{0,20}(?:अग्रिम|एडवांस|जमा|बुकिंग राशि)");
    public static Result deep(String link, String sharedText, boolean hindi) {
        Result q = quick(link, hindi);
        if (q.level.equals("STOP") || q.level.equals("INVALID")) return q;
        Address a = parse(link);
        boolean h = hindi;
        if (!a.valid || sharedText == null || sharedText.length() > MAX_TEXT) return q;
        // Only inspect the message around a single selected address. The caller must pass
        // the chosen URL alone for multi-link shares. Do not retain the shared text.
        StringBuilder withoutLinks = new StringBuilder();
        int previous = 0;
        for (Candidate candidate : candidates(sharedText)) {
            withoutLinks.append(sharedText, previous, candidate.start).append(' ');
            previous = candidate.end;
        }
        String plain = withoutLinks.append(sharedText.substring(previous)).toString();
        String[] sentences = plain.split("(?iu)[.!?।\\n,;]+|\\b(?:but|however|instead)\\b");
        for (String sentence : sentences) {
            if (positive(sentence, OTP) || positive(sentence, OTP_HI))
                return result("STOP", tr(h,"Don’t share banking codes","बैंक के कोड साझा न करें"),
                    tr(h,"The shared message asks for a banking code. This can authorise access or payment.",
                        "साझा संदेश बैंक का कोड माँगता है। इससे खाते तक पहुँच या भुगतान की अनुमति मिल सकती है।"),
                    tr(h,"Do not send the code. Contact your bank through its official app.",
                        "कोड न भेजें। बैंक के आधिकारिक ऐप से संपर्क करें।"));
        }
        // A third-party address can be an authorised agent. Require an explicit
        // first-party claim plus a deposit request in the shared text before
        // warning. The website itself has not been inspected.
        if (!under(a.host, "tajhotels.com") && !under(a.host, "ihcltata.com")) {
            boolean claim = false, request = false;
            for (String sentence : sentences) {
                if (positive(sentence, TAJ_CLAIM)) claim = true;
                if (positive(sentence, DEPOSIT_REQUEST)) request = true;
            }
            if (claim && request) {
                return route(result("SUSPICIOUS", tr(h,"This booking request looks suspicious","यह बुकिंग अनुरोध संदिग्ध लगता है"),
                    tr(h,"The shared text claims to be the official Taj Hotels booking desk and asks for a deposit. The link uses a different domain.",
                        "साझा संदेश खुद को ताज होटल का आधिकारिक बुकिंग डेस्क बताकर अग्रिम राशि माँगता है। लिंक का डोमेन अलग है।"),
                    tr(h,"Confirm the deposit through Taj Hotels’ published site before paying.",
                        "भुगतान से पहले ताज होटल की प्रकाशित वेबसाइट से अग्रिम राशि की पुष्टि करें।")), BRANDS[0]);
            }
        }
        // An explicit ITC claim and a WhatsApp payment request in the same sentence
        // conflicts with ITC's published notice. Merely mentioning WhatsApp is insufficient.
        for (String sentence : sentences) {
            String s = lower(sentence);
            if (has(s, "itc hotels", "itc hotel", "आईटीसी होटल") &&
                positive(sentence, PAYMENT) && WHATSAPP.matcher(sentence).find()) {
                return route(result("SUSPICIOUS", tr(h,"This payment request looks suspicious","यह भुगतान अनुरोध संदिग्ध लगता है"),
                    tr(h,"The message links an ITC Hotels payment to WhatsApp. ITC warns against outside payment and booking-verification links there.",
                        "संदेश ITC Hotels के भुगतान को WhatsApp से जोड़ता है। ITC वहाँ बाहरी भुगतान और बुकिंग सत्यापन लिंक से सावधान करता है।"),
                    tr(h,"Confirm the request on ITC Hotels’ published site before paying.",
                        "भुगतान से पहले ITC Hotels की प्रकाशित वेबसाइट पर अनुरोध जाँचें।")), BRANDS[1]);
            }
        }
        return q;
    }
}
