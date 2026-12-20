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

    // Match complete candidate tokens first, so a URL inside a query is never selected as a
    // separate target. Avoid extracting domain-looking parts of email addresses.
    private static final Pattern CANDIDATE = Pattern.compile(
        "(?i)(?<![\\p{L}\\p{N}_@./-])(?:"
        + "[a-z][a-z0-9+.-]*://[^\\s<>\\u0000-\\u001f\"“”‘’]*"
        + "|((?:[\\p{L}\\p{N}](?:[\\p{L}\\p{N}\\p{M}-]{0,61}[\\p{L}\\p{N}\\p{M}])?\\.){1,20}"
        + "(?:[\\p{L}\\p{M}]{2,63}|xn--[a-z0-9-]{2,59})(?::[0-9]{1,5})?"
        + "(?:[/#?][^\\s<>\\u0000-\\u001f\"“”‘’]*)?)"
        + "|(?:javascript|data|file|content|intent|upi|mailto|tel|sms|smsto|geo|market):[^\\s<>\\u0000-\\u001f\"“”‘’]*"
        + "|[a-z][a-z0-9+.-]*:(?!(?:https?|[a-z][a-z0-9+.-]*)://)"
        + "(?:[\\p{L}/][^\\s<>\\u0000-\\u001f\"“”‘’]*)"
        + ")(?![\\p{L}\\p{N}\\p{M}_@-])");
    private static final Pattern SCHEME = Pattern.compile("(?i)^[a-z][a-z0-9+.-]*:");
    private static final Pattern LABEL = Pattern.compile("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?");
    private static final Pattern IPV4 = Pattern.compile("[0-9]+(?:\\.[0-9]+){3}");
    private static final int MAX_TEXT = 65536;
    private static final int MAX_LINK = 8192;
    public static List<String> links(String sharedText) {
        if (sharedText == null || sharedText.length() > MAX_TEXT) return Collections.emptyList();
        Matcher matcher = CANDIDATE.matcher(sharedText);
        Set<String> unique = new LinkedHashSet<String>();
        while (matcher.find()) {
            String raw = matcher.group();
            // A standalone URL is already delimited. Its final punctuation can be
            // meaningful query or fragment data. Trim prose punctuation only.
            boolean standalone = sharedText.trim().equals(raw);
            boolean wrapped = matcher.start() > 0 && "([{\"'“‘".indexOf(sharedText.charAt(matcher.start() - 1)) >= 0;
            boolean data = raw.indexOf('?') >= 0 || raw.indexOf('#') >= 0;
            String candidate = standalone || (data && !wrapped) ? raw : trimPunctuation(raw);
            if (matcher.group(1) != null) {
                candidate = "https://" + candidate;
            }
            unique.add(candidate);
            // Leave an extra target to signal overflow to the caller instead of silently
            // returning one of a very large set.
            if (unique.size() >= 13) break;
        }
        return new ArrayList<String>(unique);
    }
    private static String trimPunctuation(String s) {
        while (!s.isEmpty()) {
            char c = s.charAt(s.length() - 1);
            if (".,;!।]}'".indexOf(c) >= 0) {
                s = s.substring(0, s.length() - 1);
            } else if (c == ')') {
                int open = 0, close = 0;
                for (int i = 0; i < s.length(); i++) {
                    if (s.charAt(i) == '(') open++;
                    if (s.charAt(i) == ')') close++;
                }
                if (close > open) s = s.substring(0, s.length() - 1);
                else break;
            } else break;
        }
        return s;
    }
    private static final class Address {
        String scheme = "", host = "", path = "";
        boolean valid, userInfo, unusualPort, encodedHost, ip;
    }
    private static Address parse(String link) {
        Address a = new Address();
        if (link == null || link.length() > MAX_LINK || link.isEmpty()
            || !link.equals(link.trim()) || link.matches("(?s).*[\\s\\p{Cntrl}\\\\].*")) return a;
        try {
            URI uri = new URI(link);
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
            "is.gd", "shorturl.at", "rb.gy", "rebrand.ly", "lnkd.in");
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
            {"reddit.com", "Reddit"}, {"whatsapp.com", "WhatsApp"}
        };
        for (String[] entry : platforms) {
            if (h.equals(entry[0]) || h.equals("www." + entry[0])) return entry[1];
        }
        return "";
    }

    private static String platformImitation(String host) {
        String[][] brands = {
            {"x.com", "X"}, {"twitter.com", "X"}, {"instagram.com", "Instagram"},
            {"facebook.com", "Facebook"}, {"youtube.com", "YouTube"},
            {"linkedin.com", "LinkedIn"}, {"reddit.com", "Reddit"},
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

    private static final Pattern URL_REMOVE = CANDIDATE;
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
        String plain = URL_REMOVE.matcher(sharedText).replaceAll(" ");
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
