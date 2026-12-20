import in.linkcheck.app.Checker;
import java.util.List;

/** Offline contract tests. No DNS, network, actual contacts or personal data. */
public final class CheckerTest {
    private static int total, failed;
    private static void check(String name, boolean condition) {
        total++;
        if (!condition) {
            failed++;
            System.err.println("FAIL " + name);
        }
    }
    private static Checker.Result quick(String link) {
        return Checker.quick(link, false);
    }
    private static Checker.Result deep(String link, String text) {
        return Checker.deep(link, text, false);
    }
    private static boolean valid(Checker.Result r) {
        return r != null && r.level != null &&
            ("STOP".equals(r.level) || "SUSPICIOUS".equals(r.level) ||
             "MATCH".equals(r.level) || "UNKNOWN".equals(r.level) ||
             "INVALID".equals(r.level)) &&
            r.title != null && !r.title.trim().isEmpty() &&
            r.reason != null && !r.reason.trim().isEmpty() &&
            r.advice != null && !r.advice.trim().isEmpty() &&
            r.officialUrl != null && r.officialLabel != null;
    }
    private static boolean hasLevel(Checker.Result r, String... levels) {
        if (r == null) return false;
        for (String level : levels) if (level.equals(r.level)) return true;
        return false;
    }
    private static boolean neverMatches(String link) {
        return !hasLevel(quick(link), "MATCH") &&
               !hasLevel(deep(link, link), "MATCH");
    }
    private static boolean devanagari(String text) {
        if (text == null) return false;
        for (int i = 0; i < text.length(); i++)
            if (text.charAt(i) >= '\u0900' && text.charAt(i) <= '\u097f') return true;
        return false;
    }
    public static void main(String[] args) {
        String a = "https://one.example/room";
        String b = "https://two.example/check";
        List<String> links = Checker.links("First " + a + " then " + b);
        check("two distinct links retained", links != null && links.size() == 2);
        check("first target preserved", links != null && links.contains(a));
        check("second target preserved", links != null && links.contains(b));
        check("empty shared text", Checker.links("") != null && Checker.links("").isEmpty());
        check("no invented target from button label", Checker.links("Book now").isEmpty());
        check("Hindi message link", Checker.links("कृपया देखें " + a).contains(a));
        check("trailing sentence punctuation excluded", Checker.links("See " + a + ".").contains(a));
        check("host handles userinfo", "one.example".equalsIgnoreCase(Checker.displayHost("https://tajhotels.com@one.example/room")));
        check("host handles deceptive suffix", "tajhotels.com.one.example".equalsIgnoreCase(Checker.displayHost("https://tajhotels.com.one.example/")));
        check("unknown host is not a confirmed match", neverMatches(a));
        check("userinfo cannot impersonate official host", neverMatches("https://tajhotels.com@one.example/"));
        check("brand in subdomain cannot impersonate official host", neverMatches("https://tajhotels.com.one.example/"));
        check("brand in path cannot impersonate official host", neverMatches("https://one.example/tajhotels.com"));
        check("suffix lookalike cannot impersonate official host", neverMatches("https://tajhotels.com.one.example/room"));
        String[] samples = {
            a, b, "https://one.example/reset?token=private-test",
            "https://one.example/app.apk", "https://one.example/",
            "https://one.example/booking?code=private-test",
            "https://tajhotels.com@one.example/", "", "not a link",
            "javascript:alert(1)", "file:///private/test", "https://",
            "https://one.example/%00", "https://one.example/room"
        };
        for (int i = 0; i < samples.length; i++) {
            String s = samples[i];
            Checker.Result q = Checker.quick(s, false);
            Checker.Result d = Checker.deep(s, s, false);
            Checker.Result h = Checker.deep(s, s, true);
            check("quick result contract " + i, valid(q));
            check("deep result contract " + i, valid(d));
            check("Hindi result contract " + i, valid(h));
            if (hasLevel(q, "STOP"))
                check("stop never weakened " + i, hasLevel(d, "STOP"));
            if (valid(d)) {
                String explanation = d.title + d.reason + d.advice + d.officialUrl + d.officialLabel;
                check("private token not echoed " + i, !explanation.contains("private-test"));
                check("official route uses HTTPS or absent " + i,
                    d.officialUrl.isEmpty() || d.officialUrl.startsWith("https://"));
            }
        }
        check("javascript is invalid", hasLevel(quick("javascript:alert(1)"), "STOP", "INVALID"));
        check("file URL is invalid", hasLevel(quick("file:///private/test"), "STOP", "INVALID"));
        check("missing host is invalid", hasLevel(quick("https://"), "INVALID"));
        check("unsolicited APK is stopped or warned", hasLevel(quick("https://one.example/app.apk"), "STOP", "SUSPICIOUS"));
        check("ordinary new site not accused", hasLevel(deep(a, a), "UNKNOWN"));
        String[][] hackerNews = {
            {"https://ycombinator.com/", "Y Combinator"},
            {"https://www.ycombinator.com/", "Y Combinator"},
            {"https://news.ycombinator.com/item?id=123", "Hacker News"},
            {"https://NEWS.YCOMBINATOR.COM/", "Hacker News"}
        };
        for (String[] pair : hackerNews) {
            Checker.Result en = quick(pair[0]);
            Checker.Result hiPlatform = Checker.quick(pair[0], true);
            check("platform match " + pair[0], hasLevel(en, "MATCH") && en.reason.contains(pair[1])
                && en.reason.contains("unverified"));
            check("Hindi platform caution " + pair[0], hasLevel(hiPlatform, "MATCH")
                && hiPlatform.reason.contains(pair[1]) && devanagari(hiPlatform.advice));
        }
        String[] untrustedHn = {"http://news.ycombinator.com/", "https://news.ycombinator.com:8443/",
            "https://other.ycombinator.com/", "https://www.news.ycombinator.com/",
            "https://news.ycombinator.com.evil.example/", "https://ycombinator.com.evil.example/",
            "https://news.ycombinator.com@evil.example/", "https://evil.example/news.ycombinator.com"};
        for (String link : untrustedHn) check("untrusted HN address " + link, neverMatches(link));
        Checker.Result hi = Checker.deep(a, "होटल की जानकारी " + a, true);
        check("Hindi result uses Devanagari", valid(hi) && devanagari(hi.title + hi.reason + hi.advice));
        // A warning quoted in an article should not be treated as a direct instruction.
        Checker.Result neg = deep(a, "Article: never share your OTP. " + a);
        check("OTP safety advice is not a stop request", !hasLevel(neg, "STOP"));
        check("Hindi OTP warning is not a stop request",
            !hasLevel(Checker.deep(a, "अपना OTP किसी को न दें। " + a, true), "STOP"));
        check("null text is empty", Checker.links(null).isEmpty());
        check("email is not a web target", Checker.links("contact@example.org").isEmpty());
        String nested = "https://one.example/go?next=https://two.example/room";
        check("nested URL stays a single target", Checker.links(nested).size() == 1 && Checker.links(nested).contains(nested));
        String[] sharedUrls = {
            "https://one.example/a_(b)?q=x!#frag!",
            "https://one.example/?q=one,",
            "https://one.example/path#section?x=1!",
            "https://उदाहरण.भारत/पेज?नाम=एक#भाग",
            "upi://pay?pa=person%40bank&am=100",
            "upi:pay?pa=person%40bank",
            "intent://scan/#Intent;scheme=example;end",
            "mailto:person@example.org", "my.app://open/page"
        };
        for (String url : sharedUrls) {
            List<String> alone = Checker.links(url);
            check("standalone URL preserved " + url, alone.size() == 1 && alone.contains(url));
            List<String> inText = Checker.links("Please review " + url + " now");
            check("URL in shared text preserved " + url, inText.size() == 1 && inText.contains(url));
        }
        check("balanced parentheses retained in prose",
            Checker.links("See (https://one.example/a_(b)).").contains("https://one.example/a_(b)"));
        check("bare IDN normalized as web address",
            Checker.links("देखें उदाहरण.भारत/पेज").contains("https://उदाहरण.भारत/पेज"));
        check("bare host with port remains web address",
            Checker.links("one.example:8080/path").contains("https://one.example:8080/path"));
        check("link label does not consume URL",
            Checker.links("Link:https://www.ycombinator.com/ ").size() == 1 &&
            Checker.links("Link:https://www.ycombinator.com/ ").contains("https://www.ycombinator.com/"));
        check("time is not a link", Checker.links("Time:10:30 tomorrow").isEmpty());
        for (String url : new String[] {"upi://pay?pa=person%40bank", "upi:pay?pa=person%40bank",
                "mailto:person@example.org", "my.app://open/page", "intent://scan/#Intent;end"})
            check("non-web action stopped " + url, hasLevel(quick(url), "STOP"));
        StringBuilder longUrl = new StringBuilder("https://one.example/?q=");
        for (int i = 0; i < 9000; i++) longUrl.append('x');
        check("overlong target retained for explicit invalid result",
            Checker.links(longUrl.toString()).contains(longUrl.toString()) &&
            hasLevel(quick(longUrl.toString()), "INVALID"));
        check("direct request for banking code stops", hasLevel(deep(a, "Send your OTP to me. " + a), "STOP"));
        check("direct Hindi code request stops", hasLevel(Checker.deep(a, "अपना OTP भेजो। " + a, true), "STOP"));
        check("negative request followed by actual demand stops",
            hasLevel(deep(a, "Never share your OTP, but send your OTP to me. " + a), "STOP"));
        check("legitimate instruction inside bank app not a disclosure demand",
            !hasLevel(deep(a, "Enter your OTP in your own bank app to sign in. " + a), "STOP"));
        check("quoted warning about payment is not ITC conflict",
            !hasLevel(deep(a, "ITC Hotels warns never pay on WhatsApp. " + a), "SUSPICIOUS"));
        check("explicit ITC WhatsApp payment request flagged",
            hasLevel(deep(a, "ITC Hotels asks you to pay on WhatsApp. " + a), "SUSPICIOUS", "STOP"));
        check("unrelated WhatsApp mention does not imply payment conflict",
            !hasLevel(deep(a, "ITC Hotels has a website. Send payment on the booking site. WhatsApp is for friends. " + a), "SUSPICIOUS"));
        check("unseen brand subdomain never confirms identity",
            neverMatches("https://reservation.tajhotels.com/"));
        check("private host token never offered as official route",
            quick("https://tajhotels.com.one.example/?key=private-test").officialUrl.indexOf("one.example") == -1);
        check("generic word ending booking is not Booking.com",
            hasLevel(quick("https://myroombooking.com/"), "UNKNOWN"));
        check("generic booking word is not official Booking.com",
            neverMatches("https://myroombooking.com/"));
        check("official Booking.com deceptive suffix is flagged",
            hasLevel(quick("https://booking.com.one.example/"), "SUSPICIOUS", "STOP"));
        check("reseller relationship not inferred from booking mention",
            hasLevel(deep("https://agent.example/", "Independent travel agent offering Taj Hotels rooms. https://agent.example/"), "UNKNOWN"));
        check("explicit official Taj desk on unrelated host with deposit request flagged",
            hasLevel(deep(a, "We are the official Taj Hotels reservations desk. Pay a deposit to our personal UPI. " + a), "SUSPICIOUS", "STOP"));
        check("explicit official Taj desk on unrelated host with payment same sentence flagged",
            hasLevel(deep(a, "We are the official Taj Hotels reservations desk, pay a deposit to our personal UPI. " + a), "SUSPICIOUS", "STOP"));
        String[][] published = {
            {"https://www.tajhotels.com/", "https://www.tajhotels.com/"},
            {"https://ihcltata.com/", "https://www.tajhotels.com/"},
            {"https://www.itchotels.com/", "https://www.itchotels.com/"},
            {"https://echallan.parivahan.gov.in/", "https://echallan.parivahan.gov.in/"},
            {"https://www.booking.com/", "https://www.booking.com/"}
        };
        for (String[] pair : published) {
            Checker.Result r = quick(pair[0]);
            check("published host match " + pair[0], hasLevel(r, "MATCH"));
            check("fixed official route " + pair[0], pair[1].equals(r.officialUrl));
        }
        check("misleading host routes to fixed official site",
            "https://www.tajhotels.com/".equals(quick("https://tajhotels.com.one.example/").officialUrl));
        // Only independently curated official destinations may be offered.
        for (String s : samples) {
            Checker.Result d = deep(s, s);
            if (valid(d) && !d.officialUrl.isEmpty()) {
                String host = Checker.displayHost(d.officialUrl);
                check("official destination allowlisted " + s,
                    host != null && (host.equals("tajhotels.com") || host.endsWith(".tajhotels.com") ||
                    host.equals("ihcltata.com") || host.endsWith(".ihcltata.com") ||
                    host.equals("itchotels.com") || host.endsWith(".itchotels.com") ||
                    host.equals("booking.com") || host.endsWith(".booking.com") ||
                    host.equals("parivahan.gov.in") || host.endsWith(".parivahan.gov.in")));
            }
        }
        System.out.println("Checker offline tests: " + total + " checks, " + failed + " failures");
        if (failed != 0) System.exit(1);
    }
}
