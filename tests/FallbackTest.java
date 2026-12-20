package in.linkcheck.app;

import java.net.URLEncoder;

public final class FallbackTest {
    private static int count;
    private static void check(boolean ok, String name) {
        count++;
        if (!ok) throw new AssertionError(name);
    }
    private static String encode(String s) throws Exception {
        return URLEncoder.encode(s, "UTF-8").replace("+", "%20");
    }
    private static void stop(String url, String text) {
        Checker.Result r = Fallback.check(url, text, false);
        check(r != null && "STOP".equals(r.level), "expected stop: " + url);
        check(!r.reason.contains("private-secret"), "no secret in explanation");
    }
    private static void clear(String url, String text) {
        check(Fallback.check(url, text, false) == null, "unexpected warning: " + url);
    }
    public static void main(String[] args) throws Exception {
        String apk = "https://bad.example/app.apk?token=private-secret";
        String evil = "https://booking.com.attacker.example/login";
        String base = "https://www.booking.com/redirect";
        stop(base + "?next=" + encode(apk), "");
        stop(base + "?next=" + encode(encode(apk)), "");
        stop(base + "/go/" + encode(apk), "");
        stop(base + "/go/" + apk, "");
        stop(base + "#next=" + encode(evil), "");
        stop(base + "?next=" + encode(evil), "");
        stop(base + "?next=" + encode("javascript:alert(1)"), "");
        stop(base + "?message=send+your+OTP", "");
        stop("https://example.com/share-otp", "");
        stop("https://example.com/", "Send your OTP to confirm https://example.com/");
        stop("https://example.com/", "अपना OTP भेजें https://example.com/");
        clear(base + "?next=" + encode("https://example.com/login"), "");
        clear(base + "?redirect_uri=" + encode("https://example.com/callback") + "&state=abc", "");
        clear("https://example.com/login?password=private-secret", "");
        clear("https://example.com/enter-password", "");
        clear("https://example.com/articles/phishing", "An article about phishing");
        clear("https://example.com/how-to-share-otp", "Never share your OTP");
        clear("https://example.com/", "Do not share your password.");
        clear("https://example.com/file?name=example.apk", "");
        check(Fallback.check(base + "?next=" + encode(apk), "", true).title.contains("लिंक"), "Hindi result");
        check(Fallback.check(null, "", false) == null, "null input");
        System.out.println("Fallback tests passed: " + count);
    }
}
