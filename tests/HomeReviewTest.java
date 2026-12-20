package in.linkcheck.app;

public final class HomeReviewTest {
    private static int checks;
    private static void equal(String expected, String actual, String input) {
        checks++;
        if (!expected.equals(actual)) throw new AssertionError(input + " expected " + expected + " got " + actual);
    }
    public static void main(String[] args) {
        equal("https://example.com/", HomeReview.origin("https://example.com/"), "root");
        equal("https://example.com/", HomeReview.origin("https://example.com"), "bare root");
        equal("https://www.linkedin.com/", HomeReview.origin("https://www.linkedin.com/posts/%broken"), "bad path escape");
        equal("https://example.com/", HomeReview.origin("https://example.com/?token=%broken"), "bad query escape");
        equal("https://example.com/", HomeReview.origin("https://example.com/a?token=secret#private"), "strip data");
        equal("https://example.com/", HomeReview.origin("http://user:pass@EXAMPLE.COM:8080/path"), "strip credentials and port");
        equal("https://news.example.com/", HomeReview.origin("https://news.example.com/story"), "preserve subdomain");
        equal("https://evil.com/", HomeReview.origin("https://trusted.com@evil.com/path"), "actual host");
        equal("https://xn--bcher-kva.de/", HomeReview.origin("https://bücher.de/page"), "IDN");
        for (String s : new String[] {null, "",
                "file:///example.com", "javascript:alert(1)", "https://localhost/path",
                "https://a.local/path", "https://a.internal/path", "https://127.0.0.1/path",
                "https://127.1/path", "https://0x7f.0x0.0x0.0x1/path", "https://[::1]/path",
                "https://example.com%40evil.com/path", "https://a@b@example.com/path",
                "https://example.com:99999/path", "https://example.com\\@evil.com/path",
                "https://faß.de/path", "https://xn--invalid-.com/path"}) {
            equal("", HomeReview.origin(s), String.valueOf(s));
        }
        equal("https://example.com/", HomeReview.recover("Please review https:/example.com/path?token=secret"), "damaged URL");
        equal("https://example.com/", HomeReview.recover("https//example.com/path"), "missing colon");
        equal("https://example.com/", HomeReview.recover("example。com/path"), "unicode dot");
        equal("", HomeReview.recover("https:/one.com/ https:/two.com/"), "ambiguous hosts");
        equal("", HomeReview.recover("https:/trusted.com@evil.com/"), "userinfo");
        equal("", HomeReview.recover("javascript:https:/example.com/"), "unsafe scheme");
        equal("", HomeReview.recover("contact@example。com"), "email");
        equal("https://example.com/", HomeReview.recover("https:/example.com/%broken"), "bad escape in recovered path");
        equal("", HomeReview.recover("https:////evil.com/"), "extra slashes");
        equal("", HomeReview.recover("Read /path/example。com"), "path");
        System.out.println("Home review tests: " + checks + " checks");
    }
}
