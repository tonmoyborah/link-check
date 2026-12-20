package in.linkcheck.app;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.zip.GZIPOutputStream;

public final class PageEvidenceTest {
    private static int count;
    private static void check(boolean ok) {
        count++;
        if (!ok) throw new AssertionError("Fixture " + count);
    }
    public static void main(String[] args) throws Exception {
        check(PageCheck.permitted("https://x.com/example/status/123?s=20").toString()
            .equals("https://x.com/example/status/123"));
        check(PageCheck.permitted("https://twitter.com/example/status/123").getHost().equals("twitter.com"));
        check(PageCheck.permitted("https://news.ycombinator.com/item?id=40123456&utm_source=search").toString()
            .equals("https://news.ycombinator.com/item?id=40123456"));
        check(PageCheck.permitted("https://news.ycombinator.com/item?utm_source=search&id=42").toString()
            .equals("https://news.ycombinator.com/item?id=42"));
        check(PageCheck.eligible("https://www.ycombinator.com/"));
        check(!PageCheck.eligible("https://news.ycombinator.com/item?id=42&id=43"));
        check(!PageCheck.eligible("https://news.ycombinator.com/item?id=secret"));
        check(PageCheck.eligible("https://example.org/item?id=42"));
        check(!PageCheck.eligible("https://news.ycombinator.com/item?id=42&token=secret"));
        check(PageCheck.inspect("https://127.0.0.1/", false).detail.contains("privacy"));
        check(PageCheck.inspect("https://127.0.0.1/", true).detail.contains("निजता"));
        try {
            PageCheck.permitted("https://example.org/reset?token=private");
            throw new AssertionError("Private URL accepted");
        } catch (Exception expected) { count++; }
        check(PageCheck.analyze("example.org", "<script>pay deposit Taj Hotels official booking</script>", false).level.equals("UNKNOWN"));
        check(PageCheck.analyze("example.org", "<form action='https://other.example/'><input type='password'></form>", false).level.equals("SUSPICIOUS"));
        check(PageCheck.analyze("example.org", "<a href='https://wa.me/123'>WhatsApp</a> send deposit", false).level.equals("SUSPICIOUS"));
        check(PageCheck.analyze("example.org", "<title>Example</title>", false).reason.contains("example.org"));
        check(PageCheck.analyze("x.com", "<input type='password'>", true).level.equals("UNKNOWN"));
        check(PageCheck.eligible("https://bit.ly/abc123"));
        check(PageCheck.eligible("https://example.org/index.html"));
        check(PageCheck.eligible("https://example.org/en-in/hotels/property-2"));
        check(PageCheck.eligible("https://example.org/rooms.php"));
        check(PageCheck.eligible("https://example.org/booking"));
        check(PageCheck.eligible("https://example.org/booking-info?utm_source=search&utm_medium=web"));
        check(!PageCheck.eligible("https://example.org/booking/123"));
        check(!PageCheck.eligible("https://example.org/reset-password"));
        check(!PageCheck.eligible("https://example.org/delete-account"));
        check(!PageCheck.eligible("https://example.org/rooms.php?token=secret"));
        check(!PageCheck.eligible("https://example.org/reset?token=private"));
        check(!PageCheck.eligible("https://127.0.0.1/"));
        check(!PageCheck.publicAddress(java.net.InetAddress.getByName("169.254.169.254")));
        check(!PageCheck.publicAddress(java.net.InetAddress.getByName("10.0.0.1")));
        check(!PageCheck.publicAddress(java.net.InetAddress.getByName("100.64.0.1")));
        check(!PageCheck.publicAddress(java.net.InetAddress.getByName("::1")));
        check(!PageCheck.eligible("https://user:pass@example.org/"));
        check(!PageCheck.eligible("https://example.org:8443/"));
        check(PageCheck.permitted("https://example.org/path#private").toString().equals("https://example.org/path"));
        check(PageCheck.permitted("https://example.org/rooms?utm_source=search").toString()
            .equals("https://example.org/rooms"));
        check(PageCheck.permitted("https://example.org/news/20241234567890?article=123&lang=en&page=2&utm_campaign=abc#section").toString()
            .equals("https://example.org/news/20241234567890?article=123&lang=en&page=2"));
        check(PageCheck.permitted("https://example.org/read/a-very-long-public-article-title-with-many-ordinary-hyphen-separated-words?edition=morning&sort=desc").toString()
            .equals("https://example.org/read/a-very-long-public-article-title-with-many-ordinary-hyphen-separated-words?edition=morning&sort=desc"));
        check(PageCheck.permitted("https://example.org/समाचार/दिल्ली?q=caf%C3%A9+news&view=full#top").toString()
            .equals("https://example.org/%E0%A4%B8%E0%A4%AE%E0%A4%BE%E0%A4%9A%E0%A4%BE%E0%A4%B0/%E0%A4%A6%E0%A4%BF%E0%A4%B2%E0%A5%8D%E0%A4%B2%E0%A5%80?q=caf%C3%A9+news&view=full"));
        check(PageCheck.permitted("https://example.org/a%2Fb?filter=a%26b&sort=old").toString()
            .equals("https://example.org/a%2Fb?filter=a%26b&sort=old"));
        check(PageCheck.eligible("https://example.org/articles/author?author=Smith&zipcode=12345"));
        check(!PageCheck.eligible("https://example.org/path?access_token=secret"));
        check(!PageCheck.eligible("https://example.org/path?%74oken=secret"));
        check(!PageCheck.eligible("https://example.org/unsubscribe?email=a%40b.org"));
        check(!PageCheck.eligible("https://localhost/path"));
        check(!PageCheck.eligible("https://127.0.0.1.nip.io/path?token=x"));
        check(!PageCheck.eligible("https://0x7f.0x0.0x0.0x1/"));
        check(!PageCheck.eligible("http://example.org/"));
        check(!PageCheck.eligible("https://example.org/%72eset-password"));
        check(!PageCheck.eligible("https://example.org/unsubscribe.php?id=123"));
        check(!PageCheck.eligible("https://example.org/verify-email"));
        check(!PageCheck.eligible("https://example.org/reset_password"));
        check(!PageCheck.eligible("https://example.org/magic-link"));
        check(!PageCheck.eligible("https://example.org/confirm-email"));
        check(!PageCheck.eligible("https://example.org/booking/AB123456"));
        check(!PageCheck.eligible("https://example.org/?bookingReference=AB123456"));
        check(!PageCheck.eligible("https://example.org/?accessToken=secret"));
        check(!PageCheck.eligible("https://example.org/?q=person%40example.org"));
        check(!PageCheck.eligible("https://example.org/?q=550e8400-e29b-41d4-a716-446655440000"));
        check(!PageCheck.eligible("https://example.org/?q=Bearer%20abcdef"));
        check(!PageCheck.eligible("https://example.org/?q=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc"));
        check(!PageCheck.eligible("https://example.org/#/article/123"));
        check(PageCheck.inspect("https://example.org/#!/article/123", false).detail.contains("application route"));
        check(PageCheck.permitted("https://example.org/article/123456789?utm_campaign=550e8400-e29b-41d4-a716-446655440000&edition=2").toString()
            .equals("https://example.org/article/123456789?edition=2"));
        check(PageCheck.eligible("https://example.org/news/confirm-policy-report"));
        check(PageCheck.inspect("https://example.org/?token=private", false).code.equals("SKIPPED_PRIVACY"));
        check(PageCheck.inspect("http://example.org/", false).code.equals("SKIPPED_UNSUPPORTED"));
        check(PageCheck.inspect("https://user:pass@example.org/", true).detail.contains("लॉगिन"));
        check(PageCheck.obtain("https://127.0.0.1/") == null);
        byte[] html = "<title>Example</title>".getBytes(StandardCharsets.UTF_8);
        check(java.util.Arrays.equals(html, PageCheck.readBody(
            new PageCheck.LengthInput(new ByteArrayInputStream("<title>Example</title>extra".getBytes(StandardCharsets.UTF_8)), html.length),
            "", "", Long.MAX_VALUE)));
        try {
            PageCheck.readBody(new PageCheck.LengthInput(new ByteArrayInputStream(html), html.length + 1), "", "", Long.MAX_VALUE);
            throw new AssertionError("Truncated response accepted");
        } catch (java.io.IOException expected) { count++; }
        ByteArrayOutputStream compressed = new ByteArrayOutputStream();
        try (GZIPOutputStream gzip = new GZIPOutputStream(compressed)) { gzip.write(html); }
        ByteArrayOutputStream chunked = new ByteArrayOutputStream();
        chunked.write((Integer.toHexString(compressed.size()) + "\r\n").getBytes(StandardCharsets.US_ASCII));
        chunked.write(compressed.toByteArray());
        chunked.write("\r\n0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        byte[] decoded = PageCheck.readBody(new ByteArrayInputStream(chunked.toByteArray()), "chunked", "gzip", Long.MAX_VALUE);
        check(java.util.Arrays.equals(html, decoded));
        try {
            PageCheck.readBody(new ByteArrayInputStream("zz\r\n".getBytes(StandardCharsets.US_ASCII)),
                "chunked", "", Long.MAX_VALUE);
            throw new AssertionError("Invalid chunk accepted");
        } catch (java.io.IOException expected) { count++; }
        try {
            PageCheck.readBody(new ByteArrayInputStream(new byte[1048577]), "", "", Long.MAX_VALUE);
            throw new AssertionError("Oversized response accepted");
        } catch (java.io.IOException expected) { count++; }
        ByteArrayOutputStream bomb = new ByteArrayOutputStream();
        try (GZIPOutputStream gzip = new GZIPOutputStream(bomb)) { gzip.write(new byte[1048577]); }
        try {
            PageCheck.readBody(new ByteArrayInputStream(bomb.toByteArray()), "", "gzip", Long.MAX_VALUE);
            throw new AssertionError("Oversized gzip accepted");
        } catch (java.io.IOException expected) { count++; }
        try {
            PageCheck.readBody(new ByteArrayInputStream(html), "", "", 0);
            throw new AssertionError("Expired deadline accepted");
        } catch (java.io.IOException expected) { count++; }
        System.out.println(count + " page evidence fixtures passed");
    }
}
