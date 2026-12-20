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
        check(!PageCheck.eligible("https://example.org/item?id=42"));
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
        check(!PageCheck.eligible("https://example.org/path#private"));
        check(PageCheck.permitted("https://example.org/rooms?utm_source=search").toString()
            .equals("https://example.org/rooms"));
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
