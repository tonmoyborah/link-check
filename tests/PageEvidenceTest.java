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
            .equals("https://x.com/example/status/123?s=20"));
        check(PageCheck.permitted("https://news.ycombinator.com/item?utm_source=search&id=42&id=43").toString()
            .equals("https://news.ycombinator.com/item?utm_source=search&id=42&id=43"));
        check(PageCheck.permitted("http://example.org:80/reset-password?token=secret&email=a%40b.org#section").toString()
            .equals("http://example.org:80/reset-password?token=secret&email=a%40b.org"));
        check(PageCheck.permitted("https://example.org/booking/AB123456?bookingReference=AB123456").toString()
            .equals("https://example.org/booking/AB123456?bookingReference=AB123456"));
        check(PageCheck.permitted("https://example.org/#/article/123").toString().equals("https://example.org/"));
        check(PageCheck.permitted("https://example.org/#!/article/123").toString().equals("https://example.org/"));
        check(PageCheck.permitted("https://example.org/समाचार/दिल्ली?q=caf%C3%A9+news&view=full#top").toString()
            .equals("https://example.org/%E0%A4%B8%E0%A4%AE%E0%A4%BE%E0%A4%9A%E0%A4%BE%E0%A4%B0/%E0%A4%A6%E0%A4%BF%E0%A4%B2%E0%A5%8D%E0%A4%B2%E0%A5%80?q=caf%C3%A9+news&view=full"));
        check(PageCheck.permitted("https://example.org/a%2Fb?filter=a%26b&sort=old&empty=&x=1&&x=2").toString()
            .equals("https://example.org/a%2Fb?filter=a%26b&sort=old&empty=&x=1&&x=2"));
        check(PageCheck.permitted("https://example.org/rooms?utm_source=search").toString()
            .equals("https://example.org/rooms?utm_source=search"));
        check(PageCheck.permitted("https://user:pass@example.org/path").toString().equals("https://example.org/path"));
        check(PageCheck.permitted("https://bücher.de/path").getHost().equals("xn--bcher-kva.de"));
        check(PageCheck.eligible("https://8.8.8.8/"));
        check(PageCheck.eligible("https://[2606:4700:4700::1111]/"));
        for (String path : new String[] {"/booking/123", "/reset-password", "/delete-account",
                "/rooms.php?token=secret", "/unsubscribe?email=a%40b.org", "/%72eset-password",
                "/verify-email", "/magic-link", "/?accessToken=secret", "/?q=Bearer%20abcdef",
                "/?q=550e8400-e29b-41d4-a716-446655440000", "/#//article/123"}) {
            check(PageCheck.eligible("https://example.org" + path));
        }
        check(PageCheck.inspect("https://127.0.0.1/", false).code.equals("RESTRICTED_ADDRESS"));
        check(PageCheck.inspect("https://127.0.0.1/", true).detail.contains("स्थानीय"));
        check(PageCheck.inspect("ftp://example.org/", false).code.equals("UNSUPPORTED_SCHEME"));
        check(PageCheck.inspect("https://example.org:8443/", false).code.equals("UNSUPPORTED_PORT"));
        check(PageCheck.inspect("https://example.org/invalid path", false).code.equals("INVALID_URL"));
        check(!PageCheck.eligible("https://localhost/path"));
        check(!PageCheck.eligible("https://0x7f.0x0.0x0.0x1/"));
        check(!PageCheck.eligible("https://127.1/"));
        check(!PageCheck.eligible("https://[::1]/"));
        check(!PageCheck.eligible("https://example.org:80/"));
        check(!PageCheck.eligible("http://example.org:443/"));
        check(!PageCheck.eligible("https://example.org/a\nInjected"));
        check(!PageCheck.eligible("https://user@evil@example.org/"));
        check(!PageCheck.publicAddress(java.net.InetAddress.getByName("169.254.169.254")));
        check(!PageCheck.publicAddress(java.net.InetAddress.getByName("10.0.0.1")));
        check(!PageCheck.publicAddress(java.net.InetAddress.getByName("100.64.0.1")));
        check(!PageCheck.publicAddress(java.net.InetAddress.getByName("198.51.100.1")));
        check(PageCheck.publicAddress(java.net.InetAddress.getByName("198.51.99.1")));
        check(PageCheck.publicAddress(java.net.InetAddress.getByName("192.0.78.1")));
        check(!PageCheck.publicAddress(java.net.InetAddress.getByName("::1")));
        check(!PageCheck.publicAddress(java.net.InetAddress.getByName("2001:db8::1")));
        check(PageCheck.publicAddress(java.net.InetAddress.getByName("2606:4700:4700::1111")));
        check(PageCheck.obtain("https://127.0.0.1/") == null);
        PageCheck.RouteEvidence apk = new PageCheck.RouteEvidence(false);
        apk.target(null, new java.net.URI("https://example.org/file.apk"));
        check(apk.warning != null);
        check(PageCheck.installerPath("/download/APP.APK"));
        check(PageCheck.installerPath("/app.xapk"));
        check(!PageCheck.installerPath("/download/apk-guide.html"));
        check(PageCheck.installerDisposition("attachment; filename=\"update.APK\""));
        check(PageCheck.installerDisposition("attachment; filename*=UTF-8''update%2Eapk"));
        check(PageCheck.installerDisposition("attachment; filename=notes.txt; filename*=UTF-8''app.apks"));
        check(!PageCheck.installerDisposition("inline; filename=\"report.pdf\""));
        PageCheck.RouteEvidence redirect = new PageCheck.RouteEvidence(false);
        redirect.target(new java.net.URI("https://example.org/"), new java.net.URI("http://example.org/"));
        check(redirect.warning != null && redirect.warning.reason.contains("HTTPS"));
        Checker.Result firstWarning = redirect.warning;
        redirect.certificate(new java.security.cert.CertificateException("bad"));
        check(redirect.warning == firstWarning);
        PageCheck.RouteEvidence suspicious = new PageCheck.RouteEvidence(true);
        suspicious.target(new java.net.URI("https://example.org/"), new java.net.URI("https://user@other.example/"));
        check(suspicious.warning != null && suspicious.warning.level.equals("SUSPICIOUS"));
        check(!PageCheck.certificateFailure(new java.net.SocketTimeoutException("timeout")));
        check(!PageCheck.certificateFailure(new javax.net.ssl.SSLHandshakeException("timeout")));
        check(PageCheck.certificateFailure(new javax.net.ssl.SSLHandshakeException("identity") {{
            initCause(new java.security.cert.CertificateException("bad identity"));
        }}));
        PageCheck.RouteEvidence certificate = new PageCheck.RouteEvidence(false);
        certificate.certificate(new javax.net.ssl.SSLPeerUnverifiedException("hostname"));
        check(certificate.warning != null && certificate.warning.level.equals("SUSPICIOUS"));
        check(PageCheck.analyze("example.org", "<script>pay deposit Taj Hotels official booking</script>", false).level.equals("UNKNOWN"));
        check(PageCheck.analyze("example.org", "<form action='https://other.example/'><input type='password'></form>", false).level.equals("SUSPICIOUS"));
        check(PageCheck.analyze("example.org", "<a href='https://wa.me/123'>WhatsApp</a> send deposit", false).level.equals("SUSPICIOUS"));
        check(PageCheck.analyze("example.org", "<title>Example</title>", false).reason.contains("example.org"));
        check(PageCheck.analyze("x.com", "<input type='password'>", true).level.equals("UNKNOWN"));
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
        int mib = 1024 * 1024;
        check(PageCheck.readBody(new ByteArrayInputStream(new byte[2 * mib]), "", "", Long.MAX_VALUE).length == 2 * mib);
        try {
            PageCheck.readBody(new ByteArrayInputStream(new byte[3 * mib + 1]), "", "", Long.MAX_VALUE);
            throw new AssertionError("Oversized response accepted");
        } catch (java.io.IOException expected) { count++; }
        ByteArrayOutputStream atLimit = new ByteArrayOutputStream();
        try (GZIPOutputStream gzip = new GZIPOutputStream(atLimit)) { gzip.write(new byte[5 * mib]); }
        check(PageCheck.readBody(new ByteArrayInputStream(atLimit.toByteArray()), "", "gzip", Long.MAX_VALUE).length == 5 * mib);
        ByteArrayOutputStream bomb = new ByteArrayOutputStream();
        try (GZIPOutputStream gzip = new GZIPOutputStream(bomb)) { gzip.write(new byte[5 * mib + 1]); }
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
