package in.linkcheck.app;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.*;
import javax.net.ssl.*;
import java.util.zip.GZIPInputStream;
import java.util.concurrent.*;

/** Bounded public HTTPS retrieval for browser inspection. */
public final class PageCheck {
    private PageCheck() {}
    // DNS can block independently of socket timeouts. Bound callers and workers.
    private static final ThreadPoolExecutor DNS = new ThreadPoolExecutor(2, 2, 0L,
        TimeUnit.MILLISECONDS, new ArrayBlockingQueue<Runnable>(8), r -> {
            Thread t = new Thread(r, "linkcheck-dns");
            t.setDaemon(true);
            return t;
        }, new ThreadPoolExecutor.AbortPolicy());
    private static InetAddress[] resolve(String host, long deadline) throws Exception {
        long remaining = deadline - System.nanoTime();
        if (remaining <= 0) throw new IOException("Timeout");
        Future<InetAddress[]> future = DNS.submit(() -> InetAddress.getAllByName(host));
        try {
            return future.get(Math.min(remaining, 3000000000L), TimeUnit.NANOSECONDS);
        } finally {
            future.cancel(true);
            DNS.purge();
        }
    }
    private static final class BoundedInput extends FilterInputStream {
        private final long deadline;
        private final int limit;
        private int consumed;
        BoundedInput(InputStream in, long deadline, int limit) {
            super(in);
            this.deadline = deadline;
            this.limit = limit;
        }
        private void checkLimit() throws IOException {
            if (System.nanoTime() > deadline) throw new IOException("Timeout");
            if (consumed > limit) throw new IOException("Response too large");
        }
        @Override public int read() throws IOException {
            checkLimit();
            int n = in.read();
            if (n >= 0) consumed++;
            checkLimit();
            return n;
        }
        @Override public int read(byte[] b, int off, int len) throws IOException {
            checkLimit();
            int n = in.read(b, off, Math.min(len, limit - consumed + 1));
            if (n > 0) consumed += n;
            checkLimit();
            return n;
        }
    }
    private static Checker.Result result(String level, boolean hi, String title, String titleHi,
                                         String reason, String reasonHi) {
        return new Checker.Result(level, hi ? titleHi : title, hi ? reasonHi : reason,
            hi ? "भुगतान से पहले आधिकारिक माध्यम से पुष्टि करें।" : "Confirm through the organisation's official channel before paying.", "", "");
    }
    static boolean publicAddress(InetAddress address) {
        byte[] b = address.getAddress();
        if (b.length != 4) return false; // IPv6 and mapped forms require separate policy.
        int a = b[0]&255, c = b[1]&255, d = b[2]&255;
        return a > 0 && a < 224 && a != 10 && a != 127 &&
            !(a == 100 && c >= 64 && c <= 127) && !(a == 169 && c == 254) &&
            !(a == 172 && c >= 16 && c <= 31) && !(a == 192 && c == 168) &&
            !(a == 192 && c == 0) && !(a == 192 && c == 2) && !(a == 192 && c == 31) && !(a == 192 && c == 52) && !(a == 192 && c == 175) &&
            !(a == 192 && c == 88 && d == 99) && !(a == 198 && (c == 18 || c == 19 || c == 51)) &&
            !(a == 203 && c == 0 && d == 113);
    }
    static URI permitted(String s) throws Exception {
        URI u = new URI(s);
        String h = u.getHost();
        if (!"https".equalsIgnoreCase(u.getScheme()) || h == null || h.length() > 253 ||
            u.getRawUserInfo() != null || (u.getPort() != -1 && u.getPort() != 443) ||
            (u.getRawQuery() != null && (u.getRawQuery().length() > 512 || !u.getRawQuery().matches("(?:(?:s|t|ref_src|ref_url|utm_source|utm_medium|utm_campaign)=[a-zA-Z0-9_-]{1,100})(?:&(?:s|t|ref_src|ref_url|utm_source|utm_medium|utm_campaign)=[a-zA-Z0-9_-]{1,100}){0,8}"))) || u.getRawFragment() != null ||
            !h.matches("[A-Za-z0-9.-]+") || h.indexOf('.') < 0 ||
            h.matches("[0-9.]+") || h.toLowerCase(Locale.ROOT).matches(".*\\.(localhost|local|internal|test|example|invalid|onion)$"))
            throw new IOException("Private or unsupported URL");
        String path = u.getRawPath();
        if (path != null && !path.isEmpty() && !path.equals("/")) {
            // Restrict to short public-looking paths. Personalised URLs require local checks.
            boolean post = (h.equalsIgnoreCase("x.com") || h.equalsIgnoreCase("twitter.com")) && path.matches("/[A-Za-z0-9_]{1,15}/status/[0-9]{1,20}");
            boolean shortLink = h.toLowerCase(Locale.ROOT).matches("(bit\\.ly|t\\.co|tinyurl\\.com|is\\.gd|cutt\\.ly|rb\\.gy)") &&
                path.matches("/[A-Za-z0-9_-]{4,16}");
            boolean publicSlug = path.length() <= 160 &&
                path.matches("/(?:[a-zA-Z0-9_-]{1,60}/){0,5}[a-zA-Z0-9_-]{1,60}(?:\\.(?:html?|php|aspx))?/?");
            boolean action = path.toLowerCase(Locale.ROOT).matches(
                ".*(?:reset|token|login|logout|auth|invite|checkout|payment|reservation|confirm|cancel|delete|transfer|password|session|account|verify|activate|unsubscribe|booking/[^/]+).*");
            boolean identifier = path.matches(".*[0-9]{6,}.*") ||
                path.matches(".*/[A-Za-z0-9_-]{32,}(?:/.*)?");
            if ((!post && !shortLink && !publicSlug) ||
                (!post && (action || identifier)))
                throw new IOException("Private path");
        }
        return new URI("https", null, h, -1, u.getPath(), null, null);
    }
    public static boolean eligible(String link) {
        try {
            permitted(link);
            return true;
        } catch (Exception ignored) {
            return false;
        }
    }
    private static String line(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int c;
        while ((c = in.read()) != -1) {
            if (c == '\n') return new String(out.toByteArray(), StandardCharsets.ISO_8859_1).trim();
            if (out.size() >= 8192) throw new IOException("Header too large");
            out.write(c);
        }
        throw new EOFException();
    }
    private static String[] fetch(String link) throws Exception {
        URI uri = permitted(link);
        long deadline = System.nanoTime() + 12000000000L;
        for (int redirect = 0; redirect < 4; redirect++) {
            if (System.nanoTime() > deadline) throw new IOException("Timeout");
            String host = uri.getHost();
            InetAddress[] addresses = resolve(host, deadline);
            if (addresses.length == 0) throw new IOException("No address");
            InetAddress selected = null;
            for (InetAddress a : addresses) {
                if (a instanceof Inet6Address) continue;
                if (!publicAddress(a)) throw new IOException("Restricted address");
                if (selected == null) selected = a;
            }
            if (selected == null) throw new IOException("No public IPv4 address");
            try (Socket raw = new Socket()) {
                raw.connect(new InetSocketAddress(selected, 443), 3000);
                raw.setSoTimeout(3000);
                try (SSLSocket tls = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(raw, host, 443, true)) {
                    SSLParameters params = tls.getSSLParameters();
                    params.setEndpointIdentificationAlgorithm("HTTPS");
                    tls.setSSLParameters(params);
                    tls.startHandshake();
                    String path = uri.getRawPath();
                    if (path == null || path.isEmpty()) path = "/";
                    tls.getOutputStream().write(("GET " + path + " HTTP/1.1\r\nHost: " + host +
                        "\r\nAccept: text/html,application/xhtml+xml;q=0.9\r\nAccept-Encoding: gzip\r\nUser-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 LinkCheck/0.3\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    // Bound slow headers and response bytes, including chunk framing.
                    InputStream in = new BoundedInput(tls.getInputStream(), deadline, 1100000);
                    String status = line(in);
                    String location = "", type = "", encoding = "", transfer = "";
                    int headers = 0;
                    while (true) {
                        if (System.nanoTime() > deadline) throw new IOException("Timeout");
                        String h = line(in);
                        if (h.isEmpty()) break;
                        headers += h.length();
                        if (headers > 32768) throw new IOException("Headers too large");
                        String lower = h.toLowerCase(Locale.ROOT);
                        if (lower.startsWith("location:")) location = h.substring(9).trim();
                        if (lower.startsWith("content-type:")) type = lower;
                        if (lower.startsWith("transfer-encoding:")) transfer = lower.substring(18).trim();
                        if (lower.startsWith("content-encoding:")) encoding = lower.substring(17).trim();
                    }
                    if (status.matches("HTTP/1\\.[01] 30[12378](?: .*)?") && !location.isEmpty()) {
                        uri = permitted(uri.resolve(location).toString());
                        continue;
                    }
                    if (!status.matches("HTTP/1\\.[01] 200(?: .*)?") ||
                        !(type.matches("content-type:\\s*text/html(?:\\s*;.*)?") ||
                          type.matches("content-type:\\s*application/xhtml\\+xml(?:\\s*;.*)?")))
                        throw new IOException("Unsupported response");
                    byte[] body = readBody(in, transfer, encoding, deadline);
                    return new String[] {uri.toString(), new String(body, StandardCharsets.UTF_8)};
                }
            }
        }
        throw new IOException("Too many redirects");
    }
    static byte[] readBody(InputStream input, String transfer, String encoding, long deadline) throws IOException {
        InputStream in = input;
        if ("chunked".equals(transfer)) {
            ByteArrayOutputStream chunks = new ByteArrayOutputStream();
            while (true) {
                String size = line(in).split(";", 2)[0].trim();
                int n;
                try { n = Integer.parseInt(size, 16); } catch (NumberFormatException e) { throw new IOException("Invalid chunk"); }
                if (n == 0) break;
                if (n < 0 || n > 1048576 - chunks.size()) throw new IOException("Response too large");
                byte[] buf = new byte[Math.min(n, 4096)];
                while (n > 0) {
                    if (System.nanoTime() > deadline) throw new IOException("Timeout");
                    int count = in.read(buf, 0, Math.min(buf.length, n));
                    if (count < 0) throw new EOFException();
                    chunks.write(buf, 0, count);
                    n -= count;
                }
                if (!line(in).isEmpty()) throw new IOException("Invalid chunk terminator");
            }
            in = new ByteArrayInputStream(chunks.toByteArray());
        } else if (!transfer.isEmpty()) throw new IOException("Unsupported transfer encoding");
        if ("gzip".equals(encoding)) in = new GZIPInputStream(in);
        else if (!encoding.isEmpty() && !"identity".equals(encoding)) throw new IOException("Unsupported encoding");
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int count;
        while ((count = in.read(buf)) != -1) {
            if (System.nanoTime() > deadline || body.size() + count > 1048576) throw new IOException("Response limit");
            body.write(buf, 0, count);
        }
        return body.toByteArray();
    }
    /** Returns the final public URL and bounded HTML, or null when retrieval fails. */
    public static String[] obtain(String link) {
        try { return fetch(link); } catch (Exception ignored) { return null; }
    }
    static Checker.Result analyze(String host, String html, boolean hi) {
        String markup = html.toLowerCase(Locale.ROOT)
            .replaceAll("(?is)<script\\b[^>]*>.*?</script>", " ")
            .replaceAll("(?is)<style\\b[^>]*>.*?</style>", " ")
            .replaceAll("(?is)<!--.*?-->", " ");
        String title = "";
        Matcher titleMatch = Pattern.compile("(?is)<title[^>]*>([^<]{1,120})</title>").matcher(markup);
        if (titleMatch.find()) title = titleMatch.group(1).replaceAll("[^a-z0-9 .,-]", "").trim();
        boolean taj = markup.contains("taj hotels") &&
            (markup.contains("official booking") || markup.contains("official reservations"));
        if (taj && !host.equalsIgnoreCase("tajhotels.com") && !host.equalsIgnoreCase("www.tajhotels.com") &&
            (markup.contains("pay deposit") || markup.contains("send deposit") || markup.contains("pay via whatsapp")))
            return result("SUSPICIOUS", hi, "Possible hotel impersonation", "होटल की नकल संभव है",
                "The page claims to be Taj's official booking desk and requests a deposit on a different host.",
                "पेज ताज का आधिकारिक बुकिंग डेस्क बताकर अलग डोमेन पर अग्रिम राशि माँगता है।");
        if (Pattern.compile("(?i)href\\s*=\\s*['\"][^'\"]+\\.apk(?:[?'\"]|$)").matcher(markup).find())
            return result("SUSPICIOUS", hi, "Page links to an Android installer", "पेज Android ऐप इंस्टॉलर से जोड़ता है",
                "The public page contains a link to an APK file. Its contents were not checked.",
                "सार्वजनिक पेज पर APK फ़ाइल का लिंक है। फ़ाइल की सामग्री की जाँच नहीं हुई है।");
        Matcher form = Pattern.compile("(?is)<form\\b[^>]*>(.*?)</form>").matcher(markup);
        while (form.find()) {
            String block = form.group();
            if (!block.matches("(?s).*type\\s*=\\s*['\"]?password.*")) continue;
            Matcher action = Pattern.compile("(?i)<form[^>]*\\baction\\s*=\\s*['\"]([^'\"]+)").matcher(block);
            if (action.find()) try {
                URI destination = new URI("https://" + host + "/").resolve(action.group(1));
                if (destination.getHost() != null && !destination.getHost().equalsIgnoreCase(host))
                    return result("SUSPICIOUS", hi, "Password form sends data elsewhere", "पासवर्ड फ़ॉर्म दूसरे पते पर भेजता है",
                        "A password form specifies a different host. Its operator could not be confirmed.",
                        "पासवर्ड फ़ॉर्म दूसरे डोमेन पर भेजता है। संचालक की पुष्टि नहीं हुई।");
            } catch (Exception ignored) { }
        }
        Matcher whatsapp = Pattern.compile("(?i)href\\s*=\\s*['\"]https://(?:wa\\.me|api\\.whatsapp\\.com)/[^'\"]*").matcher(markup);
        if (whatsapp.find() && (markup.contains("pay deposit") || markup.contains("send deposit")))
            return result("SUSPICIOUS", hi, "Review this deposit request", "जमा राशि के अनुरोध की जाँच करें",
                "The page links to WhatsApp and contains deposit instructions. The recipient's identity remains unverified.",
                "पेज पर WhatsApp लिंक और अग्रिम राशि के निर्देश हैं। प्राप्तकर्ता की पहचान की पुष्टि बाकी है।");
        if (!title.isEmpty())
            return result("UNKNOWN", hi, "Public page inspected", "सार्वजनिक पेज की जाँच हुई",
                "Final host: " + host + ". Page title: " + title + ". Static HTML reviewed for limited warning signs.",
                "अंतिम डोमेन: " + host + "। शीर्षक: " + title + "। HTML में सीमित संकेत जाँचे गए।");
        return result("UNKNOWN", hi, "Public page inspected", "सार्वजनिक पेज की जाँच हुई",
            "The public HTML was reviewed for a limited set of warning signs. Page scripts and account activity were not inspected.",
            "सार्वजनिक HTML में कुछ संकेत जाँचे गए। स्क्रिप्ट और खाते की गतिविधि की जाँच नहीं हुई।");
    }
    public static Checker.Result check(String link, boolean hindi) {
        try {
            String[] content = fetch(link);
            return analyze(new URI(content[0]).getHost(), content[1], hindi);
        } catch (Exception ignored) {
            return result("UNKNOWN", hindi, "Page check unavailable", "पेज की जाँच उपलब्ध नहीं",
                "The public page could not be inspected. Private links and unsupported responses are skipped.",
                "सार्वजनिक पेज की जाँच नहीं हो सकी। निजी लिंक और असमर्थित जवाब छोड़े जाते हैं।");
        }
    }
}
