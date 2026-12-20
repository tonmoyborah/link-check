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
        } catch (TimeoutException e) {
            throw new IOException("DNS timeout", e);
        } catch (ExecutionException e) {
            if (e.getCause() instanceof UnknownHostException) throw (UnknownHostException)e.getCause();
            throw new IOException("DNS failed", e);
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
    private static final class PolicyFailure extends IOException {
        final String code;
        PolicyFailure(String code, String message) { super(message); this.code = code; }
    }
    private static PolicyFailure privacy(String reason) {
        return new PolicyFailure("SKIPPED_PRIVACY", reason);
    }
    private static PolicyFailure unsupported(String reason) {
        return new PolicyFailure("SKIPPED_UNSUPPORTED", reason);
    }
    private static String decode(String raw) throws IOException {
        try { return URLDecoder.decode(raw.replace("+", "%2B"), "UTF-8"); }
        catch (IllegalArgumentException e) { throw unsupported("Invalid URL encoding"); }
    }
    private static boolean privateValue(String value) {
        return Pattern.compile("(?i)(?:[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\\.[a-z]{2,}|\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b|\\bbearer\\s+\\S+|\\beyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+)").matcher(value).find();
    }
    static URI permitted(String s) throws Exception {
        if (s == null || s.length() > 8192) throw unsupported("Invalid or oversized URL");
        URI u;
        try { u = new URI(s); }
        catch (URISyntaxException e) { throw unsupported("Invalid URL"); }
        String h = u.getHost();
        if (u.getRawUserInfo() != null) throw privacy("URL contains credentials");
        if (!"https".equalsIgnoreCase(u.getScheme()) || h == null ||
            (u.getPort() != -1 && u.getPort() != 443))
            throw unsupported("Only public HTTPS URLs on port 443 are supported");
        String host = h.toLowerCase(Locale.ROOT);
        if (host.length() > 253 || !host.matches("[a-z0-9.-]+") ||
            !host.contains(".") || host.startsWith(".") || host.endsWith(".") ||
            host.contains("..") || host.matches(".*\\.(localhost|local|internal|test|example|invalid|onion|lan|home)$") ||
            !host.substring(host.lastIndexOf('.') + 1).matches("[a-z][a-z0-9-]*") ||
            host.matches("(?i)(?:0x[0-9a-f]+|[0-9]+)(?:\\.(?:0x[0-9a-f]+|[0-9]+))*"))
            throw privacy("Local or numeric host");
        for (String label : host.split("\\."))
            if (label.length() > 63 || label.startsWith("-") || label.endsWith("-"))
                throw unsupported("Invalid host name");
        String fragment = u.getRawFragment();
        if (fragment != null) {
            String route = decode(fragment);
            if (route.startsWith("/") || route.startsWith("!/"))
                throw unsupported("Fragment contains an application route");
        }
        String path = u.getRawPath();
        String decodedPath = decode(path == null ? "" : path).toLowerCase(Locale.ROOT);
        if (decodedPath.matches("(?s).*(?:[\\x00-\\x1f\\x7f]|\\\\).*"))
            throw unsupported("Invalid path characters");
        if (privateValue(decodedPath)) throw privacy("Possible private path token");
        // Match action segments and their common hyphenated forms without rejecting ordinary words.
        if (Pattern.compile("(?:^|/)(?:reset(?:[-_]password)?|delete(?:[-_]account)?|logout|login|signin|sign-in|auth|oauth|checkout|payment|pay|confirm(?:[-_]email)?|cancel(?:[-_]booking)?|transfer|verify(?:[-_]email)?|activate(?:[-_]account)?|unsubscribe|invite|magic[-_]link|password|session|token)(?:\\.(?:php|aspx?|html?))?(?:/|$)").matcher(decodedPath).find() ||
            Pattern.compile("(?:^|/)booking/[0-9]+(?:/|$)").matcher(decodedPath).find())
            throw privacy("Sensitive or one-click action path");
        if (Pattern.compile("(?i)(?:^|/)(?:booking|reservation|reservations|bookings)/(?=[a-z0-9]{6,}(?:/|$))(?=[a-z0-9]*[0-9])[a-z0-9]+(?:/|$)").matcher(decodedPath).find())
            throw privacy("Possible private booking reference");
        for (String segment : (path == null ? "" : path).split("/")) {
            String part = decode(segment);
            if (part.matches("[A-Za-z0-9_+=-]{32,}") && !part.contains("-") &&
                part.matches(".*[A-Za-z].*") && part.matches(".*[0-9].*"))
                throw privacy("Possible private path token");
        }
        String query = u.getRawQuery();
        StringBuilder kept = new StringBuilder();
        java.util.HashSet<String> keys = new java.util.HashSet<>();
        if (query != null && !query.isEmpty()) {
            if (query.length() > 2048) throw unsupported("Query exceeds size limit");
            String[] parts = query.split("&", -1);
            if (parts.length > 32) throw unsupported("Too many query parameters");
            for (String part : parts) {
                if (part.isEmpty()) continue;
                String[] pair = part.split("=", 2);
                String originalKey = decode(pair[0]);
                String key = originalKey.replaceAll("([a-z0-9])([A-Z])", "$1_$2").toLowerCase(Locale.ROOT);
                String value = pair.length == 2 ? decode(pair[1]) : "";
                boolean tracking = key.startsWith("utm_") || key.equals("ref_src") || key.equals("ref_url") ||
                    ((host.equals("x.com") || host.equals("twitter.com")) && key.matches("s|t"));
                if (tracking) continue;
                if (privateValue(value)) throw privacy("Possible private query token");
                if (key.matches("(?:.*[_-])?(?:token|password|passwd|secret|credentials?|signature|session|auth|apikey|api_key|access_key|private|nonce|otp)(?:\\[\\])?") ||
                    key.matches("(?:email|phone|recipient|uid|user_id|account_id|invite|reset|unsubscribe|action|confirm|delete|redirect_uri|code|authorization|accesstoken|apikey|sessionid|booking_ref|booking_reference|booking_id|reservation_ref|reservation_reference|reservation_id|pnr)"))
                    throw privacy("Sensitive or action query parameter");
                if (key.equals("id") && !keys.add(key)) throw privacy("Ambiguous repeated identifier");
                if (host.equals("news.ycombinator.com") && "/item".equals(path) && key.equals("id") &&
                    !value.matches("[0-9]{1,20}")) throw privacy("Non-public item identifier");
                if (value.matches("[A-Za-z0-9_+=-]{40,}") && !value.contains("-") &&
                    value.matches(".*[A-Za-z].*") && value.matches(".*[0-9].*"))
                    throw privacy("Possible private query token");
                if (kept.length() > 0) kept.append('&');
                kept.append(part);
            }
        }
        // Construct from raw components so percent escapes and query semantics survive unchanged.
        String raw = "https://" + host + (u.getPort() == 443 ? ":443" : "") +
            (path == null || path.isEmpty() ? "/" : path) + (kept.length() == 0 ? "" : "?" + kept);
        return new URI(new URI(raw).toASCIIString());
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
    private static final class HttpFailure extends IOException {
        final int status;
        HttpFailure(int status) { super("HTTP " + status); this.status = status; }
    }
    static final class LengthInput extends FilterInputStream {
        private long remaining;
        LengthInput(InputStream in, long length) { super(in); remaining = length; }
        @Override public int read() throws IOException {
            if (remaining == 0) return -1;
            int n = in.read();
            if (n < 0) throw new EOFException();
            remaining--;
            return n;
        }
        @Override public int read(byte[] b, int off, int len) throws IOException {
            if (len == 0) return 0;
            if (remaining == 0) return -1;
            int n = in.read(b, off, (int)Math.min(remaining, len));
            if (n < 0) throw new EOFException();
            remaining -= n;
            return n;
        }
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
                    if (uri.getRawQuery() != null) path += "?" + uri.getRawQuery();
                    tls.getOutputStream().write(("GET " + path + " HTTP/1.1\r\nHost: " + host +
                        "\r\nAccept: text/html,application/xhtml+xml;q=0.9\r\nAccept-Encoding: gzip\r\nUser-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 LinkCheck/0.3\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    // Bound slow headers and response bytes, including chunk framing.
                    InputStream in = new BoundedInput(tls.getInputStream(), deadline, 1100000);
                    String status = line(in);
                    String location = "", type = "", encoding = "", transfer = "";
                    long length = -1;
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
                        if (lower.startsWith("content-length:")) {
                            try {
                                long value = Long.parseLong(lower.substring(15).trim());
                                if (value < 0 || (length != -1 && length != value)) throw new IOException("Invalid content length");
                                length = value;
                            } catch (NumberFormatException e) { throw new IOException("Invalid content length", e); }
                        }
                    }
                    if (status.matches("HTTP/1\\.[01] 30[12378](?: .*)?") && !location.isEmpty()) {
                        // URI.resolve drops the last path segment for a query-only reference.
                        URI next = location.startsWith("?")
                            ? new URI("https://" + uri.getRawAuthority() + uri.getRawPath() + location)
                            : uri.resolve(location);
                        uri = permitted(next.toString());
                        continue;
                    }
                    Matcher code = Pattern.compile("HTTP/1\\.[01] ([0-9]{3})(?: .*)?").matcher(status);
                    if (!code.matches()) throw new IOException("Invalid HTTP status");
                    int responseCode = Integer.parseInt(code.group(1));
                    if (responseCode != 200) throw new HttpFailure(responseCode);
                    if (!(type.matches("content-type:\\s*text/html(?:\\s*;.*)?") ||
                          type.matches("content-type:\\s*application/xhtml\\+xml(?:\\s*;.*)?")))
                        throw new IOException("Unsupported content type");
                    if (transfer.isEmpty() && length >= 0) {
                        if (length > 1100000) throw new IOException("Response too large");
                        in = new LengthInput(in, length);
                    }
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
            if (System.nanoTime() > deadline) throw new IOException("Timeout");
            if (body.size() + count > 1048576) throw new IOException("Response too large");
            body.write(buf, 0, count);
        }
        return body.toByteArray();
    }
    /** Returns the final public URL and bounded HTML, or null when retrieval fails. */
    public static String[] obtain(String link) {
        return inspect(link, false).data;
    }
    public static final class Outcome {
        public final String[] data;
        public final String detail;
        /** Stable, non-sensitive code suitable for diagnostic logs. */
        public final String code;
        Outcome(String[] data, String code, String detail) {
            this.data = data;
            this.code = code;
            this.detail = detail;
        }
    }
    private static String localized(boolean hi, String english, String hindi) {
        return hi ? hindi : english;
    }
    private static Outcome policyOutcome(PolicyFailure e, boolean hi) {
        String detail;
        switch (e.getMessage()) {
            case "URL contains credentials":
                detail = localized(hi, "Skipped because the URL contains credentials.", "URL में लॉगिन विवरण होने के कारण जाँच छोड़ी गई।"); break;
            case "Sensitive or action query parameter":
            case "Possible private query token":
                detail = localized(hi, "Skipped because the query may contain private data or trigger an action.", "क्वेरी में निजी जानकारी या कार्रवाई का संकेत होने के कारण जाँच छोड़ी गई।"); break;
            case "Sensitive or one-click action path":
                detail = localized(hi, "Skipped because the path may trigger a sensitive action.", "पते से संवेदनशील कार्रवाई संभव होने के कारण जाँच छोड़ी गई।"); break;
            case "Possible private path token":
            case "Non-public item identifier":
            case "Ambiguous repeated identifier":
                detail = localized(hi, "Skipped because the URL contains a potentially private or ambiguous identifier.", "URL में संभावित निजी या अस्पष्ट पहचान होने के कारण जाँच छोड़ी गई।"); break;
            case "Fragment contains an application route":
                detail = localized(hi, "Skipped because this link uses an application route that static HTML cannot verify.", "यह लिंक ऐप के ऐसे मार्ग का उपयोग करता है जिसकी पुष्टि स्थिर HTML से नहीं हो सकती।"); break;
            case "Possible private booking reference":
                detail = localized(hi, "Skipped because the path may contain a private booking reference.", "पते में निजी बुकिंग संदर्भ होने की संभावना के कारण जाँच छोड़ी गई।"); break;
            case "Local or numeric host":
                detail = localized(hi, "Skipped for privacy because the host is local or numeric.", "स्थानीय या संख्यात्मक पते के कारण निजता की सुरक्षा हेतु जाँच छोड़ी गई।"); break;
            case "Only public HTTPS URLs on port 443 are supported":
                detail = localized(hi, "Only public HTTPS URLs on port 443 can be checked.", "केवल पोर्ट 443 के सार्वजनिक HTTPS URL जाँचे जा सकते हैं।"); break;
            default:
                detail = localized(hi, "The URL is invalid or exceeds supported limits.", "URL अमान्य है या निर्धारित सीमा से बड़ा है।"); break;
        }
        return new Outcome(null, e.code, detail);
    }
    /** Inspect a public page and provide a localized explanation when it cannot be read. */
    public static Outcome inspect(String link, boolean hindi) {
        try {
            permitted(link);
            return new Outcome(fetch(link), "OK", localized(hindi, "Public HTML retrieved.", "सार्वजनिक HTML प्राप्त हुआ।"));
        } catch (PolicyFailure e) {
            return policyOutcome(e, hindi);
        } catch (Exception e) {
            String message = e.getMessage() == null ? "" : e.getMessage();
            String detail;
            String code;
            if (e instanceof HttpFailure) {
                int status = ((HttpFailure)e).status;
                code = "HTTP_" + status;
                detail = localized(hindi, "Server returned HTTP " + status + ".", "सर्वर ने HTTP " + status + " लौटाया।");
            } else if (e instanceof UnknownHostException || message.equals("No address") || message.equals("No public IPv4 address")) {
                code = "DNS_FAILURE";
                detail = localized(hindi, "DNS could not resolve a public address.", "DNS से सार्वजनिक पता नहीं मिला।");
            } else if (e instanceof SSLException) {
                code = "TLS_FAILURE";
                detail = localized(hindi, "TLS connection or certificate verification failed.", "TLS कनेक्शन या प्रमाणपत्र सत्यापन विफल हुआ।");
            } else if (e instanceof SocketTimeoutException || message.contains("Timeout") || message.contains("timeout")) {
                code = "TIMEOUT";
                detail = localized(hindi, "The page check timed out.", "पेज की जाँच का समय समाप्त हुआ।");
            } else if (message.contains("too large")) {
                code = "SIZE_LIMIT";
                detail = localized(hindi, "The response exceeded the size limit.", "जवाब निर्धारित आकार से बड़ा था।");
            } else if (message.equals("Restricted address")) {
                code = "SKIPPED_PRIVACY";
                detail = localized(hindi, "Skipped because DNS resolved to a restricted address.", "DNS से प्रतिबंधित पता मिलने के कारण जाँच छोड़ी गई।");
            } else if (message.equals("Unsupported content type")) {
                code = "UNSUPPORTED_CONTENT";
                detail = localized(hindi, "The server did not return an HTML page.", "सर्वर ने HTML पेज नहीं लौटाया।");
            } else if (message.equals("Too many redirects")) {
                code = "REDIRECT_LIMIT";
                detail = localized(hindi, "The page redirected too many times.", "पेज बहुत बार रीडायरेक्ट हुआ।");
            } else {
                code = "FETCH_FAILURE";
                detail = localized(hindi, "The public page could not be retrieved.", "सार्वजनिक पेज प्राप्त नहीं हो सका।");
            }
            return new Outcome(null, code, detail);
        }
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
            Outcome outcome = inspect(link, hindi);
            String[] content = outcome.data;
            if (content == null) return result("UNKNOWN", hindi, "Page check unavailable", "पेज की जाँच उपलब्ध नहीं",
                outcome.detail, outcome.detail);
            return analyze(new URI(content[0]).getHost(), content[1], hindi);
        } catch (Exception ignored) {
            return result("UNKNOWN", hindi, "Page check unavailable", "पेज की जाँच उपलब्ध नहीं",
                "The public page could not be inspected. Private links and unsupported responses are skipped.",
                "सार्वजनिक पेज की जाँच नहीं हो सकी। निजी लिंक और असमर्थित जवाब छोड़े जाते हैं।");
        }
    }
}
