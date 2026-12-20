package in.linkcheck.app;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.*;
import javax.net.ssl.*;
import java.util.zip.GZIPInputStream;
import java.util.concurrent.*;

/** Bounded public HTTP and HTTPS retrieval for page inspection. */
public final class PageCheck {
    private PageCheck() {}
    static final int MAX_HTML_BYTES = 5 * 1024 * 1024;
    private static final int MAX_WIRE_BYTES = 3 * 1024 * 1024;
    // Allow for HTTP headers and chunk framing within the wire budget.
    private static final int RESPONSE_OVERHEAD_BYTES = 64 * 1024;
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
        if (b.length == 16) {
            // Permit global unicast only. Exclude special-use and documentation ranges.
            int a = b[0] & 255, c = b[1] & 255, d = b[2] & 255, e = b[3] & 255;
            return (a & 0xe0) == 0x20 &&
                !(a == 0x20 && c == 0x01 && d < 0x02) &&
                !(a == 0x20 && c == 0x01 && d == 0x0d && e == 0xb8) &&
                !(a == 0x20 && c == 0x02) &&
                !(a == 0x3f && c == 0xff && (d & 0xf0) == 0);
        }
        if (b.length != 4) return false;
        int a = b[0]&255, c = b[1]&255, d = b[2]&255;
        return a > 0 && a < 224 && a != 10 && a != 127 &&
            !(a == 100 && c >= 64 && c <= 127) && !(a == 169 && c == 254) &&
            !(a == 172 && c >= 16 && c <= 31) && !(a == 192 && c == 168) &&
            !(a == 192 && c == 0 && d == 0) && !(a == 192 && c == 0 && d == 2) &&
            !(a == 192 && c == 31 && d == 196) && !(a == 192 && c == 52 && d == 193) &&
            !(a == 192 && c == 175 && d == 48) &&
            !(a == 192 && c == 88 && d == 99) && !(a == 198 && (c == 18 || c == 19 || (c == 51 && d == 100))) &&
            !(a == 203 && c == 0 && d == 113);
    }
    private static final class PolicyFailure extends IOException {
        final String code;
        PolicyFailure(String code, String message) { super(message); this.code = code; }
    }
    private static PolicyFailure invalid(String reason) {
        return new PolicyFailure("INVALID_URL", reason);
    }
    static URI permitted(String s) throws Exception {
        if (s == null || s.length() > 8192) throw invalid("Invalid or oversized URL.");
        URI u;
        try { u = new URI(s); }
        catch (URISyntaxException e) { throw invalid("Invalid URL syntax."); }
        String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https"))
            throw new PolicyFailure("UNSUPPORTED_SCHEME", "Only HTTP and HTTPS URLs are supported.");
        String authority = u.getRawAuthority();
        if (authority == null || authority.isEmpty()) throw invalid("Missing host.");
        int at = authority.indexOf('@');
        if (at >= 0) {
            if (at != authority.lastIndexOf('@')) throw invalid("Ambiguous URL authority.");
            authority = authority.substring(at + 1);
            if (authority.isEmpty()) throw invalid("Missing host.");
        }
        String host;
        String portText = "";
        if (authority.startsWith("[")) {
            int end = authority.indexOf(']');
            if (end < 0) throw invalid("Invalid IPv6 host.");
            host = authority.substring(0, end + 1);
            portText = authority.substring(end + 1);
            if (host.indexOf('%') >= 0 || u.getHost() == null) throw invalid("Invalid IPv6 host.");
            try {
                if (!publicAddress(InetAddress.getByName(host.substring(1, host.length() - 1))))
                    throw new PolicyFailure("RESTRICTED_ADDRESS", "The host is a restricted IP address.");
            } catch (UnknownHostException e) { throw invalid("Invalid IPv6 host."); }
        } else {
            int colon = authority.lastIndexOf(':');
            host = colon < 0 ? authority : authority.substring(0, colon);
            if (colon >= 0) portText = authority.substring(colon);
            if (host.isEmpty() || host.indexOf('%') >= 0) throw invalid("Invalid host.");
            try { host = IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT); }
            catch (IllegalArgumentException e) { throw invalid("Invalid host name."); }
            if (host.endsWith(".")) host = host.substring(0, host.length() - 1);
            if (host.isEmpty() || host.length() > 253) throw invalid("Invalid host name.");
            for (String label : host.split("\\.", -1)) {
                if (label.isEmpty() || label.length() > 63 || !label.matches("[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"))
                    throw invalid("Invalid host name.");
            }
            if (host.equals("localhost") || host.endsWith(".localhost") || host.endsWith(".local"))
                throw new PolicyFailure("RESTRICTED_ADDRESS", "The host is local.");
            // Reject ambiguous numeric forms accepted by some platform resolvers.
            if (host.matches("(?i)(?:0x[0-9a-f]+|[0-9]+)(?:\\.(?:0x[0-9a-f]+|[0-9]+))*")) {
                String[] octets = host.split("\\.");
                if (octets.length != 4) throw invalid("Ambiguous numeric host.");
                for (String octet : octets) {
                    if (!octet.matches("0|[1-9][0-9]{0,2}") || Integer.parseInt(octet) > 255)
                        throw invalid("Invalid IPv4 host.");
                }
                try {
                    if (!publicAddress(InetAddress.getByName(host)))
                        throw new PolicyFailure("RESTRICTED_ADDRESS", "The host is a restricted IP address.");
                } catch (UnknownHostException e) { throw invalid("Invalid IPv4 host."); }
            }
        }
        int expectedPort = scheme.equals("https") ? 443 : 80;
        if (!portText.isEmpty()) {
            if (!portText.matches(":[0-9]{1,5}")) throw invalid("Invalid port.");
            if (Integer.parseInt(portText.substring(1)) != expectedPort)
                throw new PolicyFailure("UNSUPPORTED_PORT", "Only the default HTTP and HTTPS ports are supported.");
        }
        String path = u.getRawPath();
        String raw = scheme + "://" + host + portText + (path == null || path.isEmpty() ? "/" : path) +
            (u.getRawQuery() == null ? "" : "?" + u.getRawQuery());
        try { return new URI(new URI(raw).toASCIIString()); }
        catch (URISyntaxException e) { throw invalid("Invalid URL syntax."); }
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
    /** Retains the first strong warning even if a later request fails. */
    static final class RouteEvidence {
        final boolean hi;
        Checker.Result warning;
        RouteEvidence(boolean hi) { this.hi = hi; }
        private void add(String title, String titleHi, String reason, String reasonHi) {
            if (warning == null) warning = result("SUSPICIOUS", hi, title, titleHi, reason, reasonHi);
        }
        void target(URI previous, URI target) {
            if (previous != null && "https".equalsIgnoreCase(previous.getScheme())
                    && "http".equalsIgnoreCase(target.getScheme()))
                add("Connection downgraded", "कनेक्शन की सुरक्षा घटी",
                    "A redirect changed HTTPS to unencrypted HTTP.",
                    "रीडायरेक्ट ने HTTPS को बिना एन्क्रिप्शन वाले HTTP में बदल दिया।");
            if (installerPath(target.getPath())) installer();
            if (previous != null && warning == null) {
                Checker.Result q = Checker.quick(target.toString(), hi);
                if ("SUSPICIOUS".equals(q.level) || "STOP".equals(q.level))
                    add("Suspicious redirect destination", "संदिग्ध रीडायरेक्ट गंतव्य",
                        "A redirect points to a concerning address. " + q.reason,
                        "रीडायरेक्ट एक चिंताजनक पते पर जाता है। " + q.reason);
                if (warning == null) {
                    Checker.Result fallback = Fallback.check(target.toString(), "", hi);
                    if (fallback != null)
                        add("Suspicious redirect destination", "संदिग्ध रीडायरेक्ट गंतव्य",
                            "A redirect contains a concerning address. " + fallback.reason,
                            "रीडायरेक्ट में चिंताजनक पता है। " + fallback.reason);
                }
            }
        }
        void installer() {
            add("Android installer download", "Android ऐप इंस्टॉलर डाउनलोड",
                "The destination indicates an Android installer. Its contents were not downloaded or checked.",
                "गंतव्य Android इंस्टॉलर का संकेत देता है। उसकी सामग्री डाउनलोड या जाँची नहीं गई।");
        }
        void certificate(Throwable failure) {
            if (certificateFailure(failure))
                add("TLS certificate could not be verified", "TLS प्रमाणपत्र सत्यापित नहीं हुआ",
                    "The server's certificate identity or trust could not be verified.",
                    "सर्वर के प्रमाणपत्र की पहचान या विश्वसनीयता सत्यापित नहीं हो सकी।");
        }
    }
    static boolean certificateFailure(Throwable failure) {
        for (int i = 0; failure != null && i < 12; i++, failure = failure.getCause())
            if (failure instanceof SSLPeerUnverifiedException ||
                failure instanceof java.security.cert.CertificateException ||
                failure instanceof java.security.cert.CertPathValidatorException)
                return true;
        return false;
    }
    static boolean installerPath(String path) {
        return path != null && path.toLowerCase(Locale.ROOT).matches("(?s).*\\.(apk|xapk|apks)(?:/.*)?$");
    }
    static boolean installerDisposition(String disposition) {
        if (disposition == null || disposition.isEmpty()) return false;
        Matcher m = Pattern.compile("(?i)(?:^|;)\\s*filename(\\*)?\\s*=\\s*(?:\"([^\"]*)\"|([^;\\s]*))").matcher(disposition);
        while (m.find()) {
            String name = m.group(2) != null ? m.group(2) : m.group(3);
            if (m.group(1) != null) {
                int separator = name.indexOf("''");
                if (separator >= 0) name = name.substring(separator + 2);
                try { name = java.net.URLDecoder.decode(name.replace("+", "%2B"), "UTF-8"); }
                catch (Exception ignored) { continue; }
            }
            if (installerPath(name)) return true;
        }
        return false;
    }
    private static String[] fetch(String link, java.util.List<String> hops, RouteEvidence evidence) throws Exception {
        URI uri = permitted(link);
        evidence.target(null, uri);
        String fragment = new URI(link).getRawFragment();
        long deadline = System.nanoTime() + 12000000000L;
        for (int redirect = 0; redirect < 4; redirect++) {
            if (System.nanoTime() > deadline) throw new IOException("Timeout");
            hops.add("FETCH_FAILURE");
            String host = uri.getHost();
            if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
            boolean secure = "https".equals(uri.getScheme());
            int port = secure ? 443 : 80;
            InetAddress[] addresses = resolve(host, deadline);
            if (addresses.length == 0) throw new IOException("No address");
            InetAddress selected = null;
            for (InetAddress address : addresses) {
                if (!publicAddress(address)) continue;
                if (selected == null || (selected instanceof Inet6Address && address instanceof Inet4Address))
                    selected = address;
            }
            if (selected == null)
                throw new PolicyFailure("RESTRICTED_ADDRESS", "DNS resolved only to restricted addresses.");
            try (Socket raw = new Socket()) {
                raw.connect(new InetSocketAddress(selected, port), 3000);
                raw.setSoTimeout(3000);
                try (Socket connection = secure
                        ? ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(raw, host, port, true)
                        : raw) {
                    if (secure) {
                        SSLSocket tls = (SSLSocket) connection;
                        SSLParameters params = tls.getSSLParameters();
                        params.setEndpointIdentificationAlgorithm("HTTPS");
                        tls.setSSLParameters(params);
                        tls.startHandshake();
                    }
                    String path = uri.getRawPath();
                    if (path == null || path.isEmpty()) path = "/";
                    if (uri.getRawQuery() != null) path += "?" + uri.getRawQuery();
                    connection.getOutputStream().write(("GET " + path + " HTTP/1.1\r\nHost: " + uri.getRawAuthority() +
                        "\r\nAccept: text/html,application/xhtml+xml;q=0.9\r\nAccept-Encoding: gzip\r\nUser-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 LinkCheck/0.7.0\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    // Bound slow headers and response bytes, including chunk framing.
                    InputStream in = new BoundedInput(connection.getInputStream(), deadline,
                        MAX_WIRE_BYTES + RESPONSE_OVERHEAD_BYTES);
                    String status = line(in);
                    String location = "", type = "", encoding = "", transfer = "", disposition = "";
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
                        if (lower.startsWith("content-disposition:")) disposition = h.substring(20).trim();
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
                            ? new URI(uri.getScheme() + "://" + uri.getRawAuthority() + uri.getRawPath() + location)
                            : uri.resolve(location);
                        hops.set(hops.size() - 1, "HTTP_" + status.substring(9, 12));
                        evidence.target(uri, next);
                        if (next.getRawFragment() != null) fragment = next.getRawFragment();
                        uri = permitted(next.toString());
                        continue;
                    }
                    Matcher code = Pattern.compile("HTTP/1\\.[01] ([0-9]{3})(?: .*)?").matcher(status);
                    if (!code.matches()) throw new IOException("Invalid HTTP status");
                    int responseCode = Integer.parseInt(code.group(1));
                    if (responseCode != 200) throw new HttpFailure(responseCode);
                    if (installerPath(uri.getPath()) || installerDisposition(disposition) || type.matches("content-type:\\s*application/(?:vnd\\.android\\.package-archive|x-android-package)(?:\\s*;.*)?")) {
                        evidence.installer();
                        throw new IOException("Unsupported content type");
                    }
                    if (!(type.matches("content-type:\\s*text/html(?:\\s*;.*)?") ||
                          type.matches("content-type:\\s*application/xhtml\\+xml(?:\\s*;.*)?")))
                        throw new IOException("Unsupported content type");
                    if (transfer.isEmpty() && length >= 0) {
                        if (length > MAX_WIRE_BYTES) throw new IOException("Response too large");
                        in = new LengthInput(in, length);
                    }
                    byte[] body = readBody(in, transfer, encoding, deadline);
                    hops.set(hops.size() - 1, "OK");
                    return new String[] {uri.toString() + (fragment == null ? "" : "#" + fragment), new String(body, StandardCharsets.UTF_8)};
                }
            }
        }
        throw new IOException("Too many redirects");
    }
    static byte[] readBody(InputStream input, String transfer, String encoding, long deadline) throws IOException {
        InputStream in = new BoundedInput(input, deadline, MAX_WIRE_BYTES + RESPONSE_OVERHEAD_BYTES);
        if ("chunked".equals(transfer)) {
            ByteArrayOutputStream chunks = new ByteArrayOutputStream();
            while (true) {
                String size = line(in).split(";", 2)[0].trim();
                int n;
                try { n = Integer.parseInt(size, 16); } catch (NumberFormatException e) { throw new IOException("Invalid chunk"); }
                if (n == 0) break;
                if (n < 0 || n > MAX_WIRE_BYTES - chunks.size()) throw new IOException("Response too large");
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
        // Bound the encoded entity independently of the decoded HTML size.
        in = new BoundedInput(in, deadline, MAX_WIRE_BYTES);
        if ("gzip".equals(encoding)) in = new GZIPInputStream(in);
        else if (!encoding.isEmpty() && !"identity".equals(encoding)) throw new IOException("Unsupported encoding");
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int count;
        while ((count = in.read(buf)) != -1) {
            if (System.nanoTime() > deadline) throw new IOException("Timeout");
            if (count > MAX_HTML_BYTES - body.size()) throw new IOException("Response too large");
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
        /** Technical codes for each attempted request, in order. */
        public final String[] hops;
        public final Checker.Result routeWarning;
        Outcome(String[] data, String code, String detail) {
            this(data, code, detail, new String[0], null);
        }
        Outcome(String[] data, String code, String detail, String[] hops) {
            this(data, code, detail, hops, null);
        }
        Outcome(String[] data, String code, String detail, String[] hops, Checker.Result routeWarning) {
            this.routeWarning = routeWarning;
            this.data = data;
            this.code = code;
            this.detail = detail;
            this.hops = hops;
        }
    }
    private static String localized(boolean hi, String english, String hindi) {
        return hi ? hindi : english;
    }
    private static Outcome policyOutcome(PolicyFailure e, boolean hi) {
        String detail;
        switch (e.code) {
            case "UNSUPPORTED_SCHEME":
                detail = localized(hi, "Only HTTP and HTTPS URLs can be checked.", "केवल HTTP और HTTPS URL जाँचे जा सकते हैं।"); break;
            case "UNSUPPORTED_PORT":
                detail = localized(hi, "Only HTTP port 80 and HTTPS port 443 can be checked.", "केवल HTTP पोर्ट 80 और HTTPS पोर्ट 443 की जाँच संभव है।"); break;
            case "RESTRICTED_ADDRESS":
                detail = localized(hi, "The host resolves to a local or restricted address.", "होस्ट का पता स्थानीय या प्रतिबंधित है।"); break;
            default:
                detail = localized(hi, "The URL is invalid or exceeds the URL length limit.", "URL अमान्य है या लंबाई की सीमा से बड़ा है।"); break;
        }
        return new Outcome(null, e.code, detail);
    }
    /** Inspect a public page and provide a localized explanation when it cannot be read. */
    public static Outcome inspect(String link, boolean hindi) {
        java.util.List<String> hops = new java.util.ArrayList<>();
        RouteEvidence evidence = new RouteEvidence(hindi);
        Outcome outcome = inspectInternal(link, hindi, hops, evidence);
        if (!outcome.code.equals("OK") && !hops.isEmpty() && hops.get(hops.size() - 1).equals("FETCH_FAILURE"))
            hops.set(hops.size() - 1, outcome.code);
        return new Outcome(outcome.data, outcome.code, outcome.detail, hops.toArray(new String[0]), evidence.warning);
    }
    private static Outcome inspectInternal(String link, boolean hindi, java.util.List<String> hops, RouteEvidence evidence) {
        try {
            permitted(link);
            return new Outcome(fetch(link, hops, evidence), "OK", localized(hindi, "Public HTML retrieved.", "सार्वजनिक HTML प्राप्त हुआ।"));
        } catch (PolicyFailure e) {
            return policyOutcome(e, hindi);
        } catch (Exception e) {
            evidence.certificate(e);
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
            if (outcome.routeWarning != null) return outcome.routeWarning;
            String[] content = outcome.data;
            if (content == null) return result("UNKNOWN", hindi, "Page check unavailable", "पेज की जाँच उपलब्ध नहीं",
                outcome.detail, outcome.detail);
            return analyze(new URI(content[0]).getHost(), content[1], hindi);
        } catch (Exception ignored) {
            return result("UNKNOWN", hindi, "Page check unavailable", "पेज की जाँच उपलब्ध नहीं",
                "The page could not be inspected.",
                "पेज की जाँच नहीं हो सकी।");
        }
    }
}
