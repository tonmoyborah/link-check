package in.linkcheck.app;

import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Locale;

/** Local SHA-256 index of reported phishing domains. No submitted URLs leave the device. */
public final class Reputation {
    private static final String FEED = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt";
    private static final int MAX_RECORDS = 750000;
    private static final long MAX_AGE = 7L * 24 * 60 * 60 * 1000;
    private static byte[] cachedIndex;
    private static String cachedKey;
    private Reputation() {}

    private static byte[] digest(String host) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(host.getBytes(StandardCharsets.US_ASCII));
    }
    private static byte[] readIndex(InputStream input) throws IOException {
        if (input == null) throw new IOException("Missing index");
        try (InputStream in = input; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) {
                if (out.size() + n > 12 + MAX_RECORDS * 32) throw new IOException("Index too large");
                out.write(buf, 0, n);
            }
            byte[] data = out.toByteArray();
            if (data.length < 44 || (data.length - 12) % 32 != 0 ||
                    data[0] != 'P' || data[1] != 'H' || data[2] != '0' || data[3] != '1')
                throw new IOException("Invalid index");
            return data;
        }
    }
    private static int compare(byte[] data, int offset, byte[] hash) {
        for (int i = 0; i < 32; i++) {
            int diff = (data[offset + i] & 255) - (hash[i] & 255);
            if (diff != 0) return diff;
        }
        return 0;
    }
    private static boolean contains(byte[] data, String host) throws Exception {
        byte[] hash = digest(host);
        int lo = 0, hi = (data.length - 12) / 32 - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            int cmp = compare(data, 12 + mid * 32, hash);
            if (cmp == 0) return true;
            if (cmp < 0) lo = mid + 1; else hi = mid - 1;
        }
        return false;
    }
    /** Takes ownership of bundled stream. Cache argument is the index file, or null. */
    public static synchronized String check(File cache, InputStream bundled, String host) {
        try {
            if (host == null || !host.matches("[A-Za-z0-9.-]{1,253}")) {
                if (bundled != null) bundled.close();
                return "UNAVAILABLE";
            }
            String key = cache != null && cache.isFile()
                ? cache.getAbsolutePath() + ":" + cache.lastModified() + ":" + cache.length() : "bundled";
            if (cachedIndex == null || !key.equals(cachedKey)) {
                byte[] index;
                if (!"bundled".equals(key)) {
                    try { index = readIndex(new FileInputStream(cache)); }
                    catch (IOException badCache) { index = readIndex(bundled); }
                    if (bundled != null) bundled.close();
                } else index = readIndex(bundled);
                cachedIndex = index;
                cachedKey = key;
            } else if (bundled != null) bundled.close();
            long timestamp = ByteBuffer.wrap(cachedIndex, 4, 8).getLong() * 1000L;
            long age = System.currentTimeMillis() - timestamp;
            boolean stale = age < 0 || age > MAX_AGE;
            boolean hit = contains(cachedIndex, host.toLowerCase(Locale.ROOT));
            return hit ? (stale ? "STALE_HIT" : "HIT") : (stale ? "STALE" : "CLEAR");
        } catch (Exception e) { return "UNAVAILABLE"; }
    }

    /** Refreshes the public feed using a fixed URL. Call off the UI thread. */
    public static boolean update(File cache) {
        if (cache == null) return false;
        HttpURLConnection connection = null;
        File temporary = null;
        try {
            connection = (HttpURLConnection) new URL(FEED).openConnection();
            connection.setConnectTimeout(12000);
            connection.setReadTimeout(20000);
            connection.setInstanceFollowRedirects(false);
            if (connection.getResponseCode() != 200) return false;
            ArrayList<byte[]> hashes = new ArrayList<byte[]>();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                    new LimitedInputStream(connection.getInputStream(), 40 * 1024 * 1024),
                    StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String host = line.trim().toLowerCase(Locale.ROOT);
                    if (host.length() <= 253 && host.indexOf('.') > 0 &&
                            host.matches("[a-z0-9.-]+")) {
                        if (hashes.size() >= MAX_RECORDS) return false;
                        hashes.add(digest(host));
                    }
                }
            }
            if (hashes.size() < 1000) return false;
            Collections.sort(hashes, (a, b) -> compare(a, 0, b));
            File parent = cache.getAbsoluteFile().getParentFile();
            if (parent == null || (!parent.exists() && !parent.mkdirs())) return false;
            temporary = File.createTempFile("reputation-", ".tmp", parent);
            try (DataOutputStream out = new DataOutputStream(new BufferedOutputStream(new FileOutputStream(temporary)))) {
                out.writeBytes("PH01");
                out.writeLong(System.currentTimeMillis() / 1000);
                byte[] last = null;
                for (byte[] hash : hashes) {
                    if (last == null || !Arrays.equals(last, hash)) out.write(hash);
                    last = hash;
                }
            }
            java.nio.file.Files.move(temporary.toPath(), cache.toPath(),
                java.nio.file.StandardCopyOption.ATOMIC_MOVE, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            return true;
        } catch (Exception e) { return false; }
        finally {
            if (connection != null) connection.disconnect();
            if (temporary != null && temporary.exists()) temporary.delete();
        }
    }
    private static final class LimitedInputStream extends FilterInputStream {
        private long remaining;
        LimitedInputStream(InputStream in, long limit) { super(in); remaining = limit; }
        @Override public int read() throws IOException {
            if (remaining <= 0) throw new IOException("Feed too large");
            int value = super.read();
            if (value >= 0) remaining--;
            return value;
        }
        @Override public int read(byte[] b, int off, int len) throws IOException {
            if (remaining <= 0) throw new IOException("Feed too large");
            int n = in.read(b, off, (int)Math.min(len, remaining));
            if (n > 0) remaining -= n;
            return n;
        }
    }
}
