package in.linkcheck.app;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

public final class LiveChecksTest {
    private static int count;

    private static void check(boolean condition, String description) {
        count++;
        if (!condition) throw new AssertionError(description);
    }

    private static void level(String link, String expected) {
        check(Checker.quick(link, false).level.equals(expected), "Unexpected level for " + link);
    }

    private static byte[] fixture(long timestamp) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeBytes("PH01");
        out.writeLong(timestamp);
        out.write(MessageDigest.getInstance("SHA-256").digest("blocked.example".getBytes(StandardCharsets.US_ASCII)));
        return bytes.toByteArray();
    }

    public static void main(String[] args) throws Exception {
        level("https://x.com/", "MATCH");
        level("https://x.com/user/status/123", "MATCH");
        check(Checker.quick("https://x.com/user/status/123", false).reason.contains("unverified"), "Post must remain unverified");
        level("https://x.com.attacker.example/user", "SUSPICIOUS");
        level("https://x.com@attacker.example/", "STOP");
        level("https://t.co/abc", "UNKNOWN");
        level("https://tajhotels.com.attacker.example/", "SUSPICIOUS");
        level("https://echallan.parivahan.gov.in/", "MATCH");
        level("https://echallan.parivahan.gov.in.attacker.example/", "SUSPICIOUS");
        check(!Checker.quick("https://x.com/user/status/123", true).title.isEmpty(), "Hindi result");
        check(Checker.quick("https://x.com/", true).title.matches(".*[\\u0900-\\u097f].*"), "Hindi text");
        check(Checker.platform("x.com").equals("X"), "X platform");
        check(Checker.platform("x.com.attacker.example").isEmpty(), "Fake platform");
        check(DomainHistory.endpoint("x.com").endsWith("/x.com"), "RDAP domain");
        check(DomainHistory.endpoint("sub.example.com").endsWith("/example.com"), "RDAP root");
        check(DomainHistory.endpoint("example.co.in").isEmpty(), "Unsupported suffix");
        check(DomainHistory.endpoint("x.com@evil.example").isEmpty(), "Invalid host");
        check(DomainHistory.describe("{\"eventAction\":\"registration\",\"eventDate\":\"2020-01-01T00:00:00Z\"}", false).contains("registration"), "Registration date");
        check(DomainHistory.describe("{\"eventAction\":\"last changed\",\"eventDate\":\"2020-01-01T00:00:00Z\"}", false).isEmpty(), "Changed date ignored");
        long now = System.currentTimeMillis() / 1000;
        File fresh = File.createTempFile("fresh-index", ".bin");
        File stale = File.createTempFile("stale-index", ".bin");
        try {
            java.nio.file.Files.write(fresh.toPath(), fixture(now));
            java.nio.file.Files.write(stale.toPath(), fixture(now - 900000));
            check(Reputation.check(fresh, null, "blocked.example").equals("HIT"), "Fixture hit");
            check(Reputation.check(fresh, null, "clean.example").equals("CLEAR"), "Fixture miss");
            check(Reputation.check(stale, null, "blocked.example").equals("STALE_HIT"), "Stale hit");
            check(Reputation.check(stale, null, "clean.example").equals("STALE"), "Stale miss");
        } finally {
            fresh.delete();
            stale.delete();
        }
        for (String host : Arrays.asList("x.com", "t.co", "youtube.com")) {
            check(Reputation.check(null, new FileInputStream(args[0]), host).equals("CLEAR") ||
                  Reputation.check(null, new FileInputStream(args[0]), host).equals("STALE"), "Bundled index");
        }
        // Check production platform hosts against the shipped index without printing any feed entries.
        for (String host : Arrays.asList("x.com", "twitter.com", "t.co", "instagram.com", "facebook.com",
                "youtube.com", "youtu.be", "linkedin.com", "reddit.com", "whatsapp.com", "google.com",
                "amazon.in", "flipkart.com", "sbi.bank.in", "hdfc.bank.in", "icici.bank.in")) {
            String result = Reputation.check(null, new FileInputStream(args[0]), host);
            check(result.equals("CLEAR") || result.equals("STALE"), "Unexpected feed match for " + host);
        }
        System.out.println("Live checks: " + count + " passed");
    }
}
