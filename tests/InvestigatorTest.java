package in.linkcheck.app;

import org.json.JSONObject;

public final class InvestigatorTest {
    private static int count;
    private static void check(String url, String json, String level, boolean hindi) {
        Checker.Result result = Investigator.assess(url, url, json, hindi);
        if (!level.equals(result.level)) throw new AssertionError(result.level + " expected " + level);
        count++;
    }
    public static void main(String[] args) {
        check("https://example.org/", "{}", "INCOMPLETE", false);
        check("https://x.com/user/status/123", "{\"text\":\"A long post with enough visible content to pass the basic length threshold for review purposes.\"}", "INCOMPLETE", false);
        check("https://fake.example/", "{\"title\":\"Taj Hotels official booking\",\"text\":\"Pay deposit now\"}", "SUSPICIOUS", false);
        check("https://example.org/", "{\"forms\":[{\"action\":\"https://other.example/submit\",\"fields\":[{\"type\":\"password\"}]}]}", "SUSPICIOUS", true);
        check("https://example.org/", "{\"links\":[{\"label\":\"https://bank.example\",\"href\":\"https://other.example/\"}]}", "SUSPICIOUS", false);
        check("https://www.tajhotels.com/", "{\"title\":\"Taj Hotels official booking\",\"text\":\"Pay deposit now\"}", "INCOMPLETE", false);
        check("https://example.org/", "bad JSON", "INCOMPLETE", true);
        check("https://example.org/", "{\"text\":\"Our shipping policy explains delivery times and shipping costs for all customers.\",\"forms\":[{\"action\":\"https://other.example/\",\"fields\":[{\"name\":\"shipping\"}]}]}", "REVIEWED", false);
        check("https://example.org/", "{\"title\":\"Travel news\",\"text\":\"Taj Hotels is warning customers: never pay deposit through unknown websites. Read our travel news and safety guide.\"}", "REVIEWED", false);
        check("https://example.org/", "{\"title\":\"Taj Hotels official booking\",\"text\":\"Never pay deposit to unknown people.\",\"logos\":[\"Taj Hotels\"]}", "INCOMPLETE", false);
        check("https://example.org/", "{\"title\":\"Please receive a refund\",\"text\":\"Receive a refund. Enter your UPI PIN.\"}", "STOP", false);
        check("https://example.org/", "{\"text\":\"Never share your OTP. This is a security guide for all customers using banking services online.\"}", "REVIEWED", false);
        check("https://example.org/", "{\"text\":\"Send your OTP to our agent.\"}", "STOP", false);
        check("https://example.org/", "{\"text\":\"Enable JavaScript to continue\"}", "INCOMPLETE", false);
        check("https://example.org/", "{\"title\":\"Account access\",\"headings\":[\"Sign in to your account\"],\"text\":\"Sign in to your account to continue to the member dashboard and view your saved preferences and activity.\"}", "INCOMPLETE", false);
        check("https://example.org/", "{\"title\":\"Community news\",\"text\":\"A new article describes how users sign in to their accounts and manage their preferences. The full report covers changes to the service this year.\"}", "REVIEWED", false);
        check("https://example.org/", "{\"text\":\"The public directory lists community resources and service information for everyone interested in learning more about this project.\",\"links\":[{\"label\":\"https://example.org/\",\"href\":\"https://www.example.org/\"}]}", "REVIEWED", false);
        check("https://payment.example/", "{\"title\":\"Urgent payment\",\"text\":\"Pay your deposit Send payment via WhatsApp now. WhatsApp payment\",\"links\":[{\"href\":\"https://wa.me/919999999999\",\"label\":\"WhatsApp payment\"}]}", "SUSPICIOUS", false);
        check("https://rooms.example/", "{\"title\":\"Hotel booking\",\"text\":\"Pay your token to confirm the room.\",\"links\":[{\"href\":\"whatsapp://send?phone=919999999999\"}]}", "SUSPICIOUS", false);
        check("https://rooms.example/", "{\"text\":\"Pay your deposit to confirm the room booking.\",\"links\":[{\"href\":\"upi://pay?pa=example\"}]}", "SUSPICIOUS", false);
        check("https://rooms.example/", "{\"text\":\"Our hotel booking service offers room details and directions. Contact us on WhatsApp for questions.\",\"links\":[{\"href\":\"https://wa.me/919999999999\"}]}", "REVIEWED", false);
        check("https://example.org/", "{\"text\":\"रिफंड पाने के लिए भुगतान करें।\"}", "STOP", true);
        check("https://example.org/", "{\"text\":\"ओटीपी भेजें।\"}", "STOP", true);
        check("https://example.org/", "{\"text\":\"ओटीपी भेजें नहीं। अपने बैंक की सुरक्षा सलाह देखें और किसी के साथ जानकारी साझा न करें।\"}", "REVIEWED", true);
        check("https://rooms.example/", "{\"title\":\"OYO Rooms official booking\",\"text\":\"Advance bhejo to confirm your room.\"}", "SUSPICIOUS", false);
        check("https://rooms.example/", "{\"title\":\"ताज होटल आधिकारिक बुकिंग\",\"text\":\"एडवांस भेजें।\"}", "SUSPICIOUS", true);
        check("https://rooms.example/", "{\"text\":\"Hotel booking ke liye token bhejo. Pay by UPI.\"}", "SUSPICIOUS", false);
        check("https://rooms.example/", "{\"text\":\"होटल बुकिंग के लिए टोकन भेजें। व्हाट्सएप पर संपर्क करें।\"}", "SUSPICIOUS", true);
        check("https://example.org/", "{\"text\":\"OTP bhejo to verify your account.\"}", "STOP", false);
        check("https://example.org/", "{\"text\":\"Never share your UPI PIN to receive money. Read this guide for safe banking practices and information.\"}", "REVIEWED", false);
        check("https://example.org/", "{\"text\":\"OTP bhejo nahi. Read this guide for safe banking practices and information on protecting your account.\"}", "REVIEWED", false);
        check("https://example.org/", "{\"forms\":[{\"action\":\"/login\",\"fields\":[{\"name\":\"otp_code\"}],\"submits\":[{\"formaction\":\"https://other.example/submit\"}]}]}", "SUSPICIOUS", false);
        check("https://example.org/", "{\"text\":\"Our customer support form helps resolve shipping questions and delivery issues for all customers.\",\"forms\":[{\"action\":\"https://other.example/\",\"fields\":[{\"name\":\"email\"}],\"submits\":[{\"formaction\":\"/submit\"}]}]}", "REVIEWED", false);
        check("https://example.org/", "{\"forms\":[{\"action\":\"https://other.example/\",\"fields\":[{\"label\":\"UPI PIN\"}],\"submits\":[{\"formaction\":\"/submit\"}]}]}", "INCOMPLETE", false);
        check("https://example.org/", "{\"forms\":[{\"action\":\"/submit\",\"fields\":[{\"label\":\"Card number\"}],\"submits\":[{\"formaction\":\"https://other.example/submit\"}]}]}", "SUSPICIOUS", false);
        check("https://example.org/", "{\"dynamicShell\":true,\"text\":\"Our public travel information page contains general advice about hotels and transportation in several cities.\"}", "INCOMPLETE", false);
        check("https://example.org/", "{\"dynamicShell\":true,\"text\":\"Send your OTP to our agent.\"}", "STOP", false);
        System.out.println(count + " investigator checks passed");
    }
}
