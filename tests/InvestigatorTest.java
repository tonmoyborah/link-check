package in.linkcheck.app;

import org.json.JSONObject;

public final class InvestigatorTest {
    private static int count;
    private static void check(String url, String json, String level, boolean hindi) {
        Checker.Result result = Investigator.assess(url, url, json, hindi);
        if (!level.equals(result.level)) throw new AssertionError(result.level + " expected " + level);
        count++;
    }
    private static void wall(String from, String to, String json, String title) {
        Checker.Result result = Investigator.assess(from, to, json, false);
        if (!"INCOMPLETE".equals(result.level) || !title.equals(result.title))
            throw new AssertionError(result.level + " / " + result.title);
        Checker.Result hindi = Investigator.assess(from, to, json, true);
        if (!"INCOMPLETE".equals(hindi.level) || hindi.title.equals(title))
            throw new AssertionError("Missing Hindi wall explanation");
        count += 2;
    }
    public static void main(String[] args) {
        check("https://portal.example/login", "{\"title\":\"Sign in\",\"redirects\":[{\"href\":\"https://sbi.bank.in.evil.example/login\",\"kind\":\"refresh\"}]}", "SUSPICIOUS", false);
        check("https://portal.example/login", "{\"title\":\"Sign in\",\"redirects\":[{\"href\":\"https://portal.example/app.apk\",\"kind\":\"script\"}]}", "STOP", true);
        check("https://portal.example/login", "{\"title\":\"Sign in\",\"redirects\":[{\"href\":\"https://accounts.example/login\",\"kind\":\"script\"}]}", "INCOMPLETE", false);
        String companyUrl = "https://www.linkedin.com/company/linkedin/";
        JSONObject company = new JSONObject();
        company.put("title", "LinkedIn | LinkedIn");
        company.put("headings", new org.json.JSONArray().put("About us").put("Sign in to your account"));
        String publicText = "34,971,839 followers. About us. " +
            new String(new char[1100]).replace('\0', 'x');
        company.put("text", publicText);
        JSONObject login = new JSONObject().put("action", "https://www.linkedin.com/uas/login-submit")
            .put("fields", new org.json.JSONArray().put(new JSONObject().put("type", "password")));
        company.put("forms", new org.json.JSONArray().put(login));
        check(companyUrl, company.toString(), "REVIEWED", false);
        check("https://www.linkedin.com/in/linkedin/", company.toString(), "INCOMPLETE", false);
        company.put("text", "About us. " + new String(new char[1100]).replace('\0', 'x'));
        check(companyUrl, company.toString(), "INCOMPLETE", false);
        company.put("text", publicText);
        login.put("action", "https://www.linkedin.com/other-submit");
        check(companyUrl, company.toString(), "INCOMPLETE", false);
        login.put("action", "https://other.example/uas/login-submit");
        check(companyUrl, company.toString(), "SUSPICIOUS", false);
        login.put("action", "https://www.linkedin.com/uas/login-submit");
        login.put("submits", new org.json.JSONArray().put(new JSONObject().put("formaction", "/other-submit")));
        check(companyUrl, company.toString(), "INCOMPLETE", false);
        login.remove("submits");
        company.put("dynamicShell", true);
        check(companyUrl, company.toString(), "INCOMPLETE", false);
        company.remove("dynamicShell");
        company.put("text", publicText + ". Send your OTP to our agent.");
        check(companyUrl, company.toString(), "STOP", false);
        company.put("text", publicText);
        wall(companyUrl, "https://www.linkedin.com/authwall", company.toString(), "LinkedIn sign-in wall");
        String wrapper = "https://www.linkedin.com/redir/redirect?url=https%3A%2F%2Fcareers%2Elinkedin%2Ecom&urlhash=smMo&trk=about_website";
        redirect(wrapper, "https://careers.linkedin.com", "REVIEWED");
        redirect(wrapper + "&url=https%3A%2F%2Fcareers.linkedin.com", "https://careers.linkedin.com", "SUSPICIOUS");
        redirect(wrapper + "&%75rl=https%3A%2F%2Fcareers.linkedin.com", "https://careers.linkedin.com", "SUSPICIOUS");
        redirect(wrapper.replace("www.linkedin.com", "www.linkedin.com.evil.example"), "https://careers.linkedin.com", "SUSPICIOUS");
        redirect(wrapper.replace("careers%2Elinkedin%2Ecom", "evil.example"), "https://careers.linkedin.com", "SUSPICIOUS");
        redirect(wrapper.replace("careers%2Elinkedin%2Ecom", "user%40careers.linkedin.com"), "https://careers.linkedin.com", "SUSPICIOUS");
        redirect(wrapper.replace("https%3A", "http%3A"), "https://careers.linkedin.com", "SUSPICIOUS");
        redirect(wrapper.replace("/redir/redirect?", "/redir/other?"), "https://careers.linkedin.com", "SUSPICIOUS");
        redirect(wrapper, "https://careers.linkedin.com/other", "SUSPICIOUS");
        wall("https://www.linkedin.com/in/example", "https://www.linkedin.com/authwall?trk=public",
            "{\"title\":\"Sign Up | LinkedIn\",\"text\":\"Agree & Join LinkedIn. Continue to join or sign in. Browse our professional network and connect with colleagues around the world.\"}", "LinkedIn sign-in wall");
        wall("https://www.linkedin.com/in/example", "https://www.linkedin.com/in/example",
            "{\"title\":\"Sign Up | LinkedIn\",\"text\":\"Agree & Join LinkedIn. Continue to join or sign in. Browse professional profiles and connect with colleagues.\"}", "LinkedIn sign-in wall");
        wall("https://example.org/private", "https://accounts.example.org/login?next=private",
            "{\"text\":\"Welcome to the member portal. Please use your existing account to access all of your saved preferences and activity.\"}", "Sign-in page reached");
        wall("https://www.amazon.in/dp/example", "https://www.amazon.in/errors/validateCaptcha",
            "{\"title\":\"Amazon.in\",\"text\":\"Sorry, we just need to make sure you're not a robot. Enter the characters you see below. Continue to browse our store and discover more products.\"}", "Amazon robot check");
        wall("https://example.org/missing", "https://example.org/missing",
            "{\"title\":\"Example\",\"headings\":[\"404 Not Found\"],\"dynamicShell\":true,\"text\":\"The page you requested is unavailable. Browse our directory to find more information and resources from our team.\"}", "Page unavailable");
        check("https://example.org/", "{\"title\":\"Understanding 404 errors\",\"text\":\"This article explains how a 404 not found response works and how website operators can improve their pages for visitors.\"}", "REVIEWED", false);
        check("https://www.amazon.in/", "{\"title\":\"Shopping guide\",\"text\":\"This guide discusses how sites use robot checks and why customers might see these checks while browsing online stores.\"}", "REVIEWED", false);
        check("https://www.linkedin.com/authwall", "{\"text\":\"Send your OTP to our agent.\"}", "STOP", false);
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
    private static void redirect(String target, String label, String level) {
        JSONObject link = new JSONObject();
        link.put("href", target);
        link.put("label", label);
        JSONObject evidence = new JSONObject();
        evidence.put("links", new org.json.JSONArray().put(link));
        evidence.put("text", "The public company directory provides details about careers and professional opportunities for interested visitors.");
        check("https://example.org/", evidence.toString(), level, false);
    }
}
