package in.linkcheck.app;

import org.json.JSONArray;
import org.json.JSONObject;
import java.net.URI;
import java.util.Locale;

/** Evaluates observed page evidence. Page strings are data, never instructions. */
public final class Investigator {
    private Investigator() {}
    private static String host(String url) {
        try {
            String h = new URI(url).getHost();
            return h == null ? "" : h.toLowerCase(Locale.ROOT);
        } catch (Exception ignored) { return ""; }
    }
    private static String lower(String s) { return s == null ? "" : s.toLowerCase(Locale.ROOT); }
    private static boolean has(String s, String... terms) {
        for (String term : terms) if (s.contains(term)) return true;
        return false;
    }
    private static boolean word(String s, String pattern) {
        return java.util.regex.Pattern.compile("(?iu)\\b(?:" + pattern + ")\\b").matcher(s).find();
    }
    private static boolean instruction(String s, String pattern) {
        for (String sentence : s.split("[.!?।\\n]+")) {
            if (word(sentence, "never|don.t|do not|avoid|warning|beware|scam|fraud") ||
                has(sentence, "नहीं", "मत ", "सावधान")) continue;
            if (word(sentence, pattern)) return true;
        }
        return false;
    }
    private static boolean hindiInstruction(String s, String... phrases) {
        for (String sentence : s.split("[.!?।\\n]+")) {
            if (has(sentence, "नहीं", " न करें", "मत ", "सावधान", "चेतावनी", "avoid", "never", "don't", "do not")
                || word(sentence, "nahi|nahin|mat")) continue;
            if (has(sentence, phrases)) return true;
        }
        return false;
    }
    private static String actionHost(String base, String action) {
        try {
            return host(new URI(base).resolve(action).toString());
        } catch (Exception ignored) { return ""; }
    }
    private static boolean linkedinLoginSubmit(String base, String action, String pageHost) {
        try {
            URI resolved = new URI(base).resolve(action);
            String destination = lower(resolved.getHost());
            return "https".equalsIgnoreCase(resolved.getScheme()) && resolved.getRawUserInfo() == null
                && resolved.getPort() == -1 && sameHost(destination, pageHost)
                && (destination.equals("www.linkedin.com") || destination.equals("linkedin.com"))
                && "/uas/login-submit".equals(resolved.getRawPath());
        } catch (Exception ignored) { return false; }
    }
    private static boolean sameHost(String a, String b) {
        if (a.startsWith("www.")) a = a.substring(4);
        if (b.startsWith("www.")) b = b.substring(4);
        return a.equals(b);
    }
    private static boolean linkedinRedirectMatches(String target, String label) {
        try {
            URI wrapper = new URI(target);
            if (!"https".equalsIgnoreCase(wrapper.getScheme()) || !"www.linkedin.com".equalsIgnoreCase(wrapper.getHost())
                    || wrapper.getRawUserInfo() != null || wrapper.getPort() != -1
                    || !"/redir/redirect".equals(wrapper.getRawPath()) || wrapper.getRawFragment() != null
                    || wrapper.getRawQuery() == null || wrapper.getRawQuery().contains(";")) return false;
            String destination = null;
            for (String pair : wrapper.getRawQuery().split("&", -1)) {
                String[] parts = pair.split("=", 2);
                String key = java.net.URLDecoder.decode(parts[0], "UTF-8");
                if ("url".equalsIgnoreCase(key)) {
                    if (!"url".equals(key) || destination != null || parts.length != 2) return false;
                    destination = java.net.URLDecoder.decode(parts[1], "UTF-8");
                }
            }
            if (destination == null) return false;
            URI actual = new URI(destination);
            URI shown = new URI(label);
            if (!secureLinkedinDestination(actual) || !secureLinkedinDestination(shown)) return false;
            String actualPath = actual.getRawPath();
            String shownPath = shown.getRawPath();
            if (actualPath == null || actualPath.isEmpty()) actualPath = "/";
            if (shownPath == null || shownPath.isEmpty()) shownPath = "/";
            return actual.getHost().equalsIgnoreCase(shown.getHost()) && actualPath.equals(shownPath)
                && java.util.Objects.equals(actual.getRawQuery(), shown.getRawQuery())
                && java.util.Objects.equals(actual.getRawFragment(), shown.getRawFragment());
        } catch (Exception ignored) { return false; }
    }
    private static boolean linkedinRedirect(String target) {
        try {
            URI uri = new URI(target);
            return "www.linkedin.com".equalsIgnoreCase(uri.getHost()) && "/redir/redirect".equals(uri.getRawPath());
        } catch (Exception ignored) { return false; }
    }
    private static boolean secureLinkedinDestination(URI uri) {
        return "https".equalsIgnoreCase(uri.getScheme()) && uri.getRawUserInfo() == null
            && uri.getPort() == -1 && uri.getHost() != null && under(lower(uri.getHost()), "linkedin.com");
    }
    private static boolean under(String host, String domain) {
        return host.equals(domain) || host.endsWith("." + domain);
    }
    private static String path(String url) {
        try {
            String p = new URI(url).getPath();
            return p == null ? "" : lower(p);
        } catch (Exception ignored) { return ""; }
    }
    private static boolean loginPath(String p) {
        return p.matches(".*/(?:login|log-in|signin|sign-in|sign_in|servicelogin|authenticate|authentication)(?:\\.html|\\.aspx)?(?:/.*)?$");
    }
    private static boolean errorHeading(String s) {
        String v = s.trim();
        return v.matches("(?:error\\s*)?(?:404|410|500|502|503)(?:\\s*[-:|–—]?\\s*(?:not found|gone|internal server error|bad gateway|service unavailable))?(?:\\s*[-|–—:].*)?")
            || v.matches("(?:page not found|page cannot be found|page could not be found|this page (?:doesn.t|does not) exist|this (?:page|content) (?:isn.t|is not) available(?: right now)?|not found|internal server error|service unavailable|bad gateway|something went wrong|sorry,? we (?:couldn.t|could not|can.t|cannot) find (?:that|this|the) page)(?:\\s*[-|–—:].*)?[.!]?");
    }
    private static Checker.Result result(String level, boolean hi, String enTitle, String hiTitle,
            String enReason, String hiReason, String enAdvice, String hiAdvice) {
        return new Checker.Result(level, hi ? hiTitle : enTitle, hi ? hiReason : enReason,
                hi ? hiAdvice : enAdvice, "", "");
    }
    private static Checker.Result incomplete(boolean hi) {
        return result("INCOMPLETE", hi, "Page review incomplete", "पेज की जाँच अधूरी है",
            "The page did not expose enough readable content for a reliable review.",
            "विश्वसनीय जाँच के लिए पेज पर पर्याप्त पढ़ने योग्य जानकारी नहीं मिली।",
            "Confirm the request through the organisation's official app or contact.",
            "संस्था के आधिकारिक ऐप या संपर्क से अनुरोध की पुष्टि करें।");
    }
    public static Checker.Result assess(String originalUrl, String finalUrl, String evidenceJson, boolean hi) {
        try {
            if (evidenceJson == null || evidenceJson.length() > 500000) return incomplete(hi);
            JSONObject e = new JSONObject(evidenceJson);
            String h = host(finalUrl);
            if (h.isEmpty()) return incomplete(hi);
            String title = lower(e.optString("title", ""));
            String text = lower(e.optString("text", ""));
            String content = title + " " + text;
            JSONArray links = e.optJSONArray("links");
            JSONArray forms = e.optJSONArray("forms");
            boolean credentials = false, payment = false, external = false, deceptive = false, whatsapp = false;
            boolean allSensitiveFormsAreLinkedinLogin = true;
            boolean apk = false, upi = false;
            StringBuilder headings = new StringBuilder(title);
            JSONArray headingList = e.optJSONArray("headings");
            if (headingList != null) for (int i = 0; i < headingList.length(); i++)
                headings.append(" ").append(lower(headingList.optString(i)));
            String heading = headings.toString();
            JSONArray logos = e.optJSONArray("logos");
            StringBuilder logoText = new StringBuilder();
            if (logos != null) for (int i = 0; i < logos.length(); i++)
                logoText.append(" ").append(lower(logos.optString(i)));
            String originalHost = host(originalUrl);
            if (forms != null) for (int i = 0; i < forms.length(); i++) {
                JSONObject form = forms.optJSONObject(i);
                if (form == null) continue;
                String actionHost = actionHost(finalUrl, form.optString("action", ""));
                String fields = lower(form.optString("fields", ""));
                JSONArray fieldList = form.optJSONArray("fields");
                if (fieldList != null) {
                    StringBuilder names = new StringBuilder();
                    for (int j = 0; j < fieldList.length(); j++) {
                        JSONObject field = fieldList.optJSONObject(j);
                        if (field != null) names.append(" ").append(field.optString("type"))
                            .append(" ").append(field.optString("name"))
                            .append(" ").append(field.optString("autocomplete"))
                            .append(" ").append(field.optString("label"))
                            .append(" ").append(field.optString("placeholder"))
                            .append(" ").append(field.optString("id"));
                    }
                    fields = lower(names.toString());
                }
                fields = fields.replace('_', ' ');
                boolean sensitive = word(fields, "password|one-time-code|otp|cvv|cvc|pin|current-password|new-password|passcode|mpin|upi[-_ ]?pin|card[-_ ]?number|bank[-_ ]?pin")
                    || has(fields, "cc-csc", "cc-number", "पासवर्ड", "ओटीपी", "यूपीआई पिन", "कार्ड नंबर");
                credentials |= sensitive;
                payment |= word(fields, "card|payment|upi") || has(fields, "cc-number");
                JSONArray submits = form.optJSONArray("submits");
                boolean activeSubmit = false;
                if (submits != null) for (int j = 0; j < submits.length(); j++) {
                    JSONObject submit = submits.optJSONObject(j);
                    if (submit == null || submit.optBoolean("disabled", false)) continue;
                    activeSubmit = true;
                    String submitAction = submit.optString("formaction", "");
                    if (sensitive && !linkedinLoginSubmit(finalUrl, submitAction.isEmpty() ? form.optString("action", "") : submitAction, h))
                        allSensitiveFormsAreLinkedinLogin = false;
                    String destination = actionHost(finalUrl, submit.optString("formaction", ""));
                    if (submit.optString("formaction", "").isEmpty()) destination = actionHost;
                    external |= sensitive && !destination.isEmpty() && !sameHost(destination, h)
                        && !destination.endsWith("." + h);
                }
                if (sensitive && !activeSubmit && !linkedinLoginSubmit(finalUrl, form.optString("action", ""), h))
                    allSensitiveFormsAreLinkedinLogin = false;
                if (!activeSubmit) external |= sensitive && !actionHost.isEmpty() && !sameHost(actionHost, h)
                    && !actionHost.endsWith("." + h);
            }
            if (links != null) for (int i = 0; i < links.length(); i++) {
                JSONObject link = links.optJSONObject(i);
                if (link == null) continue;
                String target = link.optString("href", "");
                String dest = host(target);
                String label = lower(link.optString("label", link.optString("text", "")));
                apk |= target.toLowerCase(Locale.ROOT).matches(".*\\.apk(?:[?#].*)?$");
                upi |= lower(target).startsWith("upi://pay");
                whatsapp |= under(dest, "wa.me") || under(dest, "api.whatsapp.com")
                    || lower(target).startsWith("whatsapp://send");
                if (label.startsWith("https://") || label.startsWith("http://")) {
                    String shown = host(label);
                    if (!shown.isEmpty() && !dest.isEmpty()) {
                        if (linkedinRedirect(target)) {
                            if (!linkedinRedirectMatches(target, link.optString("label", link.optString("text", "")))) deceptive = true;
                        } else if (!sameHost(shown, dest)) deceptive = true;
                    }
                }
            }
            if (credentials && external) return result("SUSPICIOUS", hi,
                "Credentials sent to another site", "लॉगिन जानकारी दूसरे साइट पर जाती है",
                "A form requesting sensitive information submits to a different host.",
                "संवेदनशील जानकारी माँगने वाला फ़ॉर्म दूसरे होस्ट पर भेजता है।",
                "Avoid entering codes or passwords. Confirm the service independently.",
                "कोड या पासवर्ड न डालें। सेवा की स्वतंत्र रूप से पुष्टि करें।");
            if (deceptive) return result("SUSPICIOUS", hi,
                "A link shows a different address", "लिंक का पता अलग है",
                "A visible web address differs from its link destination.",
                "दिखाया गया वेब पता लिंक के गंतव्य से अलग है।",
                "Check the destination before following the link.",
                "लिंक खोलने से पहले गंतव्य जाँचें।");
            String[] brands = {"taj hotels", "itc hotels", "hdfc bank", "sbi bank", "icici bank",
                "oyo rooms", "oyo hotels", "marriott hotels", "lemon tree hotels", "oberoi hotels"};
            String[] domains = {"tajhotels.com", "itchotels.com", "hdfc.bank.in", "sbi.bank.in", "icici.bank.in",
                "oyorooms.com", "oyorooms.com", "marriott.com", "lemontreehotels.com", "oberoihotels.com"};
            String[] localNames = {"ताज होटल", "आईटीसी होटल", "एचडीएफसी बैंक", "एसबीआई बैंक", "आईसीआईसीआई बैंक",
                "ओयो रूम", "ओयो होटल", "मैरियट होटल", "लेमन ट्री होटल", "ओबेरॉय होटल"};
            for (int i = 0; i < brands.length; i++) {
                boolean namedHeading = heading.contains(brands[i]) || heading.contains(localNames[i])
                    || (logoText.toString().contains(brands[i]) && title.contains(brands[i]));
                boolean officialClaim = has(heading, "official booking", "official reservation",
                    "official website", "official banking", "आधिकारिक वेबसाइट", "आधिकारिक बुकिंग")
                    || (namedHeading && has(heading, "official", "आधिकारिक", "asli website", "asli booking"));
                boolean action = instruction(content, "pay deposit|send deposit|pay via whatsapp|advance payment")
                    || hindiInstruction(content, "अग्रिम भुगतान करें", "जमा करें", "एडवांस भेजें",
                        "पैसे भेजें", "advance bhejo", "advance bheje", "advance bhej dein", "token bhejo", "pay karo")
                    || instruction(content, "pay (?:the |your |a )?(?:deposit|token|advance)|send (?:the |your |a )?(?:deposit|token|advance)");
                if (namedHeading && officialClaim && !under(h, domains[i])
                    && (action || credentials || (whatsapp && payment))) {
                    return result("SUSPICIOUS", hi,
                        "Possible business impersonation", "व्यवसाय की नकल संभव है",
                        "The page claims an official role for " + brands[i] + " on a different host and requests sensitive information or payment.",
                        "पेज अलग होस्ट पर " + brands[i] + " की आधिकारिक सेवा होने का दावा करके जानकारी या भुगतान माँगता है।",
                        "Confirm through the organisation's published website before continuing.",
                        "आगे बढ़ने से पहले संस्था की प्रकाशित वेबसाइट से पुष्टि करें।");
                }
            }
            boolean urgent = has(content, "pay immediately", "pay now to avoid", "within 10 minutes",
                "तुरंत भुगतान", "अभी भुगतान");
            boolean transfer = has(content, "send money", "transfer to", "pay via whatsapp",
                "whatsapp deposit", "व्हाट्सएप पर भुगतान");
            if (instruction(content, "send (?:us |your )?otp|share (?:your )?otp|tell (?:us |me )?(?:your )?otp|send (?:your )?cvv|share (?:your )?cvv|share (?:your )?upi pin")
                || hindiInstruction(content, "ओटीपी भेजें", "ओटीपी बताएं", "ओटीपी बताएँ", "ओटीपी शेयर करें",
                    "ओटीपी बताओ", "otp bhejo", "otp bhej do", "otp share karo", "otp batao",
                    "cvv bhejo", "upi pin batao")) return result("STOP", hi,
                "Request to share a banking code", "बैंक कोड साझा करने का अनुरोध",
                "The visible page asks someone to share a banking code.",
                "पेज बैंक कोड साझा करने को कहता है।",
                "Do not share the code. Open your bank app yourself.",
                "कोड साझा न करें। बैंक का ऐप खुद खोलें।");
            if ((instruction(content, "receive money|receive a refund|receive a payment")
                && (instruction(content, "enter (?:your )?upi pin|provide (?:your )?upi pin|pay (?:a )?fee")
                    || instruction(content, "enter (?:your )?pin")))
                || hindiInstruction(content, "पैसे पाने के लिए पिन", "रिफंड पाने के लिए भुगतान",
                    "रिफंड पाने के लिए पिन")
                || hindiInstruction(content, "पैसे पाने के लिए भुगतान", "पैसे प्राप्त करने के लिए पिन",
                    "refund ke liye upi pin", "paise receive karne ke liye pin",
                    "paise pane ke liye pin", "paise paane ke liye pin")) return result("STOP", hi,
                "Payment requested to receive money", "पैसे पाने के लिए भुगतान माँगा गया है",
                "The page asks for a UPI PIN or fee to receive money.",
                "पेज पैसे पाने के लिए UPI पिन या शुल्क माँगता है।",
                "Do not enter your PIN or pay a fee to receive money.",
                "पैसे पाने के लिए पिन न डालें और शुल्क न दें।");
            if (apk && instruction(content, "install (?:this |the )?app|download (?:this |the )?app")
                && (credentials || payment || whatsapp)) return result("SUSPICIOUS", hi,
                "App download with sensitive request", "ऐप डाउनलोड और संवेदनशील अनुरोध",
                "The page offers an APK alongside a sensitive request or WhatsApp contact.",
                "पेज पर APK के साथ संवेदनशील अनुरोध या WhatsApp संपर्क है।",
                "Avoid installing the file. Check the service through its official app.",
                "फ़ाइल इंस्टॉल न करें। सेवा के आधिकारिक ऐप से जाँचें।");
            boolean directedPayment = instruction(content,
                "send (?:the |a )?payment via whatsapp|pay (?:the |your |a )?(?:deposit|token|advance)(?: amount)?(?: to confirm| to book)|(?:send|pay) (?:a |the |your )?(?:token|deposit|advance) (?:via|on|to) whatsapp|pay via whatsapp");
            boolean booking = word(content, "booking|book|hotel|room|reservation|stay|check-in")
                || has(content, "बुकिंग", "होटल", "कमरा", "booking ke liye", "room ke liye");
            boolean depositRequest = instruction(content,
                "pay (?:the |your |a )?(?:deposit|token|advance)|send (?:the |your |a )?(?:deposit|token|advance)|make (?:an? |the |your )?(?:advance|deposit)|pay (?:an? |the |your )?(?:booking amount|advance amount|token amount)|transfer (?:the |your |a )?(?:deposit|token|advance)")
                || hindiInstruction(content, "एडवांस भेजें", "अग्रिम भुगतान करें", "टोकन भेजें",
                    "पैसे भेजें", "एडवांस जमा करें", "advance bhejo", "advance bheje",
                    "advance bhej dein", "token bhejo", "token bheje", "paise bhejo", "payment karo");
            upi |= has(content, "upi id", "upi payment", "pay by upi", "pay on upi", "यूपीआई आईडी", "यूपीआई से");
            whatsapp |= has(content, "whatsapp", "व्हाट्सएप", "व्हाट्सऐप", "व्हाट्सएप पर");
            if ((whatsapp || upi) && (directedPayment && (urgent || has(content, "payment via whatsapp", "pay via whatsapp"))
                    || booking && depositRequest)) return result("SUSPICIOUS", hi,
                "Booking payment needs confirmation", "बुकिंग भुगतान की पुष्टि ज़रूरी है",
                "The page requests a deposit or payment and offers a messaging or payment link. The recipient is unverified.",
                "पेज जमा या भुगतान माँगता है और संदेश या भुगतान का लिंक देता है। प्राप्तकर्ता की पुष्टि बाकी है।",
                "Confirm the booking and payment recipient with the business through an independently found contact.",
                "स्वतंत्र रूप से मिले संपर्क से बुकिंग और भुगतान प्राप्तकर्ता की पुष्टि करें।");
            if (whatsapp && transfer && urgent && instruction(content, "pay immediately|pay now to avoid|send money|transfer to|pay via whatsapp")) return result("SUSPICIOUS", hi,
                "Pressured payment request", "दबाव डालकर भुगतान माँगा गया है",
                "The page combines an urgent payment request with a WhatsApp contact.",
                "पेज पर तुरंत भुगतान का अनुरोध और WhatsApp संपर्क दोनों हैं।",
                "Confirm the recipient through an independently obtained official contact.",
                "स्वतंत्र रूप से प्राप्त आधिकारिक संपर्क से प्राप्तकर्ता की पुष्टि करें।");
            // Redirect declarations are static hints. Check addresses without following them.
            JSONArray redirects = e.optJSONArray("redirects");
            if (redirects != null) {
                Checker.Result warning = null;
                String destinationHost = "";
                for (int i = 0; i < Math.min(redirects.length(), 20); i++) {
                    JSONObject redirect = redirects.optJSONObject(i);
                    if (redirect == null) continue;
                    String target = redirect.optString("href", "");
                    String dest = host(target);
                    if (dest.isEmpty() || !lower(target).matches("https?://.*")) continue;
                    Checker.Result check = Checker.quick(target, hi);
                    if ("STOP".equals(check.level) || "SUSPICIOUS".equals(check.level)) {
                        if (warning == null || "STOP".equals(check.level)) {
                            warning = check;
                            destinationHost = dest;
                        }
                        if ("STOP".equals(check.level)) break;
                    }
                }
                if (warning != null) return result(warning.level, hi,
                    "Suspicious redirect destination", "संदिग्ध रीडायरेक्ट गंतव्य",
                    "The page declares a redirect to " + destinationHost + ". " + warning.reason,
                    "पेज " + destinationHost + " पर रीडायरेक्ट घोषित करता है। " + warning.reason,
                    "Avoid following the redirect. " + warning.advice,
                    "रीडायरेक्ट न खोलें। " + warning.advice);
            }
            // A wall or error can contain substantial navigation and marketing text.
            // Check it after the stronger warnings above, before any reviewed result.
            String finalPath = path(finalUrl);
            boolean aboutUs = false;
            if (headingList != null) for (int i = 0; i < headingList.length(); i++)
                aboutUs |= "about us".equals(lower(headingList.optString(i)).trim());
            boolean publicLinkedinCompany = (h.equals("www.linkedin.com") || h.equals("linkedin.com"))
                && sameHost(originalHost, h) && finalPath.matches("/company/[^/]+/?")
                && path(originalUrl).equals(finalPath)
                && title.trim().matches(".+ \\| linkedin") && aboutUs
                && java.util.regex.Pattern.compile("\\b[0-9][0-9,.]*[kmb]?\\s+followers\\b").matcher(text).find()
                && text.trim().length() > 1000 && credentials && allSensitiveFormsAreLinkedinLogin;
            if (under(h, "linkedin.com") && (finalPath.matches(".*/(?:authwall|checkpoint|uas/login|start/join)(?:/.*)?$")
                    || h.equals("auth.linkedin.com") || title.startsWith("sign up | linkedin")
                    && has(content, "agree & join", "continue to join or sign in"))) return result("INCOMPLETE", hi,
                "LinkedIn sign-in wall", "LinkedIn पर साइन इन ज़रूरी है",
                "LinkedIn showed an access wall. The requested public content could not be reviewed.",
                "LinkedIn ने पहुँच रोक दी। माँगी गई सार्वजनिक सामग्री की जाँच नहीं हो सकी।",
                "Open the link in the official LinkedIn app or confirm it with the sender.",
                "लिंक आधिकारिक LinkedIn ऐप में खोलें या भेजने वाले से पुष्टि करें।");
            if (under(h, "amazon.in") || under(h, "amazon.com") || under(h, "amazon.co.uk")) {
                if (has(content, "sorry, we just need to make sure you're not a robot",
                        "sorry, we just need to make sure you’re not a robot", "enter the characters you see below",
                        "type the characters you see in this image", "amazon captcha")
                    || title.trim().equals("robot check") || title.trim().startsWith("robot check:"))
                    return result("INCOMPLETE", hi, "Amazon robot check", "Amazon की रोबोट जाँच",
                        "Amazon returned a robot check. The requested item content was unavailable.",
                        "Amazon ने रोबोट जाँच दिखाई। माँगी गई वस्तु की जानकारी उपलब्ध नहीं थी।",
                        "Check the item in the official Amazon app or website.",
                        "वस्तु को आधिकारिक Amazon ऐप या वेबसाइट पर जाँचें।");
            }
            if (loginPath(finalPath) || !publicLinkedinCompany && headingList != null && has(heading, "sign in to your account", "log in to your account")
                    || title.matches("(?:sign in|log in|login|sign-in)(?:\\s*[-|–—:].*)?"))
                return result("INCOMPLETE", hi, "Sign-in page reached", "साइन इन पेज खुला",
                    "The destination requires sign-in. The requested content could not be reviewed.",
                    "गंतव्य पर साइन इन ज़रूरी है। माँगी गई सामग्री की जाँच नहीं हो सकी।",
                    "Confirm the link through the service's official app or website.",
                    "सेवा के आधिकारिक ऐप या वेबसाइट से लिंक की पुष्टि करें।");
            boolean errorPage = errorHeading(title) || e.optInt("statusCode", 0) >= 400;
            if (headingList != null) for (int i = 0; i < headingList.length(); i++)
                errorPage |= errorHeading(lower(headingList.optString(i)));
            if (errorPage || text.trim().startsWith("404 not found") || text.trim().startsWith("page not found"))
                return result("INCOMPLETE", hi, "Page unavailable", "पेज उपलब्ध नहीं है",
                    "The destination returned an error or missing-page notice. Its requested content could not be reviewed.",
                    "गंतव्य पर त्रुटि या पेज न मिलने की सूचना मिली। माँगी गई सामग्री की जाँच नहीं हो सकी।",
                    "Check the address or find the page through the official website.",
                    "पता जाँचें या आधिकारिक वेबसाइट पर पेज खोजें।");
            if (e.optBoolean("dynamicShell", false) || originalHost.isEmpty() || under(h, "x.com") || under(h, "twitter.com") ||
                text.trim().length() < 80 || credentials && !publicLinkedinCompany ||
                has(heading, "enable javascript", "access denied", "checking your browser", "captcha") ||
                !publicLinkedinCompany && has(heading, "log in to", "sign in to") ||
                (text.trim().length() < 300 && (has(text, "enable javascript", "access denied",
                "checking your browser", "captcha") || text.trim().startsWith("log in to")
                || text.trim().startsWith("sign in to")))) return incomplete(hi);
            if (!originalHost.equals(h)) return result("REVIEWED", hi,
                "Public page redirected", "सार्वजनिक पेज का पता बदला",
                "The page redirected to a different host. Visible content was checked for selected warning signs.",
                "पेज दूसरे होस्ट पर गया। दिखाई देने वाली सामग्री में कुछ चेतावनी संकेत जाँचे गए।",
                "Confirm the destination through a known official channel.",
                "जाने-पहचाने आधिकारिक माध्यम से गंतव्य की पुष्टि करें।");
            return result("REVIEWED", hi, "Public content reviewed", "सार्वजनिक सामग्री जाँची गई",
                "The visible content was reviewed for selected warning signs. Identity and transactions remain unverified.",
                "दिखाई देने वाली सामग्री में कुछ चेतावनी संकेत जाँचे गए। पहचान और लेनदेन की पुष्टि बाकी है।",
                "Confirm any payment or sensitive request through a trusted channel.",
                "भुगतान या संवेदनशील अनुरोध की पुष्टि भरोसेमंद माध्यम से करें।");
        } catch (Exception ignored) { return incomplete(hi); }
    }
}
