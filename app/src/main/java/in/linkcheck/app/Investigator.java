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
    private static boolean sameHost(String a, String b) {
        if (a.startsWith("www.")) a = a.substring(4);
        if (b.startsWith("www.")) b = b.substring(4);
        return a.equals(b);
    }
    private static boolean under(String host, String domain) {
        return host.equals(domain) || host.endsWith("." + domain);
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
                    String destination = actionHost(finalUrl, submit.optString("formaction", ""));
                    if (submit.optString("formaction", "").isEmpty()) destination = actionHost;
                    external |= sensitive && !destination.isEmpty() && !sameHost(destination, h)
                        && !destination.endsWith("." + h);
                }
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
                    if (!shown.isEmpty() && !dest.isEmpty() && !sameHost(shown, dest)) deceptive = true;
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
            if (e.optBoolean("dynamicShell", false) || originalHost.isEmpty() || under(h, "x.com") || under(h, "twitter.com") ||
                text.trim().length() < 80 || credentials ||
                has(heading, "enable javascript", "access denied", "checking your browser", "log in to", "sign in to", "captcha") ||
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
