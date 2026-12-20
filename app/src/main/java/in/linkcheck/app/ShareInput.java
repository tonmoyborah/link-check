package in.linkcheck.app;

import android.content.ClipData;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.text.Html;
import android.text.Spanned;
import android.text.style.URLSpan;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** Reads only inline content supplied by another app. Never resolves a content URI. */
public final class ShareInput {
    private static final int LIMIT = 16000;
    private ShareInput() {}

    private static final class Parts {
        final LinkedHashSet<String> text = new LinkedHashSet<>();
        final LinkedHashSet<String> links = new LinkedHashSet<>();
        boolean oversized;
        int textSize, linkSize;

        void addText(Object value) { addText(value, false); }

        void addText(Object value, boolean auxiliary) {
            if (!(value instanceof CharSequence)) return;
            if (textSize > LIMIT + 1) { oversized = true; return; }
            CharSequence chars = (CharSequence) value;
            if (chars.length() > LIMIT) {
                oversized = true;
                return;
            }
            if (chars instanceof Spanned) {
                Spanned spanned = (Spanned) chars;
                for (URLSpan span : spanned.getSpans(0, spanned.length(), URLSpan.class)) {
                    addLink(span.getURL());
                }
            }
            String s = chars.toString().trim();
            if (auxiliary && textSize + s.length() > LIMIT && hasLink()) {
                oversized = true;
                return;
            }
            if (!s.isEmpty() && text.add(s)) {
                textSize += s.length() + 1;
                if (textSize > LIMIT + 1) oversized = true;
            }
        }

        boolean hasLink() {
            if (!links.isEmpty()) return true;
            for (String s : text) if (!Checker.links(s).isEmpty()) return true;
            return false;
        }

        void addLink(String s) {
            if (s == null) return;
            if (linkSize > LIMIT + 1) { oversized = true; return; }
            if (s.length() > LIMIT) { oversized = true; return; }
            s = s.trim();
            if (!s.isEmpty() && links.add(s)) {
                linkSize += s.length() + 1;
                if (linkSize > LIMIT + 1) oversized = true;
            }
        }

        void addUri(Uri uri) {
            if (uri == null) return;
            String scheme = uri.getScheme();
            if (scheme != null && (scheme.equalsIgnoreCase("https") || scheme.equalsIgnoreCase("http"))) {
                addLink(uri.toString());
            }
        }

        void addHtml(Object value) {
            if (!(value instanceof String)) return;
            String html = (String) value;
            if (html.length() > LIMIT) { oversized = true; return; }
            // The default image getter does not fetch external resources.
            addText(Html.fromHtml(html, Html.FROM_HTML_MODE_COMPACT), true);
        }

        String finish() {
            StringBuilder out = new StringBuilder();
            for (String s : text) {
                if (out.indexOf(s) < 0) append(out, s);
            }
            Set<String> visibleLinks = new LinkedHashSet<>(Checker.links(out.toString()));
            for (String link : links) {
                if (!visibleLinks.contains(link)) append(out, link);
            }
            // An oversized auxiliary field is skipped. A short, usable link
            // from another field can still be checked.
            if ((oversized && Checker.links(out.toString()).isEmpty()) || out.length() > LIMIT) {
                // Signal the same over-limit condition as direct input to the caller.
                while (out.length() <= LIMIT) out.append(' ');
                out.setLength(LIMIT + 1);
            }
            return out.toString();
        }

        private void append(StringBuilder out, String s) {
            if (out.length() > LIMIT) return;
            if (out.length() > 0) out.append('\n');
            int remaining = LIMIT + 1 - out.length();
            out.append(s, 0, Math.min(s.length(), remaining));
        }

        void addValue(Object value) {
            if (value instanceof List<?>) {
                int count = 0;
                for (Object item : (List<?>) value) {
                    if (++count > LIMIT || textSize > LIMIT + 1) { oversized = true; break; }
                    try { addText(item); } catch (RuntimeException ignored) { }
                }
            } else {
                addText(value);
            }
        }

        void addClip(ClipData clip) {
            if (clip == null) return;
            for (int i = 0; i < clip.getItemCount(); i++) {
                if (i >= LIMIT || textSize > LIMIT + 1 || linkSize > LIMIT + 1) {
                    oversized = true;
                    break;
                }
                ClipData.Item item;
                try { item = clip.getItemAt(i); } catch (RuntimeException ignored) { continue; }
                try { addText(item.getText()); } catch (RuntimeException ignored) { }
                try { addHtml(item.getHtmlText()); } catch (RuntimeException ignored) { }
                try { addUri(item.getUri()); } catch (RuntimeException ignored) { }
            }
        }
    }

    private interface Read { void run(); }
    private static void safely(Read read) {
        try { read.run(); } catch (RuntimeException ignored) {
            // A malformed parcel or unexpected extra must not discard other fields.
        }
    }

    @SuppressWarnings("deprecation")
    private static Object extra(Intent intent, String key) {
        Bundle extras = intent.getExtras();
        return extras == null ? null : extras.get(key);
    }

    public static String read(Intent intent) {
        if (intent == null) return "";
        Parts parts = new Parts();
        safely(() -> parts.addValue(extra(intent, Intent.EXTRA_TEXT)));
        safely(() -> parts.addValue(extra(intent, Intent.EXTRA_PROCESS_TEXT)));
        safely(() -> parts.addClip(intent.getClipData()));
        safely(() -> parts.addUri(intent.getData()));
        safely(() -> parts.addHtml(extra(intent, Intent.EXTRA_HTML_TEXT)));
        safely(() -> parts.addText(extra(intent, Intent.EXTRA_SUBJECT), true));
        return parts.finish();
    }

    public static String clipboard(ClipData clip) {
        Parts parts = new Parts();
        safely(() -> parts.addClip(clip));
        return parts.finish();
    }
}
