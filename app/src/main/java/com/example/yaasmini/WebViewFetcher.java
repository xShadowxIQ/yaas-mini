package com.example.yaasmini;

import android.app.Activity;
import android.webkit.CookieManager;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import org.json.JSONTokener;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Fetches a URL with the on-device WebView (a real Chrome engine).
 *
 * Cloudflare bot-protection frequently rejects plain HTTP clients (Java
 * HttpURLConnection, reqwest, curl) while letting a real browser through. This
 * helper loads the URL in a headless WebView, extracts the rendered body and
 * hands back the cookies the browser obtained (e.g. {@code cf_clearance}) so
 * that subsequent API calls can reuse them.
 */
final class WebViewFetcher {

    static final class Result {
        /** Rendered page text (for a JSON endpoint this is the JSON body). */
        final String body;
        /** Cookie header value for the requested URL, or null. */
        final String cookies;
        /** True when the page is a bot-protection block/challenge page. */
        final boolean blocked;
        /** Short human-readable note (error text of the page, if any). */
        final String note;
        /** Cloudflare Ray ID extracted from the block page, if present. */
        final String cfRay;

        Result(String body, String cookies, boolean blocked, String note, String cfRay) {
            this.body = body;
            this.cookies = cookies;
            this.blocked = blocked;
            this.note = note;
            this.cfRay = cfRay;
        }
    }

    private WebViewFetcher() {
    }

    static Result fetch(Activity activity, String url, long timeoutMs) throws Exception {
        final CountDownLatch latch = new CountDownLatch(1);
        final AtomicReference<Result> result = new AtomicReference<>();
        final AtomicReference<WebView> holder = new AtomicReference<>();

        activity.runOnUiThread(() -> {
            try {
                WebView wv = new WebView(activity);
                holder.set(wv);
                WebSettings s = wv.getSettings();
                s.setJavaScriptEnabled(true);
                s.setDomStorageEnabled(true);
                s.setLoadsImagesAutomatically(false);
                s.setBlockNetworkImage(true);
                try {
                    CookieManager.getInstance().setAcceptCookie(true);
                    CookieManager.getInstance().setAcceptThirdPartyCookies(wv, true);
                } catch (Throwable ignored) {
                    // cookie manager unavailable - continue without cookies
                }

                wv.setWebViewClient(new WebViewClient() {
                    @Override
                    public void onPageFinished(WebView view, String finishedUrl) {
                        view.evaluateJavascript(
                                "(function(){\n"
                                        + "  try {\n"
                                        + "    var body = document.body;\n"
                                        + "    var text = body ? body.innerText : '';\n"
                                        + "    var html = document.documentElement.outerHTML;\n"
                                        + "    return JSON.stringify({text: text, html: html});\n"
                                        + "  } catch(e) { return '{}'; }\n"
                                        + "})()",
                                value -> {
                                    String text = "";
                                    String html = "";
                                    try {
                                        Object parsed = new JSONTokener(value).nextValue();
                                        if (parsed instanceof org.json.JSONObject) {
                                            org.json.JSONObject obj = (org.json.JSONObject) parsed;
                                            text = obj.optString("text", "");
                                            html = obj.optString("html", "");
                                        }
                                    } catch (Throwable ignored) {
                                        text = value == null ? "" : value;
                                    }
                                    String cookies = null;
                                    try {
                                        cookies = CookieManager.getInstance().getCookie(url);
                                    } catch (Throwable ignored) {
                                        // no cookies
                                    }
                                    String lower = text.toLowerCase();
                                    boolean blocked = lower.contains("you have been blocked")
                                            || lower.contains("just a moment")
                                            || lower.contains("attention required")
                                            || lower.contains("checking your browser");
                                    String note = blocked ? summarize(text) : "";
                                    String cfRay = blocked ? extractCfRay(html) : null;
                                    result.set(new Result(text, cookies, blocked, note, cfRay));
                                    latch.countDown();
                                });
                    }

                    @Override
                    public WebResourceResponse shouldInterceptRequest(WebView view,
                                                                    WebResourceRequest request) {
                        return null;
                    }
                });

                wv.loadUrl(url);
            } catch (Throwable t) {
                result.set(new Result("", null, false, String.valueOf(t.getMessage()), null));
                latch.countDown();
            }
        });

        boolean finished = latch.await(timeoutMs, TimeUnit.MILLISECONDS);
        WebView wv = holder.get();
        if (wv != null) {
            final WebView toDestroy = wv;
            activity.runOnUiThread(() -> {
                try {
                    toDestroy.stopLoading();
                    toDestroy.destroy();
                } catch (Throwable ignored) {
                    // best effort cleanup
                }
            });
        }
        if (!finished) {
            throw new Exception("WebView fetch timed out after " + timeoutMs + " ms");
        }
        Result r = result.get();
        if (r == null) {
            throw new Exception("WebView fetch produced no result");
        }
        return r;
    }

    private static String summarize(String text) {
        String t = text.replaceAll("\\s+", " ").trim();
        int i = t.toLowerCase().indexOf("you are unable to access");
        if (i >= 0) return t.substring(i, Math.min(t.length(), i + 200));
        if (t.length() > 200) return t.substring(0, 200);
        return t;
    }

    /** Extracts the Cloudflare Ray ID from a block page HTML. */
    private static String extractCfRay(String html) {
        // Pattern 1: meta tag <meta name="cf-ray" content="a6b0...-DUS">
        try {
            String[] parts = html.split("cf-ray");
            if (parts.length > 1) {
                String after = parts[1];
                int start = after.indexOf("content=");
                if (start >= 0) {
                    String val = after.substring(start + 8);
                    int end = val.indexOf("\"");
                    if (end > 0) return val.substring(0, end).trim();
                }
            }
        } catch (Exception ignored) {}
        // Pattern 2: "Cloudflare Ray ID: a6b0...-DUS"
        try {
            int i = html.indexOf("Cloudflare Ray ID:");
            if (i >= 0) {
                String tail = html.substring(i + 18).trim();
                int end = tail.indexOf("<");
                if (end < 0) end = tail.indexOf(" ");
                if (end > 0) return tail.substring(0, end).trim();
            }
        } catch (Exception ignored) {}
        return null;
    }
}
