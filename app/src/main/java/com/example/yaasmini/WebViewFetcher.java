package com.example.yaasmini;

import android.app.Activity;
import android.os.Handler;
import android.os.Looper;
import android.view.ViewGroup;
import android.webkit.CookieManager;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import org.json.JSONTokener;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Fetches a URL with the on-device WebView (a real Chrome engine).
 *
 * Cloudflare bot-protection frequently rejects plain HTTP clients (Java
 * HttpURLConnection, reqwest, curl) while letting a real browser through. This
 * helper loads the URL in a headless WebView, extracts the rendered body and
 * hands back the cookies the browser obtained (e.g. {@code cf_clearance}) so
 * that subsequent API calls can reuse them.
 *
 * Key fix vs v1.2.x: use {@code textContent} (works on detached elements) and
 * attach the WebView 1x1 so the page is laid out; poll for non-empty body.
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
        /** WebView error description (net::ERR_*, http error code, etc.) if any. */
        final String webViewError;

        Result(String body, String cookies, boolean blocked, String note,
                String cfRay, String webViewError) {
            this.body = body;
            this.cookies = cookies;
            this.blocked = blocked;
            this.note = note;
            this.cfRay = cfRay;
            this.webViewError = webViewError;
        }
    }

    private WebViewFetcher() {
    }

    static Result fetch(Activity activity, String url, long timeoutMs) throws Exception {
        final CountDownLatch latch = new CountDownLatch(1);
        final AtomicReference<Result> result = new AtomicReference<>();
        final AtomicReference<WebView> holder = new AtomicReference<>();
        final AtomicReference<ViewGroup> parent = new AtomicReference<>();
        final AtomicInteger pollCount = new AtomicInteger();
        final Handler main = new Handler(Looper.getMainLooper());
        final AtomicReference<String> errorRef = new AtomicReference<>();

        activity.runOnUiThread(() -> {
            try {
                WebView wv = new WebView(activity);
                holder.set(wv);

                // Attach 1x1 so the page is laid out; innerText/textContent need a renderer.
                ViewGroup root = (ViewGroup) activity.findViewById(android.R.id.content);
                ViewGroup.LayoutParams lp = new ViewGroup.LayoutParams(1, 1);
                root.addView(wv, lp);
                parent.set(root);

                WebSettings s = wv.getSettings();
                s.setJavaScriptEnabled(true);
                s.setDomStorageEnabled(true);
                s.setLoadsImagesAutomatically(false);
                s.setBlockNetworkImage(true);
                try {
                    CookieManager.getInstance().setAcceptCookie(true);
                    CookieManager.getInstance().setAcceptThirdPartyCookies(wv, true);
                } catch (Throwable ignored) {
                }

                wv.setWebViewClient(new WebViewClient() {
                    @Override
                    public void onReceivedError(WebView view, WebResourceRequest request,
                            WebResourceError error) {
                        if (request.isForMainFrame()) {
                            errorRef.set("WebView error " + error.getErrorCode()
                                    + ": " + error.getDescription());
                        }
                    }

                    @Override
                    public void onReceivedHttpError(WebView view, WebResourceRequest request,
                            WebResourceResponse errorResponse) {
                        if (request.isForMainFrame()) {
                            errorRef.set("HTTP " + errorResponse.getStatusCode()
                                    + " " + errorResponse.getReasonPhrase());
                        }
                    }

                    @Override
                    public void onPageFinished(WebView view, String finishedUrl) {
                        poll(view);
                    }

                    private void poll(WebView view) {
                        int n = pollCount.incrementAndGet();
                        view.evaluateJavascript(
                                // NOTE: evaluateJavascript JSON-encodes the return value.
                                // Returning a plain object here yields a JSON object literal
                                // that JSONTokener parses into a JSONObject. Returning
                                // JSON.stringify(...) would arrive as a *quoted string*.
                                "(function(){\n"
                                        + "  try {\n"
                                        + "    var body = document.body;\n"
                                        + "    var text = '';\n"
                                        + "    if (body) {\n"
                                        + "      text = body.textContent || body.innerText || '';\n"
                                        + "    }\n"
                                        + "    var html = document.documentElement\n"
                                        + "        ? document.documentElement.outerHTML : '';\n"
                                        + "    return {text: text, html: html};\n"
                                        + "  } catch(e) { return {text: '', html: '', error: String(e)}; }\n"
                                        + "})()",
                                value -> {
                                    String text = "";
                                    String html = "";
                                    Object parsed = null;
                                    try {
                                        parsed = new JSONTokener(value).nextValue();
                                    } catch (Throwable ignored) {
                                        parsed = null;
                                    }
                                    // Case 1: already a JSONObject
                                    if (parsed instanceof org.json.JSONObject) {
                                        org.json.JSONObject obj = (org.json.JSONObject) parsed;
                                        text = obj.optString("text", "");
                                        html = obj.optString("html", "");
                                        String jsErr = obj.optString("error", "");
                                        if (!jsErr.isEmpty() && errorRef.get() == null) {
                                            errorRef.set("JS error: " + jsErr);
                                        }
                                    } else if (parsed instanceof String) {
                                        // Case 2: the value was a JSON-encoded string.
                                        // Try to parse it as JSON again; if that fails it
                                        // is the page text itself.
                                        String raw = (String) parsed;
                                        try {
                                            Object inner = new JSONTokener(raw).nextValue();
                                            if (inner instanceof org.json.JSONObject) {
                                                org.json.JSONObject obj = (org.json.JSONObject) inner;
                                                text = obj.optString("text", "");
                                                html = obj.optString("html", "");
                                            } else {
                                                text = raw;
                                            }
                                        } catch (Throwable ignored) {
                                            text = raw;
                                        }
                                    } else if (value != null) {
                                        text = value;
                                    }

                                    if (text.trim().isEmpty() && n < 15) {
                                        main.postDelayed(() -> poll(view), 300);
                                        return;
                                    }

                                    String cookies = null;
                                    try {
                                        cookies = CookieManager.getInstance().getCookie(url);
                                    } catch (Throwable ignored) {
                                    }
                                    String lower = text.toLowerCase();
                                    boolean blocked = lower.contains("you have been blocked")
                                            || lower.contains("just a moment")
                                            || lower.contains("attention required")
                                            || lower.contains("checking your browser");
                                    String note = blocked ? summarize(text) : "";
                                    String cfRay = blocked ? extractCfRay(html) : null;
                                    String webViewError = errorRef.get();
                                    result.set(new Result(text, cookies, blocked, note, cfRay, webViewError));
                                    latch.countDown();
                                });
                    }
                });

                wv.loadUrl(url);
            } catch (Throwable t) {
                result.set(new Result("", null, false, String.valueOf(t.getMessage()), null, t.getMessage()));
                latch.countDown();
            }
        });

        boolean finished = latch.await(timeoutMs, TimeUnit.MILLISECONDS);
        WebView wv = holder.get();
        ViewGroup root = parent.get();
        if (wv != null && root != null) {
            final WebView toDestroy = wv;
            final ViewGroup toDetach = root;
            activity.runOnUiThread(() -> {
                try {
                    toDetach.removeView(toDestroy);
                    toDestroy.stopLoading();
                    toDestroy.destroy();
                } catch (Throwable ignored) {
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
