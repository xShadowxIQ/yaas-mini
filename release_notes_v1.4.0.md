## YAAS Mini v1.4.0

**Fixes "WebView returned an empty document"** — root cause found and fixed.

### Root cause
`WebView.evaluateJavascript()` JSON-encodes the value returned by the JS snippet. The snippet returned `JSON.stringify({text, html})`, which is a **string** — so the callback received a *quoted JSON string* like `"{\"text\":\"...\"}"`. `JSONTokener.nextValue()` parsed that into a `String`, never a `JSONObject`, so the `instanceof JSONObject` check always failed and `text` stayed empty.

(This is why v1.2.0 worked — it returned the raw `innerText` string — and v1.2.1/v1.3.0 broke: they switched to `JSON.stringify` + object parsing.)

### What changed
1. **JS returns a plain object** — `return {text: text, html: html};` → `evaluateJavascript` hands back a JSON object literal that `JSONTokener` parses into a real `JSONObject`.
2. **Double-parse fallback** — if the value still arrives as a `String`, the code re-parses it as JSON and falls back to treating it as the raw page text. Works with either encoding.
3. **`textContent || innerText`** — both are read, so it works whether or not the page is laid out.
4. **`onReceivedHttpError`** — captures the main-frame HTTP status (`HTTP 403 Forbidden`) so the error message shows the real status instead of "empty document".
5. **Main-frame-only error filtering** — sub-resource errors no longer mask the real result.
6. **New button: "Open config URL in browser"** — opens the config URL in Chrome on the device so you can see exactly what the origin returns (JSON vs. Cloudflare block page) and grab the CF-Ray ID yourself.

### Install
```bash
adb install yaas-mini-v1.4.0.apk
# or open the APK on the device
```

### Permissions
- `android.permission.INTERNET` only

### If it still fails
The message will now be specific:
- `WebView error: HTTP 403 Forbidden` → the zone is blocking the device's network
- `Blocked even with a real browser engine: ... · CF-Ray <id>` → WAF rule hit; look up that Ray ID in Cloudflare → Security Events

Use the new **"Open config URL in browser"** button: if Chrome shows the JSON config, the block is client-specific; if Chrome also shows "Sorry, you have been blocked", the block is network/IP-level and only a Cloudflare rule change (or a mirror URL in the app's URL field) will fix it.
