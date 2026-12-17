## YAAS Mini v1.3.0

**Fixes "WebView returned an empty document"** — the detached WebView wasn't rendering because `innerText` requires layout; switched to `textContent` + 1x1 attachment + polling.

### What changed
1. **`textContent` instead of `innerText`** — `innerText` returns empty on elements that haven't been laid out (detached WebView). `textContent` returns the text regardless of layout.
2. **Attach WebView 1x1 to the activity's content view** — ensures the page is actually rendered by Chrome's renderer process.
3. **Poll for non-empty body** — up to 15 attempts × 300 ms (4.5 s max) before giving up.
4. **`onReceivedError` capture** — records `net::ERR_*` codes and HTTP error codes from the WebView layer.
5. **Surfaces WebView error in the exception** — if the WebView hit an error, the user sees it.

### Install
```bash
adb install yaas-mini-v1.3.0.apk
# or open on device
```

### Permissions
- `android.permission.INTERNET` only

### Verification
All previous tests pass (`harness/build_and_run.sh`).

> **If v1.3.0 still fails:**
> The error will now show the exact WebView error code (e.g., `WebView error -2: net::ERR_INTERNET_DISCONNECTED`). Open the URL in Chrome on the device to diagnose.
> If it still shows the Cloudflare block page, the CF-Ray ID will be extracted and shown — same next step: add a WAF skip rule for `/config`, `/list`, `/manifest/*`, `/blob/*` in Cloudflare Security Events.
