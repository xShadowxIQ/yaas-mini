## YAAS Mini v1.2.1

**WebView now extracts the Cloudflare Ray ID from the block page** so the user can look up the exact WAF rule in Cloudflare Security Events.

### What changed
1. **CF-Ray extraction** — when the WebView hits a Cloudflare block page, the app now parses the HTML for:
   - `<meta name="cf-ray" content="a6b0a79d7c2ad804-DUS">`
   - `Cloudflare Ray ID: a6b0a79d7c2ad804-DUS` text
   and includes it in the error message.

2. **Actionable error with exact Ray ID** — the status log now shows:
   > "Blocked even with a real browser engine: blocked by Cloudflare WAF · CF-Ray a6b0a79d7c2ad804-DUS"
   > "This is a Cloudflare zone/IP rule, not an app bug. Look up the CF-Ray ID in Cloudflare -> Security Events and allow the API paths (/config, /list, /manifest/*, /blob/*), or point the app at a mirror/proxy URL."

   You now have **two independent Ray IDs** (plain HTTP + WebView) to search in Cloudflare Security Events.

3. **Combined diagnostics** — if the plain HTTP request gets 403, you see its CF-Ray in the first error. If the WebView also blocks, you see a second (potentially different) Ray ID. This tells you whether the WAF rule targets the client fingerprint (different Ray IDs) or the IP/zone (same Ray ID).

### Install
```bash
adb install yaas-mini-v1.2.1.apk
# or open on device
```

### Permissions
- `android.permission.INTERNET` only

### Verification
All previous tests pass (`harness/build_and_run.sh`).

> **If v1.2.1 still fails on your Poco X8 Pro:**
> The status log will show one of two things:
> - **"Config fetched via WebView (N bytes)" → success!** The app proceeds.
> - **"Blocked even with a real browser engine: ... · CF-Ray a6b0..."** → your Cloudflare zone is blocking the **IP/network/region**, not the client fingerprint. Next step: open Cloudflare Dashboard -> Security Events, search for the CF-Ray ID shown (e.g., `a6b0a79d7c2ad804-DUS`), and add a WAF skip rule for the API paths **/config, /list, /manifest/*, /blob/***. Or change the URL field in the app to a mirror/proxy you control.

> **Two Cloudflare Ray IDs, one diagnosis:**
> The app's log will show:
> 1. Plain HTTP fetch: `HTTP 403 · CF-Ray a6b0a79d7c2ad804-DUS · blocked by Cloudflare WAF`
> 2. WebView retry: `Blocked even with a real browser engine: blocked by Cloudflare WAF · CF-Ray a6b0a79d7c2ad804-DUS`
> If both Ray IDs are the same -> **zone/IP block**. If different -> **fingerprint rule** (WebView passed some rules but hit another). Either way, you now have the exact data to fix it in Cloudflare.
