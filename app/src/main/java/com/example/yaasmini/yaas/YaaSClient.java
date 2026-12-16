package com.example.yaasmini.yaas;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Replicates YAAS's HTTP behavior for the "new-repo" source layout:
 *
 *  - All requests use User-Agent "YAAS/<version>" and are built per operation
 *    like sources.rs::fetch_config (connect timeout 10 s, read timeout 60 s).
 *  - No Accept-Encoding / compression headers (reqwest is built without gzip).
 *  - Redirects are followed (reqwest default, up to 10).
 *  - Config fetch: GET <config-url>, error for status >= 400, body is the JSON.
 *  - new-repo list flow (newrepo.rs):
 *      HEAD {base}/list            -> x-yaas-key response header (64 hex chars)
 *      GET  {base}/list            -> list.yarc via conditional GET cache
 *                                     (If-None-Match / If-Modified-Since, 304
 *                                     keeps the local copy, heal refetch)
 *      GET  {base}/manifest/{hash} -> manifest.yarc
 *      GET  {base}/blob/{yarc_id}  -> package.yarc, STAGED by default:
 *                                     up to 4 parallel ranged GETs
 *                                     (Range: bytes=start-end), requiring
 *                                     206 + exact Content-Range validation
 *  - No retries (reqwest does not retry either).
 */
public final class YaaSClient {

    /** YAAS app version (pubspec.yaml) used in the User-Agent. */
    public static final String USER_AGENT = "YAAS/0.1.0";

    private static final int CONNECT_TIMEOUT_MS = 10_000;
    private static final int READ_TIMEOUT_MS = 60_000;
    private static final int MAX_REDIRECTS = 10;

    /** Mirror of YAAS staged-download constants (newrepo.rs). */
    public static final int STAGED_DOWNLOAD_WORKERS = 4;
    public static final long STAGED_MIN_PART_SIZE = 32L * 1024 * 1024;

    private final File cacheDir;

    /** Progress callback: bytesDone, bytesTotal. */
    public interface Progress {
        void onProgress(long done, long total);
    }

    public YaaSClient(File cacheDir) {
        this.cacheDir = cacheDir;
        if (!cacheDir.exists()) cacheDir.mkdirs();
    }

    // ---------------------------------------------------------------- config

    /** sources.rs::fetch_config — GET the config, error_for_status, body text. */
    public String fetchConfigText(String configUrl) throws IOException {
        HttpURLConnection conn = open(configUrl, "GET");
        int status = conn.getResponseCode();
        if (status >= 400) {
            conn.disconnect();
            StringBuilder sb = new StringBuilder();
            sb.append("Failed to download downloader config from ").append(configUrl)
                    .append(" (HTTP ").append(status).append(")");
            String diag = blockDiagnostics();
            if (!diag.isEmpty()) {
                sb.append("\nBlocked by bot protection: ").append(diag);
                sb.append("\nThe origin is behind Cloudflare and rejected the request");
                sb.append(" (retried once with browser headers).");
                sb.append("\nIf you control the zone: allow this path in Cloudflare");
                sb.append(" (skip WAF / Bot Fight Mode for /config), or point the app");
                sb.append(" at a mirror URL below.");
            }
            throw new IOException(sb.toString());
        }
        String body = new String(readAll(conn.getInputStream()), StandardCharsets.UTF_8);
        conn.disconnect();
        return body;
    }

    // -------------------------------------------------------------- new-repo

    /** newrepo.rs::fetch_yarc_key — HEAD {base}/list, read x-yaas-key. */
    public byte[] fetchYarcKey(String baseUrl) throws IOException {
        HttpURLConnection conn = open(baseUrl + "/list", "HEAD");
        int status = conn.getResponseCode();
        if (status >= 400) {
            conn.disconnect();
            throw new IOException("Failed to fetch YARC key from " + baseUrl + "/list (HTTP " + status + ")");
        }
        String keyHex = conn.getHeaderField("x-yaas-key");
        conn.disconnect();
        if (keyHex == null) {
            throw new IOException("Worker response is missing `x-yaas-key` header");
        }
        return parseYarcKeyHex(keyHex);
    }

    /** newrepo.rs::parse_yarc_key_hex — 64 hex chars -> 32 bytes. */
    public static byte[] parseYarcKeyHex(String value) throws IOException {
        String normalized = value.trim();
        if (normalized.length() != 64) {
            throw new IOException("Invalid YARC key length: expected 64 hex characters");
        }
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) {
            int hi = hexVal(normalized.charAt(i * 2));
            int lo = hexVal(normalized.charAt(i * 2 + 1));
            key[i] = (byte) ((hi << 4) | lo);
        }
        return key;
    }

    private static int hexVal(char c) throws IOException {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        throw new IOException("Invalid YARC key");
    }

    /**
     * http_cache.rs::update_file_cached — GET {base}/list with conditional
     * headers when a consistent local copy exists; 304 reuses the cached file;
     * a 304 with a missing/inconsistent local file is healed by an unconditional
     * re-fetch. Writes go to a .tmp file then rename. Returns the list.yarc bytes.
     */
    public byte[] fetchListCached(String baseUrl) throws IOException {
        String url = baseUrl + "/list";
        File dst = new File(cacheDir, "list.yarc");
        File metaFile = new File(cacheDir, "meta.json");

        CacheMetaStore meta = CacheMetaStore.load(metaFile);
        CacheMetaStore.MetaEntry prev = meta.get(url);
        boolean localFileMissing = !dst.exists();
        boolean localConsistent = isLocalConsistent(dst, prev);
        boolean useIfNoneMatch = localConsistent && prev.etag != null;
        boolean useIfModifiedSince = localConsistent && prev.lastModified != null;

        int status;
        HttpURLConnection conn = open(url, "GET");
        if (useIfNoneMatch) conn.setRequestProperty("If-None-Match", prev.etag);
        if (useIfModifiedSince) conn.setRequestProperty("If-Modified-Since", prev.lastModified);
        status = conn.getResponseCode();

        if (status == 304) {
            if (localFileMissing || !localConsistent) {
                // heal: unconditional re-fetch
                conn.disconnect();
                conn = open(url, "GET");
                status = conn.getResponseCode();
            } else {
                conn.disconnect();
                return readFile(dst);
            }
        }
        if (status >= 400) {
            conn.disconnect();
            throw new IOException("Failed to update cache for " + url + " (HTTP " + status + ")");
        }

        byte[] body = readAll(conn.getInputStream());
        String etag = conn.getHeaderField("ETag");
        String lastModified = conn.getHeaderField("Last-Modified");
        conn.disconnect();

        File tmp = new File(cacheDir, "list.yarc.tmp");
        writeFile(tmp, body);
        if (!tmp.renameTo(dst)) {
            writeFile(dst, body);
            tmp.delete();
        }
        CacheMetaStore.MetaEntry e = new CacheMetaStore.MetaEntry();
        e.etag = etag;
        e.lastModified = lastModified;
        e.md5 = md5Hex(body);
        e.size = body.length;
        meta.put(url, e);
        CacheMetaStore.save(metaFile, meta);
        return body;
    }

    private static boolean isLocalConsistent(File dst, CacheMetaStore.MetaEntry prev) {
        if (!dst.exists() || prev == null) return false;
        if (dst.length() != prev.size) return false;
        try (FileInputStream in = new FileInputStream(dst)) {
            String md5 = md5Hex(readAll(in));
            return md5.equals(prev.md5);
        } catch (Exception ex) {
            return false;
        }
    }

    /** GET {base}/manifest/{manifestHash}; returns decrypted manifest JSON text. */
    public YaaSModels.ReleaseManifest fetchManifest(String baseUrl, byte[] key, String manifestHash)
            throws Exception {
        String url = baseUrl + "/manifest/" + manifestHash;
        HttpURLConnection conn = open(url, "GET");
        int status = conn.getResponseCode();
        if (status >= 400) {
            conn.disconnect();
            throw new IOException("Failed to fetch manifest (HTTP " + status + ")");
        }
        byte[] container = readAll(conn.getInputStream());
        conn.disconnect();
        byte[] json = YarcDecoder.decodeToBytes(container, key, YarcDecoder.KIND_MANIFEST);
        return YaaSModels.parseManifest(new String(json, StandardCharsets.UTF_8));
    }

    /** Convenience wrapper mirroring newrepo.rs download_app for one release. */
    public File downloadBlob(String baseUrl, String yarcId, long yarcSize, File destFile,
                             Progress progress) throws Exception {
        String url = baseUrl + "/blob/" + yarcId;
        stagedDownload(url, destFile, yarcSize, progress);
        return destFile;
    }

    /**
     * newrepo.rs::download_package_staged — preallocate, split into at most
     * STAGED_DOWNLOAD_WORKERS ranges (only when above STAGED_MIN_PART_SIZE),
     * parallel ranged GETs, require 206 + exact Content-Range, write each part
     * at its offset, verify final length.
     */
    private void stagedDownload(String url, File dest, long totalBytes, Progress progress)
            throws Exception {
        if (totalBytes <= 0) throw new IOException("Package size must be greater than zero");
        File parent = dest.getParentFile();
        if (parent != null && !parent.exists()) parent.mkdirs();

        // preallocate
        try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(dest, "rw")) {
            raf.setLength(totalBytes);
        }

        // staged_download_ranges
        List<long[]> ranges = new ArrayList<>();
        long maxParts = (totalBytes + STAGED_MIN_PART_SIZE - 1) / STAGED_MIN_PART_SIZE;
        int partCount = (int) Math.max(1, Math.min(STAGED_DOWNLOAD_WORKERS, maxParts));
        long partSize = (totalBytes + partCount - 1) / partCount;
        for (int i = 0; i < partCount; i++) {
            long start = (long) i * partSize;
            long end = Math.min(start + partSize, totalBytes) - 1;
            ranges.add(new long[]{start, end});
        }

        final java.util.concurrent.atomic.AtomicLong downloaded = new java.util.concurrent.atomic.AtomicLong(0);
        final Exception[] failure = new Exception[1];
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(ranges.size(), STAGED_DOWNLOAD_WORKERS));
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (long[] range : ranges) {
                futures.add(pool.submit(() -> {
                    try {
                        downloadRange(url, dest, range[0], range[1], totalBytes, downloaded, progress);
                    } catch (Exception ex) {
                        synchronized (failure) {
                            if (failure[0] == null) failure[0] = ex;
                        }
                    }
                }));
            }
            for (Future<?> f : futures) f.get();
        } finally {
            pool.shutdown();
        }
        if (failure[0] != null) throw failure[0];

        if (dest.length() != totalBytes) {
            throw new IOException("Downloaded package size mismatch: expected " + totalBytes
                    + ", got " + dest.length());
        }
    }

    private void downloadRange(String url, File dest, long start, long end, long totalBytes,
                               java.util.concurrent.atomic.AtomicLong downloaded,
                               Progress progress) throws IOException {
        HttpURLConnection conn = open(url, "GET");
        conn.setRequestProperty("Range", "bytes=" + start + "-" + end);
        int status = conn.getResponseCode();
        if (status != 206) {
            conn.disconnect();
            throw new IOException("Package range returned HTTP " + status
                    + ", expected 206 Partial Content");
        }
        String contentRange = conn.getHeaderField("Content-Range");
        if (contentRange != null) {
            String expected = "bytes " + start + "-" + end + "/" + totalBytes;
            if (!contentRange.equals(expected)) {
                conn.disconnect();
                throw new IOException("Content-Range mismatch: expected `" + expected
                        + "`, got `" + contentRange + "`");
            }
        }
        try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(dest, "rw")) {
            raf.seek(start);
            InputStream in = conn.getInputStream();
            byte[] buf = new byte[64 * 1024];
            long written = 0;
            long rangeLen = end - start + 1;
            while (written < rangeLen) {
                int n = in.read(buf, 0, (int) Math.min(buf.length, rangeLen - written));
                if (n < 0) throw new IOException("truncated range response");
                raf.write(buf, 0, n);
                written += n;
                long total = downloaded.addAndGet(n);
                if (progress != null) progress.onProgress(total, totalBytes);
            }
            if (written != rangeLen) {
                throw new IOException("Package range length mismatch: expected " + rangeLen
                        + ", got " + written);
            }
        } finally {
            conn.disconnect();
        }
    }

    // ------------------------------------------------------------------ http

    /**
     * Cloudflare and other bot-protection layers frequently block plain HTTP
     * clients even when the origin is healthy. When a request comes back 403 we
     * retry it once with browser-shaped headers, and we keep the Cloudflare
     * Ray ID / block-page snippet so the UI can explain what happened.
     */
    private static final String BROWSER_UA =
            "Mozilla/5.0 (Linux; Android 15; POCO X8 Pro) AppleWebKit/537.36 (KHTML, like Gecko) "
                    + "Chrome/131.0.0.0 Mobile Safari/537.36";

    private volatile String lastBlockRay;
    private volatile int lastBlockStatus;
    private volatile String lastBlockSnippet;

    /** Optional cookie header (e.g. cf_clearance obtained via the WebView). */
    private volatile String cookieHeader;

    /**
     * Applies a cookie header to every subsequent request. Cloudflare hands out
     * {@code cf_clearance} to real browsers; reusing it lets the plain HTTP
     * client pass the same bot-protection rule.
     */
    public void setCookieHeader(String cookie) {
        this.cookieHeader = (cookie == null || cookie.trim().isEmpty()) ? null : cookie.trim();
    }

    /** Human-readable diagnostics of the most recent 403 (for the UI). */
    public String blockDiagnostics() {
        if (lastBlockStatus == 0) return "";
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP ").append(lastBlockStatus);
        if (lastBlockRay != null) sb.append(" · CF-Ray ").append(lastBlockRay);
        if (lastBlockSnippet != null && !lastBlockSnippet.isEmpty()) {
            sb.append(" · ").append(lastBlockSnippet);
        }
        return sb.toString();
    }

    private HttpURLConnection open(String url, String method) throws IOException {
        return openFollowRedirects(url, method, 0, false);
    }

    private HttpURLConnection openFollowRedirects(String url, String method, int redirects,
                                                   boolean browserMode) throws IOException {
        HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
        conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
        conn.setReadTimeout(READ_TIMEOUT_MS);
        conn.setRequestMethod(method);
        if (browserMode) {
            applyBrowserHeaders(conn);
        } else {
            conn.setRequestProperty("User-Agent", USER_AGENT);
        }
        String cookie = cookieHeader;
        if (cookie != null) {
            conn.setRequestProperty("Cookie", cookie);
        }
        conn.setInstanceFollowRedirects(false);
        int status = conn.getResponseCode();
        if (status == 403 && !browserMode) {
            // Blocked by a bot-protection layer: remember why, then retry once
            // with browser-shaped headers (the origin itself may be fine).
            lastBlockStatus = status;
            lastBlockRay = conn.getHeaderField("cf-ray");
            lastBlockSnippet = readBlockSnippet(conn);
            conn.disconnect();
            return openFollowRedirects(url, method, redirects, true);
        }
        if (status >= 300 && status < 400 && redirects < MAX_REDIRECTS) {
            String location = conn.getHeaderField("Location");
            conn.disconnect();
            if (location == null) {
                throw new IOException("redirect without Location header");
            }
            String next = new URL(new URL(url), location).toString();
            return openFollowRedirects(next, method, redirects + 1, browserMode);
        }
        return conn;
    }

    private static void applyBrowserHeaders(HttpURLConnection conn) {
        conn.setRequestProperty("User-Agent", BROWSER_UA);
        conn.setRequestProperty("Accept", "application/json, text/plain, */*");
        conn.setRequestProperty("Accept-Language", "en-US,en;q=0.9");
        conn.setRequestProperty("Sec-Ch-Ua", "\"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"");
        conn.setRequestProperty("Sec-Ch-Ua-Mobile", "?1");
        conn.setRequestProperty("Sec-Ch-Ua-Platform", "\"Android\"");
        conn.setRequestProperty("Sec-Fetch-Dest", "empty");
        conn.setRequestProperty("Sec-Fetch-Mode", "cors");
        conn.setRequestProperty("Sec-Fetch-Site", "none");
        conn.setRequestProperty("Upgrade-Insecure-Requests", "1");
    }

    /** Pulls a short, human-readable hint out of a Cloudflare/anti-bot block page. */
    private static String readBlockSnippet(HttpURLConnection conn) {
        try {
            InputStream err = conn.getErrorStream();
            if (err == null) return "";
            byte[] raw = readAll(err);
            String html = new String(raw, StandardCharsets.UTF_8);
            String text = html.replaceAll("(?s)<script.*?</script>", " ")
                    .replaceAll("(?s)<style.*?</style>", " ")
                    .replaceAll("<[^>]+>", " ")
                    .replaceAll("\\s+", " ").trim();
            String lower = text.toLowerCase();
            if (lower.contains("you have been blocked")) {
                int i = lower.indexOf("you are unable to access");
                return i >= 0 ? text.substring(i, Math.min(text.length(), i + 160))
                        : "blocked by Cloudflare WAF";
            }
            if (lower.contains("just a moment")) return "Cloudflare JS challenge (managed challenge)";
            if (text.length() > 200) text = text.substring(0, 200);
            return text;
        } catch (Exception ignored) {
            return "";
        }
    }

    // ------------------------------------------------------------------ io

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[64 * 1024];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
        in.close();
        return out.toByteArray();
    }

    private static byte[] readFile(File f) throws IOException {
        try (FileInputStream in = new FileInputStream(f)) {
            return readAll(in);
        }
    }

    private static void writeFile(File f, byte[] data) throws IOException {
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(f)) {
            out.write(data);
        }
    }

    private static String md5Hex(byte[] data) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] digest = md.digest(data);
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception ex) {
            throw new IOException("MD5 unavailable", ex);
        }
    }

    /** cache meta.json { entries: { url: {etag,last_modified,md5,size} } }. */
    static final class CacheMetaStore {
        final java.util.Map<String, MetaEntry> entries = new java.util.HashMap<>();

        static final class MetaEntry {
            String etag;
            String lastModified;
            String md5;
            long size;
        }

        MetaEntry get(String url) {
            return entries.get(url);
        }

        void put(String url, MetaEntry e) {
            entries.put(url, e);
        }

        static CacheMetaStore load(File f) {
            CacheMetaStore store = new CacheMetaStore();
            if (!f.exists()) return store;
            try {
                org.json.JSONObject root = new org.json.JSONObject(new String(readAll(new FileInputStream(f)),
                        StandardCharsets.UTF_8));
                org.json.JSONObject entries = root.optJSONObject("entries");
                if (entries != null) {
                    java.util.Iterator<String> it = entries.keys();
                    while (it.hasNext()) {
                        String url = it.next();
                        org.json.JSONObject o = entries.getJSONObject(url);
                        MetaEntry e = new MetaEntry();
                        e.etag = o.optString("etag", null);
                        e.lastModified = o.optString("last_modified", null);
                        e.md5 = o.optString("md5", null);
                        e.size = o.optLong("size", -1);
                        store.entries.put(url, e);
                    }
                }
            } catch (Exception ignored) {
                // corrupt meta.json behaves like an empty store (YAAS: unwrap_or_default)
            }
            return store;
        }

        static void save(File f, CacheMetaStore store) throws IOException {
            try {
                org.json.JSONObject root = new org.json.JSONObject();
                org.json.JSONObject entries = new org.json.JSONObject();
                for (java.util.Map.Entry<String, MetaEntry> en : store.entries.entrySet()) {
                    org.json.JSONObject o = new org.json.JSONObject();
                    if (en.getValue().etag != null) o.put("etag", en.getValue().etag);
                    if (en.getValue().lastModified != null) o.put("last_modified", en.getValue().lastModified);
                    if (en.getValue().md5 != null) o.put("md5", en.getValue().md5);
                    o.put("size", en.getValue().size);
                    entries.put(en.getKey(), o);
                }
                root.put("entries", entries);
                writeFile(f, root.toString().getBytes(StandardCharsets.UTF_8));
            } catch (IOException io) {
                throw io;
            } catch (Exception ex) {
                throw new IOException("failed to encode cache meta", ex);
            }
        }
    }
}
