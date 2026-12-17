package com.example.yaasmini;

import android.app.Activity;
import android.os.Bundle;
import android.os.Environment;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ScrollView;
import android.widget.TextView;

import com.example.yaasmini.yaas.TarExtractor;
import com.example.yaasmini.yaas.YaaSClient;
import com.example.yaasmini.yaas.YaaSModels;
import com.example.yaasmini.yaas.YarcDecoder;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Minimal replica of the YAAS sideloader's fetch-and-download pipeline for a
 * "new-repo" source (https://github.com/skrimix/yaas):
 *
 *   1. GET  the downloader config (exact DownloaderConfig schema, validated)
 *   2. HEAD {base_url}/list          -> x-yaas-key decryption key
 *   3. GET  {base_url}/list          -> list.yarc (conditional-GET cached)
 *   4. decode list.yarc              -> app list; take the FIRST release
 *   5. GET  {base_url}/manifest/{h}  -> manifest.yarc, decode
 *   6. GET  {base_url}/blob/{id}     -> staged ranged download (206 + Content-Range)
 *   7. decrypt + decompress + untar  -> files land in
 *      getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)/<release_name>/
 *
 * No sideloading, no third-party libraries.
 */
public class MainActivity extends Activity {

    private static final String DEFAULT_CONFIG_URL = "https://start.741988.xyz/config";

    private EditText configUrl;
    private TextView status;
    private ScrollView scroller;
    private Button go;
    private ExecutorService executor;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        configUrl = findViewById(R.id.config_url);
        status = findViewById(R.id.status);
        scroller = findViewById(R.id.scroller);
        go = findViewById(R.id.go);
        executor = Executors.newSingleThreadExecutor();

        // Pre-fill the default; user can override with a mirror/proxy URL
        configUrl.setText(DEFAULT_CONFIG_URL);

        go.setOnClickListener(v -> {
            go.setEnabled(false);
            executor.execute(this::runPipeline);
        });

        Button openBrowser = findViewById(R.id.open_browser);
        openBrowser.setOnClickListener(v -> {
            String url = configUrl.getText().toString().trim();
            if (url.isEmpty()) url = DEFAULT_CONFIG_URL;
            try {
                android.content.Intent intent =
                        new android.content.Intent(android.content.Intent.ACTION_VIEW,
                                android.net.Uri.parse(url));
                intent.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK);
                startActivity(intent);
            } catch (Exception e) {
                ui("Could not open browser: " + e.getMessage());
            }
        });
    }

    @Override
    protected void onDestroy() {
        if (executor != null) executor.shutdown();
        super.onDestroy();
    }

    private void ui(String line) {
        runOnUiThread(() -> {
            status.append(line + "\n");
            scroller.post(() -> scroller.fullScroll(ScrollView.FOCUS_DOWN));
        });
    }

    private void runPipeline() {
        try {
            File downloads = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
            if (downloads == null) throw new Exception("external files dir unavailable");
            if (!downloads.exists()) downloads.mkdirs();
            File cacheDir = new File(getCacheDir(), "yaas-cache");
            YaaSClient client = new YaaSClient(cacheDir);

            String configUrlStr = configUrl.getText().toString().trim();
            ui("Fetching config: " + configUrlStr);
            String configText;
            try {
                configText = client.fetchConfigText(configUrlStr);
            } catch (java.io.IOException first) {
                // Cloudflare (or another bot-protection layer) rejected the plain
                // HTTP request. Retry with the on-device WebView (a real Chrome
                // engine) and reuse its clearance cookie for the API calls.
                ui("Plain HTTP blocked (" + first.getMessage().split("\n")[0] + ")");
                ui("Retrying through the on-device WebView (real Chrome engine)...");
                WebViewFetcher.Result web = WebViewFetcher.fetch(this, configUrlStr, 45_000);
                if (web.blocked) {
                    String ray = web.cfRay != null ? " · CF-Ray " + web.cfRay : "";
                    throw new Exception("Blocked even with a real browser engine: " + web.note + ray
                            + "\nThis is a Cloudflare zone/IP rule, not an app bug. "
                            + "Look up the CF-Ray ID in Cloudflare -> Security Events and "
                            + "allow the API paths (/config, /list, /manifest/*, /blob/*), "
                            + "or point the app at a mirror/proxy URL.");
                }
                if (web.webViewError != null && !web.webViewError.isEmpty()) {
                    throw new Exception("WebView error: " + web.webViewError
                            + "\nTry opening the URL in Chrome on the device to diagnose.");
                }
                if (web.body == null || web.body.trim().isEmpty()) {
                    throw new Exception("WebView returned an empty document");
                }
                configText = web.body.trim();
                if (web.cookies != null && !web.cookies.isEmpty()) {
                    ui("WebView obtained cookies; reusing them for the API calls");
                    client.setCookieHeader(web.cookies);
                }
                if (!configText.startsWith("{")) {
                    throw new Exception("WebView did not return JSON. First bytes: "
                            + configText.substring(0, Math.min(120, configText.length())));
                }
                ui("Config fetched via WebView (" + configText.length() + " bytes)");
            }
            YaaSModels.DownloaderConfig config =
                    YaaSModels.parseConfig(configText, configUrlStr);
            ui("Config OK: id=" + config.id
                    + " name=" + config.effectiveDisplayName()
                    + " layout=" + config.layout);
            if (!"new-repo".equals(config.layout)) {
                throw new Exception("layout '" + config.layout
                        + "' needs rclone (ffa) and is not supported by this mini app");
            }
            ui("base_url: " + config.baseUrl);

            ui("HEAD " + config.baseUrl + "/list (x-yaas-key)");
            byte[] key = client.fetchYarcKey(config.baseUrl);
            ui("Got 32-byte YARC key");

            ui("GET " + config.baseUrl + "/list (list.yarc, conditional cache)");
            byte[] listYarc = client.fetchListCached(config.baseUrl);
            byte[] listJson = YarcDecoder.decodeToBytes(listYarc, key, YarcDecoder.KIND_APP_LIST);
            YaaSModels.AppList appList =
                    YaaSModels.parseAppList(new String(listJson, StandardCharsets.UTF_8));
            if (appList.releases.isEmpty()) throw new Exception("app list is empty");
            saveForInspection(new File(downloads, "list.yarc"), listYarc);
            saveForInspection(new File(downloads, "list.json"), listJson);
            ui("App list: " + appList.releases.size() + " releases");

            YaaSModels.AppRelease first = appList.releases.get(0);
            ui("First release: " + first.appName + " | " + first.releaseName
                    + " | " + first.packageName + " v" + first.versionCode
                    + " | " + first.megabytes + " MB");

            ui("GET manifest " + first.manifestHash.substring(0, 12) + "...");
            YaaSModels.ReleaseManifest manifest =
                    client.fetchManifest(config.baseUrl, key, first.manifestHash);
            if (!manifest.releaseKey.equals(first.releaseName)) {
                throw new Exception("Manifest release key mismatch for `" + first.releaseName
                        + "`: expected `" + first.releaseName + "`, got `"
                        + manifest.releaseKey + "`");
            }
            ui("Manifest: " + manifest.entries.size() + " entries, blob "
                    + manifest.yarcSize + " bytes");

            File blobFile = new File(downloads, "package.yarc.tmp");
            ui("GET blob " + manifest.yarcId.substring(0, 12) + "... (staged)");
            client.downloadBlob(config.baseUrl, manifest.yarcId, manifest.yarcSize, blobFile,
                    (done, total) -> {
                        if (done == total || done % (4 * 1024 * 1024) < 65536) {
                            ui(String.format("  %d / %d bytes (%d%%)", done, total,
                                    total > 0 ? done * 100 / total : 0));
                        }
                    });

            ui("Decrypting + extracting...");
            File releaseDir = new File(downloads, sanitize(first.releaseName));
            if (releaseDir.exists()) deleteRecursively(releaseDir);
            if (!releaseDir.mkdirs()) throw new Exception("cannot create " + releaseDir);
            FilesSink sink = new FilesSink(releaseDir);
            try (InputStream in = new FileInputStream(blobFile)) {
                YarcDecoder.decode(in, sink, key, YarcDecoder.KIND_DIRECTORY_TAR,
                        manifest.yarcSize);
            } finally {
                blobFile.delete();
            }
            sink.extractAll();

            applyManifestMetadata(releaseDir, manifest);
            File apk = new File(releaseDir, first.apkName);
            ui("DONE. Files in: " + releaseDir.getAbsolutePath());
            if (apk.exists()) {
                ui("First listed file (APK): " + apk.getAbsolutePath()
                        + " (" + apk.length() + " bytes)");
            }
        } catch (Throwable t) {
            ui("FAILED: " + t.getClass().getSimpleName() + ": " + t.getMessage());
        } finally {
            runOnUiThread(() -> go.setEnabled(true));
        }
    }

    /** Buffers the decrypted YARC payload and extracts tar entries on demand. */
    private static final class FilesSink extends OutputStream {
        private final File dir;
        private ByteArrayOutputStream buf = new ByteArrayOutputStream();

        FilesSink(File dir) {
            this.dir = dir;
        }

        @Override
        public void write(int b) {
            buf.write(b);
        }

        @Override
        public void write(byte[] b, int off, int len) {
            buf.write(b, off, len);
        }

        /** Extracts the buffered tar payload into the target directory. */
        void extractAll() throws java.io.IOException {
            byte[] tar = buf.toByteArray();
            List<TarExtractor.Entry> files = TarExtractor.readFiles(tar);
            for (TarExtractor.Entry e : files) {
                File f = new File(dir, e.path);
                File parent = f.getParentFile();
                if (parent != null && !parent.exists() && !parent.mkdirs()) {
                    throw new java.io.IOException("cannot create " + parent);
                }
                try (FileOutputStream fos = new FileOutputStream(f)) {
                    fos.write(e.data);
                }
            }
        }
    }

    private static void applyManifestMetadata(File dir, YaaSModels.ReleaseManifest manifest) {
        long now = System.currentTimeMillis();
        // apply mtimes deepest-first (manifest.apply_metadata_to_directory)
        List<YaaSModels.ManifestEntry> files = new java.util.ArrayList<>();
        List<YaaSModels.ManifestEntry> dirs = new java.util.ArrayList<>();
        for (YaaSModels.ManifestEntry e : manifest.entries) {
            (e.kind.equals("dir") ? dirs : files).add(e);
        }
        for (YaaSModels.ManifestEntry e : files) {
            File f = safeChild(dir, e.path);
            if (f != null) {
                f.setLastModified(e.mtime > 0 ? e.mtime * 1000 : now);
            }
        }
        for (int i = dirs.size() - 1; i >= 0; i--) {
            YaaSModels.ManifestEntry e = dirs.get(i);
            File f = safeChild(dir, e.path);
            if (f != null) {
                f.setLastModified(e.mtime > 0 ? e.mtime * 1000 : now);
            }
        }
    }

    private static File safeChild(File dir, String relativePath) {
        File f = new File(dir, relativePath);
        try {
            if (!f.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator)) {
                return null;
            }
        } catch (java.io.IOException ex) {
            return null;
        }
        return f;
    }

    private static void saveForInspection(File f, byte[] data) throws Exception {
        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write(data);
        }
    }

    private static String sanitize(String name) {
        String s = name.replaceAll("[/\\\\\0]", "_").trim();
        return s.isEmpty() ? "release" : s;
    }

    private static void deleteRecursively(File f) {
        File[] children = f.listFiles();
        if (children != null) {
            for (File c : children) deleteRecursively(c);
        }
        f.delete();
    }
}
