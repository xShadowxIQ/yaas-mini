package com.example.yaasmini.yaas;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Parsers for the YAAS downloader config and YARC payload JSON schemas,
 * mirroring native/hub/src/downloader/config.rs (serde), native/yarc/src/
 * app_list.rs and native/yarc/src/manifest.rs field-for-field.
 */
public final class YaaSModels {

    private YaaSModels() {}

    // ------------------------------------------------------------ downloader config

    /** DownloaderConfig from https://start.741988.xyz/config (layout-tagged). */
    public static final class DownloaderConfig {
        public String id;
        public String displayName;    // optional
        public String description;    // optional
        public String configUpdateUrl;
        public String layout;         // "ffa" | "new-repo"
        public String baseUrl;        // new-repo only
        // ffa-only fields are parsed but the mini app cannot download via rclone
        public String rclonePath;
        public String rcloneConfigPath;
        public String rootDir = "Quest Games";
        public String listPath = "FFA.txt";

        public String effectiveDisplayName() {
            return displayName != null && !displayName.trim().isEmpty() ? displayName.trim() : id;
        }
    }

    /**
     * Parses and validates the downloader config exactly as
     * DownloaderConfig::parse + validate do in config.rs.
     */
    public static DownloaderConfig parseConfig(String json, String fetchedUrl) throws Exception {
        JSONObject root = new JSONObject(json);

        DownloaderConfig c = new DownloaderConfig();
        c.id = root.getString("id").trim();
        if (c.id.isEmpty()) throw new Exception("downloader.id must not be empty");
        if (!isSafeId(c.id)) throw new Exception("downloader.id must be a safe file name");

        c.displayName = root.optString("display_name", null);
        c.description = root.optString("description", null);

        c.configUpdateUrl = root.getString("config_update_url").trim();
        ensureHttpUrl("config_update_url", c.configUpdateUrl);

        c.layout = root.getString("layout");
        if ("new-repo".equals(c.layout)) {
            c.baseUrl = root.getString("base_url").trim();
            while (c.baseUrl.endsWith("/")) {
                c.baseUrl = c.baseUrl.substring(0, c.baseUrl.length() - 1);
            }
            ensureHttpUrl("base_url", c.baseUrl);
        } else if ("ffa".equals(c.layout)) {
            c.rclonePath = root.get("rclone_path").toString();
            c.rcloneConfigPath = root.getString("rclone_config_path");
            if (c.rcloneConfigPath.trim().isEmpty()) {
                throw new Exception("rclone_config_path must not be empty");
            }
            c.rootDir = root.optString("root_dir", "Quest Games");
            c.listPath = root.optString("list_path", "FFA.txt");
        } else {
            throw new Exception("unknown layout: " + c.layout);
        }

        // Install-mode check from sources.rs: fetched source URL must match
        // the config's own update URL.
        if (!c.configUpdateUrl.equals(fetchedUrl)) {
            throw new Exception("Config update URL mismatch: expected " + fetchedUrl
                    + ", got " + c.configUpdateUrl);
        }
        return c;
    }

    private static boolean isSafeId(String id) {
        return !id.isEmpty() && !id.contains("/") && !id.contains("\\") && !id.equals(".") && !id.equals("..");
    }

    private static void ensureHttpUrl(String field, String value) throws Exception {
        if (value.isEmpty()) throw new Exception(field + " must not be empty");
        String lower = value.toLowerCase();
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
            throw new Exception(field + " must use http or https");
        }
    }

    // ---------------------------------------------------------------- app list

    public static final class AppRelease {
        public String appName;
        public String releaseName;
        public String packageName;
        public long versionCode;
        public String megabytes;
        public String apkName;
        public long apkSize;
        public long lastModifiedTime;
        public String manifestHash;

        public void validate() throws Exception {
            if (appName.trim().isEmpty()) throw new Exception("app_release.app_name must not be empty");
            if (releaseName.trim().isEmpty()) throw new Exception("app_release.release_name must not be empty");
            if (packageName.trim().isEmpty()) throw new Exception("app_release.package_name must not be empty");
            if (megabytes.trim().isEmpty()) throw new Exception("app_release.megabytes must not be empty");
            if (apkName.trim().isEmpty()) throw new Exception("app_release.apk_name must not be empty");
            if (!isLowercaseHex64(manifestHash)) {
                throw new Exception("app_release.manifest_hash must be a 64-character lowercase hex digest");
            }
            // version_code must parse as u32 (cloud_app_from_release)
            Long.parseLong(versionCodeString());
        }

        public String versionCodeString() {
            return String.valueOf(versionCode);
        }
    }

    public static final class AppList {
        public int schemaVersion;
        public long generatedAt;
        public List<AppRelease> releases = new ArrayList<>();

        public void validate() throws Exception {
            if (schemaVersion != 1) throw new Exception("unsupported app list schema version");
            Set<String> seen = new HashSet<>();
            for (AppRelease r : releases) {
                r.validate();
                if (!seen.add(r.releaseName)) {
                    throw new Exception("app list contains duplicate release_name entries");
                }
            }
        }
    }

    public static AppList parseAppList(String json) throws Exception {
        AppList list = new AppList();
        JSONObject root = new JSONObject(json);
        list.schemaVersion = root.getInt("schema_version");
        list.generatedAt = root.optLong("generated_at", 0);
        JSONArray arr = root.getJSONArray("releases");
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.getJSONObject(i);
            AppRelease r = new AppRelease();
            r.appName = o.getString("app_name");
            r.releaseName = o.getString("release_name");
            r.packageName = o.getString("package_name");
            r.versionCode = Long.parseLong(o.getString("version_code"));
            r.megabytes = o.getString("megabytes");
            r.apkName = o.getString("apk_name");
            r.apkSize = o.getLong("apk_size");
            r.lastModifiedTime = o.getLong("last_modified_time");
            r.manifestHash = o.getString("manifest_hash");
            list.releases.add(r);
        }
        list.validate();
        return list;
    }

    // ---------------------------------------------------------------- manifest

    public static final class ManifestEntry {
        public String kind; // "dir" | "file"
        public String path;
        public long size;
        public long mtime;
    }

    public static final class ReleaseManifest {
        public int version;
        public String releaseKey;
        public String packageName;
        public String yarcId;
        public long yarcSize;
        public long plaintextSize;
        public List<ManifestEntry> entries = new ArrayList<>();

        public void validate() throws Exception {
            if (version != 1) throw new Exception("unsupported manifest version");
            if (releaseKey.isEmpty()) throw new Exception("manifest release_key must not be empty");
            if (packageName.isEmpty()) throw new Exception("manifest package_name must not be empty");
            if (!isLowercaseHex64(yarcId)) {
                throw new Exception("manifest yarc_id must be a lowercase hex BLAKE3 digest");
            }
            Set<String> seen = new HashSet<>();
            for (ManifestEntry e : entries) {
                if (!seen.add(e.path)) throw new Exception("duplicate manifest entry path: " + e.path);
            }
        }
    }

    public static ReleaseManifest parseManifest(String json) throws Exception {
        ReleaseManifest m = new ReleaseManifest();
        JSONObject root = new JSONObject(json);
        m.version = root.getInt("version");
        m.releaseKey = root.getString("release_key");
        m.packageName = root.getString("package_name");
        m.yarcId = root.getString("yarc_id");
        m.yarcSize = root.getLong("yarc_size");
        m.plaintextSize = root.getLong("plaintext_size");
        JSONArray arr = root.getJSONArray("entries");
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.getJSONObject(i);
            ManifestEntry e = new ManifestEntry();
            e.kind = o.getString("kind");
            e.path = o.getString("path");
            e.mtime = o.getLong("mtime");
            e.size = "file".equals(e.kind) ? o.getLong("size") : 0;
            m.entries.add(e);
        }
        m.validate();
        return m;
    }

    private static boolean isLowercaseHex64(String s) {
        if (s == null || s.length() != 64) return false;
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            boolean ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
            if (!ok) return false;
        }
        return true;
    }
}
