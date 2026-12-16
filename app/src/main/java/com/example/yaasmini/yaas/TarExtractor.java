package com.example.yaasmini.yaas;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Minimal GNU/ustar TAR reader for extracting YARC DirectoryTar payloads
 * (async-tar writes GNU-format archives: TarHeader::new_gnu).
 * Handles regular files, directories, GNU long-name ('L') and long-link ('K')
 * entries, and PAX headers ('x'/'g' — consumed, path taken from "path" record).
 */
public final class TarExtractor {

    /** One extracted file from the archive. */
    public static final class Entry {
        public String path;
        public byte[] data;
    }

    private TarExtractor() {}

    /** Reads all file entries (directories are skipped). */
    public static List<Entry> readFiles(byte[] tar) throws IOException {
        List<Entry> files = new ArrayList<>();
        int pos = 0;
        String pendingLongName = null;
        String pendingLongLink = null;

        while (pos + 512 <= tar.length) {
            byte[] header = new byte[512];
            System.arraycopy(tar, pos, header, 0, 512);
            pos += 512;

            boolean allZero = true;
            for (byte b : header) {
                if (b != 0) {
                    allZero = false;
                    break;
                }
            }
            if (allZero) continue; // end-of-archive block(s)

            String name = parseString(header, 0, 100);
            int size = (int) parseNumeric(header, 124, 12);
            int typeflag = header[156] & 0xff;
            String prefix = parseString(header, 345, 155);
            String ustarPrefix = prefix.isEmpty() ? "" : prefix + "/";

            String entryName = pendingLongName != null ? pendingLongName : ustarPrefix + name;
            if (typeflag == 'L') { // GNU long name
                pendingLongName = parseString(tar, pos, size).split("\0", 2)[0];
                pos += align512(size);
                continue;
            }
            if (typeflag == 'K') { // GNU long link name
                pendingLongLink = parseString(tar, pos, size).split("\0", 2)[0];
                pos += align512(size);
                continue;
            }
            if (typeflag == 'x' || typeflag == 'g') { // PAX header: consume; honor "path"
                String pax = parseString(tar, pos, size);
                String paxPath = paxRecordValue(pax, "path");
                if (paxPath != null) pendingLongName = paxPath;
                pos += align512(size);
                continue;
            }

            if (typeflag == '0' || typeflag == 0 || typeflag == '7') { // regular file
                if (pos + size > tar.length) throw new IOException("tar file data truncated");
                Entry e = new Entry();
                e.path = entryName;
                e.data = new byte[size];
                System.arraycopy(tar, pos, e.data, 0, size);
                files.add(e);
            }
            pendingLongName = null;
            pos += align512(size);
        }
        return files;
    }

    private static String paxRecordValue(String pax, String key) {
        for (String record : pax.split("\n")) {
            String trimmed = record.trim();
            int space = trimmed.indexOf(' ');
            if (space < 0) continue;
            String rec = trimmed.substring(space + 1);
            int eq = rec.indexOf('=');
            if (eq > 0 && rec.substring(0, eq).equals(key)) {
                return rec.substring(eq + 1);
            }
        }
        return null;
    }

    private static int align512(int n) {
        return ((n + 511) / 512) * 512;
    }

    private static String parseString(byte[] b, int off, int len) {
        int end = off;
        int max = off + len;
        while (end < max && b[end] != 0) end++;
        return new String(b, off, end - off, java.nio.charset.StandardCharsets.UTF_8);
    }

    /** Octal (possibly space/NUL padded) or GNU base-256 numeric field. */
    private static long parseNumeric(byte[] b, int off, int len) throws IOException {
        if ((b[off] & 0xff) == 0x80) { // GNU base-256
            long v = 0;
            for (int i = off + 1; i < off + len; i++) {
                v = (v << 8) | (b[i] & 0xff);
            }
            return v;
        }
        long v = 0;
        int i = off;
        int end = off + len;
        while (i < end && (b[i] == ' ' || b[i] == 0)) i++;
        for (; i < end; i++) {
            byte c = b[i];
            if (c == ' ' || c == 0) break;
            if (c < '0' || c > '7') throw new IOException("bad octal in tar header");
            v = (v << 3) | (c - '0');
        }
        return v;
    }
}
