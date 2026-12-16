package com.example.yaasmini.yaas;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * Decoder for YAAS Archive Container (YARC) v2 — the framed format used by
 * the YAAS sideloader (github.com/skrimix/yaas, native/yarc/src/container.rs).
 *
 * Layout:
 *   header (40 bytes):
 *     magic "YAASYARC" (8) | version u8 (=2) | encryption_scheme u8 (=1
 *     XChaCha20-Poly1305-Chunked) | kind u8 (1=DirectoryTar 2=Manifest
 *     3=AppList) | chunk_log2 u8 (12..30) | nonce_prefix (19)
 *     | compression_scheme u8 (0=none 1=zstd) | reserved (8)
 *   then frames until the last one:
 *     u32 BE: bit31 = last-chunk flag, bits0-30 = ciphertext length
 *     ciphertext (length bytes) || 16-byte Poly1305 tag
 *
 * AEAD: aead-stream StreamBE32 — chunk nonce = nonce_prefix(19) || BE32(chunk_index)
 * || last_flag(1); AAD = the 40-byte header; chunk_index starts at 0.
 * The logical payload is the concatenated plaintext (zstd-decoded first when
 * compression_scheme == 1): JSON for AppList/Manifest, GNU tar for DirectoryTar.
 */
public final class YarcDecoder {

    public static final int KIND_DIRECTORY_TAR = 1;
    public static final int KIND_MANIFEST = 2;
    public static final int KIND_APP_LIST = 3;

    public static final int COMPRESSION_NONE = 0;
    public static final int COMPRESSION_ZSTD = 1;

    public static final int HEADER_LEN = 40;

    /** Parsed YARC header. */
    public static final class Header {
        public int version;
        public int encryptionScheme;
        public int kind;
        public int chunkLog2;
        public byte[] noncePrefix; // 19 bytes
        public int compressionScheme;
        public byte[] raw;         // the full 40 bytes (used as AEAD AAD)

        public int chunkSize() throws IOException {
            if (chunkLog2 < 12 || chunkLog2 > 30) {
                throw new IOException("chunk_log2 must be between 12 and 30: " + chunkLog2);
            }
            return 1 << chunkLog2;
        }
    }

    private YarcDecoder() {}

    public static Header readHeader(byte[] buf40) throws IOException {
        if (buf40.length != HEADER_LEN) throw new IOException("header must be 40 bytes");
        if (!(buf40[0] == 'Y' && buf40[1] == 'A' && buf40[2] == 'A' && buf40[3] == 'S'
                && buf40[4] == 'Y' && buf40[5] == 'A' && buf40[6] == 'R' && buf40[7] == 'C')) {
            throw new IOException("invalid container magic");
        }
        Header h = new Header();
        h.version = buf40[8] & 0xff;
        if (h.version != 2) throw new IOException("unsupported container version " + h.version);
        h.encryptionScheme = buf40[9] & 0xff;
        if (h.encryptionScheme != 1) throw new IOException("unsupported encryption scheme");
        h.kind = buf40[10] & 0xff;
        if (h.kind < 1 || h.kind > 3) throw new IOException("unsupported payload kind " + h.kind);
        h.chunkLog2 = buf40[11] & 0xff;
        h.noncePrefix = new byte[19];
        System.arraycopy(buf40, 12, h.noncePrefix, 0, 19);
        h.compressionScheme = buf40[31] & 0xff;
        if (h.compressionScheme != 0 && h.compressionScheme != 1) {
            throw new IOException("unsupported compression scheme " + h.compressionScheme);
        }
        h.chunkSize();
        h.raw = new byte[HEADER_LEN];
        System.arraycopy(buf40, 0, h.raw, 0, HEADER_LEN);
        return h;
    }

    /**
     * Decrypts (and decompresses) a whole container payload into memory.
     * Suitable for the app list and manifests (small payloads).
     *
     * @param container    full container bytes
     * @param key32        32-byte YARC key (from the x-yaas-key header)
     * @param expectedKind required payload kind
     * @return the logical plaintext (e.g. JSON bytes)
     */
    public static byte[] decodeToBytes(byte[] container, byte[] key32, int expectedKind)
            throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        decode(new ByteArrayInputStream(container), out, key32, expectedKind, container.length);
        return out.toByteArray();
    }

    /**
     * Streaming decrypt (and optional zstd decompress) to {@code payloadSink}.
     * For DirectoryTar payloads the sink receives the raw (decompressed) tar.
     */
    public static void decode(InputStream in, OutputStream payloadSink, byte[] key32,
                              int expectedKind, long maxPlaintextBytes) throws IOException {
        byte[] headerBuf = new byte[HEADER_LEN];
        readFully(in, headerBuf);
        Header h = readHeader(headerBuf);
        if (h.kind != expectedKind) {
            throw new IOException("payload kind mismatch: expected " + expectedKind
                    + " got " + h.kind);
        }
        int chunkSize = h.chunkSize();
        byte[] nonce24 = new byte[24];
        System.arraycopy(h.noncePrefix, 0, nonce24, 0, 19);

        ByteArrayOutputStream zstdBuf =
                h.compressionScheme == COMPRESSION_ZSTD ? new ByteArrayOutputStream() : null;
        OutputStream target = zstdBuf != null ? zstdBuf : payloadSink;

        long totalPlaintext = 0;
        int chunkIndex = 0;
        while (true) {
            long frame = readBE32(in);
            boolean isLast = (frame & (1L << 31)) != 0;
            int len = (int) (frame & 0x7fffffffL);
            if (len > chunkSize + 16 || len < 16) {
                throw new IOException("ciphertext chunk exceeds configured chunk size");
            }
            // frame length INCLUDES the 16-byte Poly1305 tag (ciphertext || tag)
            byte[] cipherTag = new byte[len];
            readFully(in, cipherTag);

            // chunk nonce: prefix || BE32(index) || last_flag
            nonce24[19] = (byte) (chunkIndex >>> 24);
            nonce24[20] = (byte) (chunkIndex >>> 16);
            nonce24[21] = (byte) (chunkIndex >>> 8);
            nonce24[22] = (byte) chunkIndex;
            nonce24[23] = (byte) (isLast ? 1 : 0);

            byte[] plain = new byte[len - 16];
            if (!XChaCha20Poly1305.decrypt(key32, nonce24, h.raw, cipherTag, plain)) {
                throw new IOException("AEAD decryption failed at chunk " + chunkIndex);
            }
            target.write(plain);
            totalPlaintext += len - 16;
            if (totalPlaintext > maxPlaintextBytes) {
                throw new IOException("payload exceeds size limit");
            }
            chunkIndex++;
            if (isLast) break;
        }

        if (zstdBuf != null) {
            byte[] unzipped = Zstd.decode(zstdBuf.toByteArray());
            payloadSink.write(unzipped);
        }
    }

    private static void readFully(InputStream in, byte[] buf) throws IOException {
        int done = 0;
        while (done < buf.length) {
            int n = in.read(buf, done, buf.length - done);
            if (n < 0) throw new EOFException("truncated YARC container");
            done += n;
        }
    }

    private static long readLE32(InputStream in) throws IOException {
        byte[] b = new byte[4];
        readFully(in, b);
        return (b[0] & 0xffL) | ((b[1] & 0xffL) << 8) | ((b[2] & 0xffL) << 16) | ((b[3] & 0xffL) << 24);
    }

    /** Big-endian u32 (YARC frame header: last-flag | length). */
    private static long readBE32(InputStream in) throws IOException {
        byte[] b = new byte[4];
        readFully(in, b);
        return ((b[0] & 0xffL) << 24) | ((b[1] & 0xffL) << 16) | ((b[2] & 0xffL) << 8) | (b[3] & 0xffL);
    }
}
