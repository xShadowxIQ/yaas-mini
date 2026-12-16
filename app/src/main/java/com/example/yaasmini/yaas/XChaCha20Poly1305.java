package com.example.yaasmini.yaas;

/**
 * Pure-Java XChaCha20-Poly1305 AEAD (draft-irtf-cfrg-xchacha-03) built on
 * ChaCha20 + Poly1305 per RFC 8439. No third-party libraries.
 *
 * YARC containers frame this primitive as STREAM (aead-stream crate,
 * StreamBE32): per-chunk AEAD nonce = nonce_prefix(19) || BE32(chunk_index) || last_flag(1),
 * with the container header (40 bytes) as AAD. See YarcDecoder.
 */
public final class XChaCha20Poly1305 {

    private XChaCha20Poly1305() {}

    static final int[] SIGMA = {
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 // "expand 32-byte k"
    };

    // ---------------------------------------------------------------- ChaCha20

    private static int rotl(int v, int n) { return (v << n) | (v >>> (32 - n)); }

    private static void quarterRound(int[] s, int a, int b, int c, int d) {
        s[a] += s[b]; s[d] ^= s[a]; s[d] = rotl(s[d], 16);
        s[c] += s[d]; s[b] ^= s[c]; s[b] = rotl(s[b], 12);
        s[a] += s[b]; s[d] ^= s[a]; s[d] = rotl(s[d], 8);
        s[c] += s[d]; s[b] ^= s[c]; s[b] = rotl(s[b], 7);
    }

    /** ChaCha20 keystream block: 64 bytes for (key, counter, 12-byte nonce). */
    public static void chacha20Block(byte[] key32, int counter, byte[] nonce12, byte[] out64) {
        int[] state = new int[16];
        int[] w = new int[16];
        for (int i = 0; i < 4; i++) {
            state[i] = SIGMA[i];
            state[4 + i] = littleEndianInt(key32, i * 4);
            state[8 + i] = littleEndianInt(key32, 16 + i * 4);
        }
        state[12] = counter;
        state[13] = littleEndianInt(nonce12, 0);
        state[14] = littleEndianInt(nonce12, 4);
        state[15] = littleEndianInt(nonce12, 8);

        System.arraycopy(state, 0, w, 0, 16);
        for (int round = 0; round < 10; round++) {
            quarterRound(w, 0, 4, 8, 12);
            quarterRound(w, 1, 5, 9, 13);
            quarterRound(w, 2, 6, 10, 14);
            quarterRound(w, 3, 7, 11, 15);
            quarterRound(w, 0, 5, 10, 15);
            quarterRound(w, 1, 6, 11, 12);
            quarterRound(w, 2, 7, 8, 13);
            quarterRound(w, 3, 4, 9, 14);
        }
        for (int i = 0; i < 16; i++) {
            putLittleEndianInt(out64, i * 4, w[i] + state[i]);
        }
    }

    /**
     * HChaCha20 (draft-irtf-cfrg-xchacha section 2.2): derives a 32-byte subkey
     * from a 32-byte key and a 16-byte nonce (20 rounds, no final addition).
     */
    public static byte[] hChaCha20(byte[] key32, byte[] nonce16) {
        int[] s = new int[16];
        for (int i = 0; i < 4; i++) s[i] = SIGMA[i];
        for (int i = 0; i < 8; i++) s[4 + i] = littleEndianInt(key32, i * 4);
        for (int i = 0; i < 4; i++) s[12 + i] = littleEndianInt(nonce16, i * 4);

        for (int round = 0; round < 10; round++) {
            quarterRound(s, 0, 4, 8, 12);
            quarterRound(s, 1, 5, 9, 13);
            quarterRound(s, 2, 6, 10, 14);
            quarterRound(s, 3, 7, 11, 15);
            quarterRound(s, 0, 5, 10, 15);
            quarterRound(s, 1, 6, 11, 12);
            quarterRound(s, 2, 7, 8, 13);
            quarterRound(s, 3, 4, 9, 14);
        }

        byte[] out = new byte[32];
        for (int i = 0; i < 4; i++) putLittleEndianInt(out, i * 4, s[i]);
        for (int i = 0; i < 4; i++) putLittleEndianInt(out, 16 + i * 4, s[12 + i]);
        return out;
    }

    // ---------------------------------------------------------------- Poly1305
    // poly1305-donna 32-bit algorithm with five 26-bit limbs in Java longs.

    public static byte[] poly1305Mac(byte[] key32, byte[] msg, int off, int len) {
        long t0 = littleEndianInt(key32, 0) & 0xffffffffL;
        long t1 = littleEndianInt(key32, 4) & 0xffffffffL;
        long t2 = littleEndianInt(key32, 8) & 0xffffffffL;
        long t3 = littleEndianInt(key32, 12) & 0xffffffffL;

        long r0 = t0 & 0x3ffffff;
        long r1 = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03;
        long r2 = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff;
        long r3 = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff;
        long r4 = (t3 >> 8) & 0xfffff;

        long s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
        long h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;

        int pos = off, end = off + len;
        while (pos < end) {
            int blockLen = Math.min(16, end - pos);
            long hb0, hb1, hb2, hb3, hb4;
            long hibit;
            if (blockLen == 16) {
                long b0 = littleEndianInt(msg, pos) & 0xffffffffL;
                long b1 = littleEndianInt(msg, pos + 4) & 0xffffffffL;
                long b2 = littleEndianInt(msg, pos + 8) & 0xffffffffL;
                long b3 = littleEndianInt(msg, pos + 12) & 0xffffffffL;
                hb0 = b0 & 0x3ffffff;
                hb1 = ((b0 >> 26) | (b1 << 6)) & 0x3ffffff;
                hb2 = ((b1 >> 20) | (b2 << 12)) & 0x3ffffff;
                hb3 = ((b2 >> 14) | (b3 << 18)) & 0x3ffffff;
                hb4 = (b3 >> 8);
                hibit = 1L << 24;
            } else {
                byte[] block = new byte[16];
                System.arraycopy(msg, pos, block, 0, blockLen);
                block[blockLen] = 1;
                long b0 = littleEndianInt(block, 0) & 0xffffffffL;
                long b1 = littleEndianInt(block, 4) & 0xffffffffL;
                long b2 = littleEndianInt(block, 8) & 0xffffffffL;
                long b3 = littleEndianInt(block, 12) & 0xffffffffL;
                hb0 = b0 & 0x3ffffff;
                hb1 = ((b0 >> 26) | (b1 << 6)) & 0x3ffffff;
                hb2 = ((b1 >> 20) | (b2 << 12)) & 0x3ffffff;
                hb3 = ((b2 >> 14) | (b3 << 18)) & 0x3ffffff;
                hb4 = (b3 >> 8);
                hibit = 0;
            }
            h0 += hb0; h1 += hb1; h2 += hb2; h3 += hb3; h4 += hb4 + hibit;

            long d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
            long d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
            long d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
            long d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
            long d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

            long c = d0 >> 26; h0 = d0 & 0x3ffffff;
            d1 += c; c = d1 >> 26; h1 = d1 & 0x3ffffff;
            d2 += c; c = d2 >> 26; h2 = d2 & 0x3ffffff;
            d3 += c; c = d3 >> 26; h3 = d3 & 0x3ffffff;
            d4 += c; c = d4 >> 26; h4 = d4 & 0x3ffffff;
            h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
            h1 += c;

            pos += blockLen;
        }

        // Fully carry h
        long c = h1 >> 26; h1 &= 0x3ffffff;
        h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
        h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
        h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
        h1 += c;

        // Compute h + -p
        long g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
        long g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
        long g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
        long g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
        long g4 = h4 + c - (1L << 26);

        // Select h if h < p, or h + -p if h >= p
        long mask = ((g4 >> 63) & 1) - 1; // g4 >= 0 -> all ones (use g), else 0 (use h)
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;
        h4 = (h4 & mask) | g4;

        long v0 = (h0 | (h1 << 26)) & 0xffffffffL;
        long v1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffL;
        long v2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffL;
        long v3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffL;

        long f0 = v0 + (littleEndianInt(key32, 16) & 0xffffffffL);
        long f1 = v1 + (littleEndianInt(key32, 20) & 0xffffffffL) + (f0 >> 32);
        long f2 = v2 + (littleEndianInt(key32, 24) & 0xffffffffL) + (f1 >> 32);
        long f3 = v3 + (littleEndianInt(key32, 28) & 0xffffffffL) + (f2 >> 32);

        byte[] mac = new byte[16];
        putLittleEndianInt(mac, 0, (int) f0);
        putLittleEndianInt(mac, 4, (int) f1);
        putLittleEndianInt(mac, 8, (int) f2);
        putLittleEndianInt(mac, 12, (int) f3);
        return mac;
    }

    // ---------------------------------------------------------------- AEAD

    /**
     * XChaCha20-Poly1305 one-shot decryption (draft-irtf-cfrg-xchacha section 2.3.2).
     *
     * @param key            32-byte key
     * @param nonce24        24-byte XChaCha nonce
     * @param aad            associated data (may be null/empty)
     * @param ciphertextTag  ciphertext || 16-byte Poly1305 tag
     * @param out            plaintext output buffer, length ciphertextTag.length - 16
     * @return true if the tag verified and plaintext was written
     */
    public static boolean decrypt(byte[] key, byte[] nonce24, byte[] aad, byte[] ciphertextTag, byte[] out) {
        int ctLen = ciphertextTag.length - 16;
        if (ctLen < 0 || out.length < ctLen) return false;
        byte[] subkey = hChaCha20(key, nonce24);
        byte[] blockNonce12 = new byte[12];
        System.arraycopy(nonce24, 16, blockNonce12, 4, 8);

        byte[] polyKeyBlock = new byte[64];
        chacha20Block(subkey, 0, blockNonce12, polyKeyBlock);
        byte[] polyKey = new byte[32];
        System.arraycopy(polyKeyBlock, 0, polyKey, 0, 32);

        // RFC 8439: the Poly1305 input is the CIPHERTEXT (plus AAD), verified
        // BEFORE decryption. YARC's aead-stream decrypt_in_place does the same.
        byte[] ctView = new byte[ctLen];
        System.arraycopy(ciphertextTag, 0, ctView, 0, ctLen);
        byte[] macData = buildMacData(aad, ctView);
        byte[] tag = poly1305Mac(polyKey, macData, 0, macData.length);
        byte[] expected = new byte[16];
        System.arraycopy(ciphertextTag, ctLen, expected, 0, 16);
        if (!constantTimeEquals(tag, expected)) return false;

        // tag verified — now decrypt
        int pos = 0;
        int counter = 1;
        byte[] ks = new byte[64];
        while (pos < ctLen) {
            chacha20Block(subkey, counter, blockNonce12, ks);
            int n = Math.min(64, ctLen - pos);
            for (int i = 0; i < n; i++) out[pos + i] = (byte) (ciphertextTag[pos + i] ^ ks[i]);
            pos += n;
            counter++;
        }
        return true;
    }

    /** Pads AAD and ciphertext to 16-byte multiples and appends LE64 lengths. */
    static byte[] buildMacData(byte[] aad, byte[] ct) {
        int aadLen = aad == null ? 0 : aad.length;
        int aadPad = (16 - aadLen % 16) % 16;
        int ctPad = (16 - ct.length % 16) % 16;
        byte[] data = new byte[aadLen + aadPad + ct.length + ctPad + 16];
        int p = 0;
        if (aadLen > 0) { System.arraycopy(aad, 0, data, p, aadLen); p += aadLen; }
        p += aadPad;
        System.arraycopy(ct, 0, data, p, ct.length); p += ct.length;
        p += ctPad;
        putLongLE(data, p, aadLen); p += 8;
        putLongLE(data, p, ct.length);
        return data;
    }

    private static boolean constantTimeEquals(byte[] a, byte[] b) {
        int diff = a.length ^ b.length;
        for (int i = 0; i < a.length && i < b.length; i++) diff |= a[i] ^ b[i];
        return diff == 0;
    }

    // ---------------------------------------------------------------- helpers

    static int littleEndianInt(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8)
                | ((b[off + 2] & 0xff) << 16) | ((b[off + 3] & 0xff) << 24);
    }

    static void putLittleEndianInt(byte[] b, int off, int v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >> 8);
        b[off + 2] = (byte) (v >> 16);
        b[off + 3] = (byte) (v >> 24);
    }

    static void putLongLE(byte[] b, int off, long v) {
        for (int i = 0; i < 8; i++) b[off + i] = (byte) (v >> (8 * i));
    }
}
