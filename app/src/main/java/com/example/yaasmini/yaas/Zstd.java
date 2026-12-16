package com.example.yaasmini.yaas;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;

/**
 * Minimal pure-Java Zstandard (RFC 8878) decompressor. No third-party libraries.
 * Algorithms transcribed from the reference decoder (facebook/zstd):
 * FSE_readNCount, FSE_buildDTable, HUF_readStats + HUF_readDTableX1,
 * ZSTD_decodeSequence/executeSequence, BIT_DStream backward bitstream.
 *
 * Supports: Raw/RLE/Compressed blocks, all literals block types
 * (Raw/RLE/Compressed/Treeless), 1- and 4-stream Huffman, FSE sequence
 * decoding (Predefined/RLE/FSE_Compressed/Repeat modes), repeat offsets
 * incl. the lit_length==0 special case, skippable frames, XXH64 checksums.
 * Dictionaries are NOT supported (YARC containers never use them).
 */
public final class Zstd {

    private Zstd() {}

    private static final int MAGIC = 0xFD2FB528;
    private static final int MAGIC_SKIP_MIN = 0x184D2A50;
    private static final int MAGIC_SKIP_MAX = 0x184D2A5F;

    static final int[] LL_DEFAULT = {
            4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
            -1, -1, -1, -1
    };
    static final int[] ML_DEFAULT = {
            1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1,
            -1, -1, -1, -1, -1
    };
    static final int[] OF_DEFAULT = {
            1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1
    };

    /** Decodes a fully in-memory zstd stream. */
    public static byte[] decode(byte[] src) throws IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        decode(new java.io.ByteArrayInputStream(src), out, Long.MAX_VALUE);
        return out.toByteArray();
    }

    /** Streams a zstd stream from {@code in} to {@code out}. */
    public static void decode(InputStream in, OutputStream out, long maxBytes) throws IOException {
        while (true) {
            in.mark(4);
            int b0 = in.read(), b1 = in.read(), b2 = in.read(), b3 = in.read();
            if (b0 < 0) return; // clean EOF
            int magic = (b0 & 0xff) | ((b1 & 0xff) << 8) | ((b2 & 0xff) << 16) | ((b3 & 0xff) << 24);
            if (magic >= MAGIC_SKIP_MIN && magic <= MAGIC_SKIP_MAX) {
                long skip = readLE32(in);
                long skipped = 0;
                while (skipped < skip) {
                    long n = in.skip(skip - skipped);
                    if (n <= 0) throw new EOFException("truncated skippable frame");
                    skipped += n;
                }
                continue;
            }
            if (magic != MAGIC) throw new IOException(String.format("bad zstd magic 0x%08x", magic));
            new Frame(in, out, maxBytes).decode();
        }
    }

    // ================================================================= Frame

    private static final class Frame {
        private final InputStream in;
        private final OutputStream sink;
        private final long maxBytes;

        private byte[] ring = new byte[1];
        private long windowSize = 1 << 10;
        private long emitted = 0;   // absolute output position within this frame
        private long ringStart = 0; // absolute position of the oldest byte still in ring
        private Xxh64 checksum;

        Frame(InputStream in, OutputStream sink, long maxBytes) {
            this.in = in;
            this.sink = sink;
            this.maxBytes = maxBytes;
        }

        void decode() throws IOException {
            int fhd = in.read();
            if (fhd < 0) throw new EOFException("truncated frame header");
            if ((fhd & 0x08) != 0) throw new IOException("reserved frame header bit set");
            boolean singleSegment = (fhd & 0x20) != 0;
            int fcsFlag = (fhd >> 6) & 3;
            int didFlag = fhd & 3;
            boolean hasChecksum = (fhd & 0x04) != 0;

            windowSize = 1 << 10;
            if (!singleSegment) {
                int wd = in.read();
                if (wd < 0) throw new EOFException("truncated window descriptor");
                int exponent = (wd >> 3) & 0x1f;
                int mantissa = wd & 7;
                long base = 1L << (10 + exponent);
                windowSize = base + (base / 8) * mantissa;
            }
            int didSize = didFlag == 0 ? 0 : didFlag == 1 ? 1 : didFlag == 2 ? 2 : 4;
            for (int i = 0; i < didSize; i++) {
                if (in.read() < 0) throw new EOFException("truncated dictionary id");
            }
            int fcsSize = fcsFlag == 0 ? (singleSegment ? 1 : 0) : fcsFlag == 1 ? 2 : fcsFlag == 2 ? 4 : 8;
            long frameContentSize = -1;
            if (fcsSize > 0) {
                frameContentSize = readLE(in, fcsSize);
                if (fcsSize == 2) frameContentSize += 256;
            }
            if (frameContentSize > maxBytes) {
                throw new IOException("decoded frame exceeds size limit: " + frameContentSize);
            }
            long alloc = windowSize;
            if (frameContentSize >= 0) alloc = Math.min(alloc, Math.max(frameContentSize, 1));
            if (alloc > (1L << 27)) throw new IOException("zstd window too large: " + alloc);
            ring = new byte[(int) Math.max(1, alloc)];
            emitted = 0;
            ringStart = 0;
            checksum = hasChecksum ? new Xxh64() : null;

            Huffman huff = new Huffman();
            SeqTables st = new SeqTables();

            while (true) {
                long hdr = readLE24(in);
                boolean last = (hdr & 1) != 0;
                int type = (int) ((hdr >> 1) & 3);
                int size = (int) (hdr >> 3);
                switch (type) {
                    case 0: {
                        byte[] buf = new byte[size];
                        readFully(in, buf);
                        emit(buf, 0, size);
                        break;
                    }
                    case 1: {
                        int b = in.read();
                        if (b < 0) throw new EOFException("truncated RLE block");
                        for (int i = 0; i < size; i++) emitOne((byte) b);
                        break;
                    }
                    case 2:
                        decodeCompressedBlock(size, huff, st);
                        break;
                    default:
                        throw new IOException("reserved block type");
                }
                if (last) break;
            }
            flushRemainder();
            if (hasChecksum) {
                long stored = readLE32(in) & 0xffffffffL;
                long computed = checksum.getValue() & 0xffffffffL;
                if (stored != computed) {
                    throw new IOException(String.format(
                            "zstd checksum mismatch: stored %08x computed %08x", stored, computed));
                }
            }
        }

        // --------------------------------------------------------- output ring

        private void emitOne(byte b) throws IOException {
            if (emitted >= maxBytes) throw new IOException("decoded output exceeds size limit");
            if (emitted - ringStart == ring.length) {
                // ring full: oldest byte leaves to the sink
                sink.write(ring[(int) (ringStart % ring.length)]);
                ringStart++;
            }
            if (checksum != null) checksum.update(b);
            ring[(int) (emitted % ring.length)] = b;
            emitted++;
        }

        private void emit(byte[] data, int off, int len) throws IOException {
            for (int i = 0; i < len; i++) emitOne(data[off + i]);
        }

        /** Flushes all bytes still held in the ring (end of frame). */
        private void flushRemainder() throws IOException {
            for (long p = ringStart; p < emitted; p++) {
                sink.write(ring[(int) (p % ring.length)]);
            }
            ringStart = emitted;
        }

        private byte backRef(int distance) {
            long pos = emitted - distance;
            if (distance <= 0 || pos < ringStart || pos >= emitted) {
                throw new IllegalStateException("invalid back-reference distance " + distance);
            }
            return ring[(int) (pos % ring.length)];
        }

        // ------------------------------------------------------ compressed block

        private void decodeCompressedBlock(int blockSize, Huffman huff, SeqTables st)
                throws IOException {
            byte[] block = new byte[blockSize];
            readFully(in, block);

            int litCount = parseLiterals(block, huff);
            int seqStart = huff.lastLiteralsEnd;
            Seqs seqs = parseSequences(block, seqStart, blockSize, st);
            executeSequences(seqs, huff.literals, litCount, st);
        }

        private int parseLiterals(byte[] block, Huffman huff) throws IOException {
            int type = block[0] & 3;
            int sizeFormat = (block[0] >> 2) & 3;
            int regeneratedSize;
            int p;
            if (type == 0 || type == 1) {
                if (sizeFormat == 0 || sizeFormat == 2) {
                    regeneratedSize = (block[0] & 0xff) >>> 3;
                    p = 1;
                } else if (sizeFormat == 1) {
                    regeneratedSize = ((block[0] & 0xff) >>> 4) + ((block[1] & 0xff) << 4);
                    p = 2;
                } else {
                    regeneratedSize = ((block[0] & 0xff) >>> 4) + ((block[1] & 0xff) << 4)
                            + ((block[2] & 0xff) << 12);
                    p = 3;
                }
                if (type == 0) {
                    if (p + regeneratedSize > block.length) throw new IOException("raw literals overflow");
                    if (huff.literals.length < regeneratedSize) huff.literals = new byte[regeneratedSize];
                    System.arraycopy(block, p, huff.literals, 0, regeneratedSize);
                    huff.lastLiteralsEnd = p + regeneratedSize;
                    return regeneratedSize;
                } else {
                    if (p + 1 > block.length) throw new IOException("RLE literals overflow");
                    byte b = block[p];
                    if (huff.literals.length < regeneratedSize) huff.literals = new byte[regeneratedSize];
                    Arrays.fill(huff.literals, 0, regeneratedSize, b);
                    huff.lastLiteralsEnd = p + 1;
                    return regeneratedSize;
                }
            }
            // Compressed (2) or Treeless (3)
            int headerSize = sizeFormat == 0 || sizeFormat == 1 ? 3 : sizeFormat == 2 ? 4 : 5;
            int bits = sizeFormat == 0 || sizeFormat == 1 ? 10 : sizeFormat == 2 ? 14 : 18;
            long h = readLE(block, 0, headerSize);
            regeneratedSize = (int) ((h >> 4) & ((1 << bits) - 1));
            int compressedSize = (int) ((h >> (4 + bits)) & ((1 << bits) - 1));
            p = headerSize;

            boolean fourStreams = sizeFormat != 0;
            if (type == 2) {
                p = huff.readTreeDescription(block, p);
            } else if (!huff.hasTable) {
                throw new IOException("treeless literals without previous table");
            }
            int streamsSize = compressedSize - (p - headerSize);
            huff.decodeStreams(block, p, streamsSize, regeneratedSize, fourStreams);
            huff.lastLiteralsEnd = p + streamsSize;
            return regeneratedSize;
        }

        // -------------------------------------------------- sequence execution

        private void executeSequences(Seqs seqs, byte[] literals, int litCount, SeqTables st) throws IOException {
            if (seqs.count == 0) {
                emit(literals, 0, litCount);
                return;
            }
            long[] reps = st.reps; // frame-wide repeat-offset history
            int litPos = 0;

            for (int i = 0; i < seqs.count; i++) {
                int ll = seqs.litLength[i];
                long offsetValue = seqs.offsetValue[i];
                int ml = seqs.matchLength[i];

                if (litPos + ll > litCount) throw new IOException("literal overflow in sequence");
                emit(literals, litPos, ll);
                litPos += ll;

                long offset;
                if (offsetValue > 3) {
                    offset = offsetValue - 3;
                    reps = new long[]{offset, reps[0], reps[1]};
                } else if (offsetValue == 1) {
                    offset = ll == 0 ? reps[1] : reps[0];
                    if (ll == 0) reps = new long[]{reps[1], reps[0], reps[2]};
                } else if (offsetValue == 2) {
                    offset = ll == 0 ? reps[2] : reps[1];
                    if (ll == 0) {
                        reps = new long[]{reps[2], reps[0], reps[1]};
                    } else {
                        reps = new long[]{reps[1], reps[0], reps[2]};
                    }
                } else { // offsetValue == 3
                    if (ll == 0) {
                        offset = reps[0] - 1;
                        if (offset <= 0) throw new IOException("corrupted data: rep1-1 == 0");
                        reps = new long[]{offset, reps[0], reps[1]};
                    } else {
                        offset = reps[2];
                        reps = new long[]{reps[2], reps[0], reps[1]};
                    }
                }
                if (offset > windowSize) throw new IOException("offset beyond window size");
                if (offset > emitted) throw new IOException("offset beyond output start");
                for (int j = 0; j < ml; j++) {
                    emitOne(backRef((int) offset));
                }
            }
            st.reps = reps;
            if (litPos < litCount) {
                emit(literals, litPos, litCount - litPos);
            }
        }
    }

    // ========================================================= bit readers

    /**
     * Backward bitreader (zstd BIT_DStream semantics). The stream's final byte
     * contains the final-bit-flag at its highest set bit; useful bits are all
     * bits before the flag, read from the flag towards the stream start,
     * MSB->LSB within each byte. Fields return with the first-read bit as MSB.
     */
    static final class BackwardBits {
        private final byte[] data;
        private final int flagBit;   // absolute bit index of the final 1-flag
        private final int total;     // useful bits below the flag
        private int consumed = 0;

        BackwardBits(byte[] data) throws IOException {
            this.data = data;
            if (data.length == 0) throw new IOException("empty bitstream");
            int last = data[data.length - 1] & 0xff;
            if (last == 0) throw new IOException("bitstream final byte is zero");
            // BIT_initDStream: flag = highest set bit of the final byte,
            // positioned at (len-1)*8 + highbit from the stream start (LSB of byte 0 = bit 0)
            int highbit = 31 - Integer.numberOfLeadingZeros(last); // 0..7
            flagBit = (data.length - 1) * 8 + highbit;
            total = flagBit;
        }

        int total() { return total; }

        /** Peeks n bits (zero-padded past the stream start); first bit = MSB of result. */
        int peek(int n) {
            int v = 0;
            for (int i = 0; i < n; i++) {
                int s = flagBit - 1 - consumed - i;
                v = (v << 1) | (s >= 0 ? ((data[s >> 3] >> (s & 7)) & 1) : 0);
            }
            return v;
        }

        void consume(int n) { consumed += n; }

        int read(int n) {
            int v = peek(n);
            consumed += n;
            return v;
        }

        boolean wouldOverflow(int n) { return consumed + n > total; }
        boolean fullyConsumed() { return consumed == total; }
    }

    /** Forward bitreader: LSB-first little-endian (FSE table descriptions). */
    static final class ForwardBits {
        private final byte[] data;
        private int bitPos;

        ForwardBits(byte[] data, int startBit) {
            this.data = data;
            this.bitPos = startBit;
        }

        int read(int n) {
            int v = 0;
            for (int i = 0; i < n; i++) {
                int byteIdx = bitPos >> 3;
                if (byteIdx >= data.length) throw new IllegalStateException("fse bitstream overflow");
                v |= ((data[byteIdx] >> (bitPos & 7)) & 1) << i;
                bitPos++;
            }
            return v;
        }

        /** LSB-first peek without consuming (FSE_readNCount branch decision). */
        int peek(int n) {
            int v = 0;
            for (int i = 0; i < n; i++) {
                int bp = bitPos + i;
                int byteIdx = bp >> 3;
                if (byteIdx >= data.length) throw new IllegalStateException("fse bitstream overflow");
                v |= ((data[byteIdx] >> (bp & 7)) & 1) << i;
            }
            return v;
        }

        int byteOffset() { return (bitPos + 7) >> 3; }
    }

    // ================================================================= FSE

    static final class FseTable {
        int accuracyLog;
        int[] symbol;
        int[] newStateBase; // (nextState << nbBits) - tableSize
        int[] nbBits;
        int size() { return 1 << accuracyLog; }
    }

    /**
     * Reads an FSE table description (zstd FSE_readNCount_body).
     * Sets bytesRead[0] to the number of bytes consumed from {@code start}.
     */
    static FseTable readFseTable(byte[] data, int start, int[] bytesRead, int maxAccuracyLog,
                                int maxSymbolValue) throws IOException {
        ForwardBits bits = new ForwardBits(data, start * 8);
        int accuracyLog = bits.read(4) + 5;
        if (accuracyLog > maxAccuracyLog) throw new IOException("FSE accuracy log too high: " + accuracyLog);
        int remaining = (1 << accuracyLog) + 1;
        int threshold = 1 << accuracyLog;
        int nbBits = accuracyLog + 1;
        int[] counts = new int[maxSymbolValue + 1];
        int charnum = 0;
        boolean previous0 = false;

        while (true) {
            if (previous0) {
                int repeats;
                do {
                    repeats = bits.read(2);
                    charnum += repeats;
                    if (charnum > maxSymbolValue) throw new IOException("too many symbols");
                } while (repeats == 3);
                previous0 = false;
                if (remaining <= 1) break;
                continue;
            }
            int max = (2 * threshold - 1) - remaining;
            int count;
            if (bits.peek(nbBits - 1) < max) {
                count = bits.read(nbBits - 1);
            } else {
                count = bits.read(nbBits);
                if (count >= threshold) count -= max;
            }
            count--;
            if (count >= 0) {
                remaining -= count;
            } else {
                remaining += count; // count == -1 (probability 0) counts one point
            }
            if (charnum > maxSymbolValue) throw new IOException("symbol out of range");
            counts[charnum++] = count;
            previous0 = count == 0;
            if (remaining < threshold) {
                if (remaining <= 1) break;
                nbBits = 32 - Integer.numberOfLeadingZeros(remaining);
                threshold = 1 << (nbBits - 1);
            }
            if (charnum > maxSymbolValue) throw new IOException("too many symbols");
        }
        if (remaining != 1) throw new IOException("corrupted FSE distribution");
        bytesRead[0] = bits.byteOffset() - start;
        return buildFseTable(counts, Math.min(charnum - 1, maxSymbolValue), accuracyLog);
    }

    /** zstd FSE_buildDTable_internal. */
    static FseTable buildFseTable(int[] normalizedCounter, int maxSymbol, int accuracyLog)
            throws IOException {
        int tableSize = 1 << accuracyLog;
        FseTable t = new FseTable();
        t.accuracyLog = accuracyLog;
        t.symbol = new int[tableSize];
        t.newStateBase = new int[tableSize];
        t.nbBits = new int[tableSize];

        int[] symbolNext = new int[maxSymbol + 1];
        int highThreshold = tableSize - 1;
        for (int s = 0; s <= maxSymbol; s++) {
            if (normalizedCounter[s] == -1) {
                t.symbol[highThreshold--] = s;
                symbolNext[s] = 1;
            } else {
                symbolNext[s] = normalizedCounter[s];
            }
        }

        int tableMask = tableSize - 1;
        int step = (tableSize >> 1) + (tableSize >> 3) + 3;
        int position = 0;
        for (int s = 0; s <= maxSymbol; s++) {
            for (int i = 0; i < normalizedCounter[s]; i++) {
                t.symbol[position] = s;
                position = (position + step) & tableMask;
                while (position > highThreshold) position = (position + step) & tableMask;
            }
        }
        if (position != 0) throw new IOException("FSE table not fully filled");

        for (int u = 0; u < tableSize; u++) {
            int symbol = t.symbol[u];
            int nextState = symbolNext[symbol]++;
            // BIT_highbit32 = index of highest set bit = 31 - nlz
            t.nbBits[u] = accuracyLog - (31 - Integer.numberOfLeadingZeros(nextState));
            t.newStateBase[u] = (nextState << t.nbBits[u]) - tableSize;
        }
        return t;
    }

    // ============================================================= huffman

    static final class Huffman {
        boolean hasTable = false;
        int dtLog;
        int[] symTable;
        int[] bitsTable;
        byte[] literals = new byte[0];
        int lastLiteralsEnd = 0;

        int readTreeDescription(byte[] data, int p) throws IOException {
            int headerByte = data[p++] & 0xff;
            int[] weights;
            if (headerByte >= 128) {
                int numWeights = headerByte - 127;
                weights = new int[numWeights];
                for (int i = 0; i < numWeights; i++) {
                    int b = data[p + (i >> 1)] & 0xff;
                    weights[i] = (i & 1) == 0 ? b >> 4 : b & 0xf;
                }
                p += (numWeights + 1) >> 1;
            } else {
                int fseCompressedSize = headerByte;
                weights = readWeightsFse(data, p, fseCompressedSize);
                p += fseCompressedSize;
            }
            buildTable(weights);
            hasTable = true;
            return p;
        }

        /** HUF_readStats FSE variant: weights via 2 interleaved FSE states. */
        private int[] readWeightsFse(byte[] data, int p, int fseCompressedSize) throws IOException {
            byte[] stream = Arrays.copyOfRange(data, p, p + fseCompressedSize);
            int[] consumed = new int[1];
            FseTable table = readFseTable(stream, 0, consumed, 6, 255);
            BackwardBits bits = new BackwardBits(Arrays.copyOfRange(stream, consumed[0], stream.length));

            int[] out = new int[255];
            int n = 0;
            int state1 = bits.read(table.accuracyLog);
            int state2 = bits.read(table.accuracyLog);

            while (true) {
                if (n >= 255) throw new IOException("too many huffman weights");
                out[n++] = table.symbol[state1];
                int need1 = table.nbBits[state1];
                if (bits.wouldOverflow(need1)) {
                    if (n >= 255) throw new IOException("too many huffman weights");
                    out[n++] = table.symbol[state2];
                    break;
                }
                state1 = table.newStateBase[state1] + bits.read(need1);

                if (n >= 255) throw new IOException("too many huffman weights");
                out[n++] = table.symbol[state2];
                int need2 = table.nbBits[state2];
                if (bits.wouldOverflow(need2)) {
                    if (n >= 255) throw new IOException("too many huffman weights");
                    out[n++] = table.symbol[state1];
                    break;
                }
                state2 = table.newStateBase[state2] + bits.read(need2);
            }
            return Arrays.copyOf(out, n);
        }

        /** HUF_readStats weight total + implied last weight, then X1 table fill. */
        private void buildTable(int[] weights) throws IOException {
            long total = 0;
            for (int w : weights) {
                if (w > 11) throw new IOException("huffman weight > 11");
                total += w == 0 ? 0 : 1L << (w - 1);
            }
            if (total == 0) throw new IOException("empty huffman weights");
            int maxBits = 64 - Long.numberOfLeadingZeros(total); // highbit(total)+1
            if (maxBits > 11) throw new IOException("huffman maxBits > 11");
            long rest = (1L << maxBits) - total;
            if (rest <= 0 || Long.bitCount(rest) != 1) {
                throw new IOException("huffman weight total is not a power of 2");
            }
            int lastWeight = 64 - Long.numberOfLeadingZeros(rest); // highbit(rest)+1

            int numSymbols = weights.length + 1;
            int[] all = Arrays.copyOf(weights, numSymbols);
            all[numSymbols - 1] = lastWeight;

            int tableSize = 1 << maxBits;
            symTable = new int[tableSize];
            bitsTable = new int[tableSize];
            int pos = 0;
            for (int w = 1; w <= maxBits; w++) {
                int len = 1 << (w - 1);
                int nbBits = maxBits + 1 - w;
                for (int s = 0; s < numSymbols; s++) {
                    if (all[s] != w) continue;
                    for (int i = 0; i < len; i++) {
                        symTable[pos] = s;
                        bitsTable[pos] = nbBits;
                        pos++;
                    }
                }
            }
            if (pos != tableSize) throw new IOException("huffman table incomplete");
            dtLog = maxBits;
            hasTable = true;
        }

        void decodeStreams(byte[] data, int p, int streamsSize, int regeneratedSize, boolean fourStreams)
                throws IOException {
            if (literals.length < regeneratedSize) literals = new byte[regeneratedSize];
            if (regeneratedSize == 0) return;
            if (!fourStreams) {
                BackwardBits bits = new BackwardBits(Arrays.copyOfRange(data, p, p + streamsSize));
                decodeOneStream(bits, 0, regeneratedSize);
            } else {
                if (streamsSize < 6) throw new IOException("4-stream literals too small");
                int s1 = (data[p] & 0xff) | ((data[p + 1] & 0xff) << 8);
                int s2 = (data[p + 2] & 0xff) | ((data[p + 3] & 0xff) << 8);
                int s3 = (data[p + 4] & 0xff) | ((data[p + 5] & 0xff) << 8);
                int s4 = streamsSize - 6 - s1 - s2 - s3;
                if (s1 < 1 || s2 < 1 || s3 < 1 || s4 < 1) throw new IOException("bad huffman jump table");
                int segment = (regeneratedSize + 3) / 4;
                int o = 0;
                o += decodeOneStream(new BackwardBits(slice(data, p + 6, s1)), o, segment);
                o += decodeOneStream(new BackwardBits(slice(data, p + 6 + s1, s2)), o, segment);
                o += decodeOneStream(new BackwardBits(slice(data, p + 6 + s1 + s2, s3)), o, segment);
                o += decodeOneStream(new BackwardBits(slice(data, p + 6 + s1 + s2 + s3, s4)), o,
                        regeneratedSize - 3 * segment);
                if (o != regeneratedSize) throw new IOException("huffman streams total mismatch");
            }
        }

        private int decodeOneStream(BackwardBits bits, int outOff, int count) throws IOException {
            for (int i = 0; i < count; i++) {
                int v = bits.peek(dtLog);
                int sym = symTable[v];
                bits.consume(bitsTable[v]);
                literals[outOff + i] = (byte) sym;
            }
            return count;
        }

        private static byte[] slice(byte[] a, int off, int len) {
            return Arrays.copyOfRange(a, off, off + len);
        }
    }

    // ============================================================ sequences

    static final class SeqTables {
        FseTable ll, of, ml;
        long[] reps = new long[]{1, 4, 8}; // frame-wide repeat-offset history
        boolean repsInitialized = false;
    }

    static final class Seqs {
        int count;
        long[] offsetValue;
        int[] litLength;
        int[] matchLength;
    }

    static final int[] LL_BITS = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12,
            13, 14, 15, 16
    };
    static final int[] LL_BASELINE = {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
            16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096,
            8192, 16384, 32768, 65536
    };
    static final int[] ML_BITS = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11,
            12, 13, 14, 15, 16
    };
    static final int[] ML_BASELINE = {
            3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
            19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
            35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051,
            4099, 8195, 16387, 32771, 65539
    };

    private static Seqs parseSequences(byte[] block, int p, int blockEnd, SeqTables st)
            throws IOException {
        Seqs seqs = new Seqs();
        int b0 = block[p] & 0xff;
        int n;
        if (b0 < 128) {
            n = b0;
            p += 1;
        } else if (b0 < 255) {
            n = ((b0 - 0x80) << 8) + (block[p + 1] & 0xff);
            p += 2;
        } else {
            n = (block[p + 1] & 0xff) + ((block[p + 2] & 0xff) << 8) + 0x7F00;
            p += 3;
        }
        seqs.count = n;
        if (n == 0) return seqs;

        int modes = block[p++] & 0xff;
        int llMode = (modes >> 6) & 3;
        int ofMode = (modes >> 4) & 3;
        int mlMode = (modes >> 2) & 3;

        int[] off = new int[]{p};
        st.ll = readSeqTable(block, off, llMode, st, 0);
        st.of = readSeqTable(block, off, ofMode, st, 1);
        st.ml = readSeqTable(block, off, mlMode, st, 2);
        p = off[0];

        BackwardBits bits = new BackwardBits(Arrays.copyOfRange(block, p, blockEnd));
        int llState = bits.read(st.ll.accuracyLog);
        int ofState = bits.read(st.of.accuracyLog);
        int mlState = bits.read(st.ml.accuracyLog);

        seqs.offsetValue = new long[n];
        seqs.litLength = new int[n];
        seqs.matchLength = new int[n];

        for (int i = 0; i < n; i++) {
            int llCode = st.ll.symbol[llState];
            int ofCode = st.of.symbol[ofState];
            int mlCode = st.ml.symbol[mlState];

            long ofValue = (1L << ofCode) + bits.read(ofCode);
            int mlValue = ML_BASELINE[mlCode] + bits.read(ML_BITS[mlCode]);
            int llValue = LL_BASELINE[llCode] + bits.read(LL_BITS[llCode]);

            seqs.litLength[i] = llValue;
            seqs.matchLength[i] = mlValue;
            seqs.offsetValue[i] = ofValue;

            if (i != n - 1) {
                llState = st.ll.newStateBase[llState] + bits.read(st.ll.nbBits[llState]);
                mlState = st.ml.newStateBase[mlState] + bits.read(st.ml.nbBits[mlState]);
                ofState = st.of.newStateBase[ofState] + bits.read(st.of.nbBits[ofState]);
            }
        }
        if (!bits.fullyConsumed()) throw new IOException("sequence bitstream not fully consumed");
        return seqs;
    }

    private static final int WHICH_LL = 0, WHICH_OF = 1, WHICH_ML = 2;

    /** mode: 0=predefined 1=RLE 2=FSE 3=repeat. which: 0=LL 1=OF 2=ML. */
    private static FseTable readSeqTable(byte[] block, int[] off, int mode, SeqTables st, int which)
            throws IOException {
        int p = off[0];
        FseTable t;
        switch (mode) {
            case 0: {
                if (which == WHICH_LL) t = buildFseTable(LL_DEFAULT, LL_DEFAULT.length - 1, 6);
                else if (which == WHICH_OF) t = buildFseTable(OF_DEFAULT, OF_DEFAULT.length - 1, 5);
                else t = buildFseTable(ML_DEFAULT, ML_DEFAULT.length - 1, 6);
                break;
            }
            case 1: {
                t = new FseTable();
                t.accuracyLog = 0;
                t.symbol = new int[]{block[p++] & 0xff};
                t.newStateBase = new int[]{0};
                t.nbBits = new int[]{0};
                break;
            }
            case 2: {
                int maxLog = which == WHICH_OF ? 8 : 9;
                int maxSym = which == WHICH_LL ? 35 : which == WHICH_OF ? 31 : 52;
                int[] consumed = new int[1];
                t = readFseTable(block, p, consumed, maxLog, maxSym);
                p += consumed[0];
                break;
            }
            default: {
                FseTable prev = which == WHICH_LL ? st.ll : which == WHICH_OF ? st.of : st.ml;
                if (prev == null) throw new IOException("repeat mode without previous table");
                t = prev;
                break;
            }
        }
        off[0] = p;
        return t;
    }

    // ================================================================ xxh64

    static final class Xxh64 {
        private static final long P1 = 0x9E3779B185EBCA87L, P2 = 0xC2B2AE3D27D4EB4FL,
                P3 = 0x165667B19E3779F9L, P4 = 0x85EBCA77C2B2AE63L, P5 = 0x27D4EB2F165667C5L;
        private long v1 = P1 + P2, v2 = P2, v3 = 0, v4 = -P1; // seed 0: v4 = seed - P1
        private long stripeBytes = 0;
        private final byte[] buf = new byte[32];
        private int bufLen = 0;

        void update(byte b) {
            buf[bufLen++] = b;
            if (bufLen == 32) {
                processStripes(buf, 0);
                stripeBytes += 32;
                bufLen = 0;
            }
        }

        void update(byte[] data, int off, int len) {
            if (bufLen > 0) {
                int take = Math.min(32 - bufLen, len);
                System.arraycopy(data, off, buf, bufLen, take);
                bufLen += take;
                off += take;
                len -= take;
                if (bufLen == 32) {
                    processStripes(buf, 0);
                    stripeBytes += 32;
                    bufLen = 0;
                }
            }
            while (len >= 32) {
                processStripes(data, off);
                stripeBytes += 32;
                off += 32;
                len -= 32;
            }
            if (len > 0) {
                System.arraycopy(data, off, buf, 0, len);
                bufLen = len;
            }
        }

        private void processStripes(byte[] d, int off) {
            v1 = round64(v1, le64(d, off));
            v2 = round64(v2, le64(d, off + 8));
            v3 = round64(v3, le64(d, off + 16));
            v4 = round64(v4, le64(d, off + 24));
        }

        long getValue() {
            long bytes = stripeBytes + bufLen;
            long h;
            if (bytes < 32) {
                h = P5; // seed(0) + PRIME64_5; length is added once, below
            } else {
                h = Long.rotateLeft(v1, 1) + Long.rotateLeft(v2, 7)
                        + Long.rotateLeft(v3, 12) + Long.rotateLeft(v4, 18);
                h = mergeRound(h, v1);
                h = mergeRound(h, v2);
                h = mergeRound(h, v3);
                h = mergeRound(h, v4);
            }
            int i = 0;
            h += bytes; // total length folds in before remaining-lane mixing
            for (; i + 8 <= bufLen; i += 8) {
                h ^= round64(0, le64(buf, i));
                h = Long.rotateLeft(h, 27) * P1 + P4;
            }
            if (i + 4 <= bufLen) {
                h ^= (le32(buf, i) & 0xffffffffL) * P1;
                h = Long.rotateLeft(h, 23) * P2 + P3;
                i += 4;
            }
            for (; i < bufLen; i++) {
                h ^= (buf[i] & 0xffL) * P5;
                h = Long.rotateLeft(h, 11) * P1;
            }
            h ^= h >>> 33;
            h *= P2;
            h ^= h >>> 29;
            h *= P3;
            h ^= h >>> 32;
            return h;
        }

        private static long round64(long acc, long input) {
            acc += input * P2;
            acc = Long.rotateLeft(acc, 31);
            acc *= P1;
            return acc;
        }

        private static long mergeRound(long acc, long val) {
            val = round64(0, val);
            acc ^= val;
            acc = acc * P1 + P4;
            return acc;
        }

        private static long le64(byte[] b, int off) {
            return (b[off] & 0xffL) | ((b[off + 1] & 0xffL) << 8) | ((b[off + 2] & 0xffL) << 16)
                    | ((b[off + 3] & 0xffL) << 24) | ((b[off + 4] & 0xffL) << 32)
                    | ((b[off + 5] & 0xffL) << 40) | ((b[off + 6] & 0xffL) << 48)
                    | ((b[off + 7] & 0xffL) << 56);
        }

        private static int le32(byte[] b, int off) {
            return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8)
                    | ((b[off + 2] & 0xff) << 16) | ((b[off + 3] & 0xff) << 24);
        }
    }

    // =============================================================== helpers

    private static long readLE24(InputStream in) throws IOException {
        byte[] b = new byte[3];
        readFully(in, b);
        return (b[0] & 0xffL) | ((b[1] & 0xffL) << 8) | ((b[2] & 0xffL) << 16);
    }

    private static long readLE32(InputStream in) throws IOException {
        byte[] b = new byte[4];
        readFully(in, b);
        return (b[0] & 0xffL) | ((b[1] & 0xffL) << 8) | ((b[2] & 0xffL) << 16) | ((b[3] & 0xffL) << 24);
    }

    private static long readLE(InputStream in, int len) throws IOException {
        byte[] b = new byte[len];
        readFully(in, b);
        long v = 0;
        for (int i = len - 1; i >= 0; i--) v = (v << 8) | (b[i] & 0xffL);
        return v;
    }

    private static long readLE(byte[] data, int off, int len) {
        long v = 0;
        for (int i = len - 1; i >= 0; i--) v = (v << 8) | (data[off + i] & 0xffL);
        return v;
    }

    private static void readFully(InputStream in, byte[] buf) throws IOException {
        int off = 0;
        while (off < buf.length) {
            int n = in.read(buf, off, buf.length - off);
            if (n < 0) throw new EOFException("truncated zstd stream");
            off += n;
        }
    }
}
