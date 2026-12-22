package com.github.unidbg.ktr;

import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Binary layout of a <a href="https://github.com/SoyBeanMilkx/KernelTrace">KernelTrace</a> .ktr file,
 * as written by ktrace and read by Cortex (user/src/trailer.c and cortex/core/src/format there).
 * <p>
 * The file starts as version 1: a 416-byte header followed by records, readable on its own.
 * {@link #finish} appends the trailer (TLVs plus a 32-byte footer) and only then switches the
 * header to version 2, the same order ktrace uses, so an interrupted trace is still a valid v1 file.
 */
class KtrOutput implements Closeable {

    static final int REG_COUNT = 33;
    static final long ALL_REGS_MASK = (1L << REG_COUNT) - 1;

    static final int REC_FULL_REGS = 1;
    static final int REC_EXT_RETURN = 1 << 2;
    static final int REC_FUNC_RETURN = 1 << 5;

    static final int CFG_NO_SNAP = 1 << 5;
    static final int CFG_NO_VEC = 1 << 8;

    private static final int FILE_MAGIC = 0x4652544b;
    private static final int FILE_VERSION_V1 = 1;
    private static final int FILE_VERSION_V2 = 2;
    private static final int HEADER_SIZE = 416;
    private static final int MODULE_NAME_SIZE = 128;
    private static final int RECORD_HEADER_SIZE = 40;
    private static final int MAX_RECORD_SIZE = RECORD_HEADER_SIZE + REG_COUNT * 8;

    private static final int TRAILER_MAGIC = 0x5452544b;
    private static final int TRAILER_VERSION = 1;
    private static final int TRAILER_FOOTER_SIZE = 32;
    private static final int TLV_HEADER_SIZE = 8;
    private static final int TLV_META = 1;
    private static final int TLV_MAPS = 2;

    /**
     * struct kt_trailer_meta including vec_missing.
     */
    private static final int META_SIZE = 112;
    private static final int RESULT_STATUS = 1;
    private static final int RESULT_ACCOUNTING = 1 << 1;
    private static final int STOP_REQUEST = 1;

    private final RandomAccessFile file;
    private final ByteBuffer buffer = ByteBuffer.allocate(1 << 20).order(ByteOrder.LITTLE_ENDIAN);
    private long bodyBytes;

    /**
     * @param ranges {start, end} pairs, end exclusive; the header has room for 16
     */
    KtrOutput(File file, int pid, long moduleBase, long entryPc, String moduleName, List<long[]> ranges) throws IOException {
        byte[] name = moduleName.getBytes(StandardCharsets.UTF_8);
        if (name.length >= MODULE_NAME_SIZE) {
            throw new IllegalArgumentException("Module name longer than " + (MODULE_NAME_SIZE - 1) + " bytes: " + moduleName);
        }
        ByteBuffer header = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        header.putInt(FILE_MAGIC);
        header.putInt(FILE_VERSION_V1);
        header.putInt(pid);
        header.putInt(ranges.size());
        header.putLong(moduleBase);
        header.putLong(entryPc);
        header.put(name);
        header.position(0xa0);
        for (long[] range : ranges) {
            header.putLong(range[0]);
            header.putLong(range[1]);
        }
        this.file = new RandomAccessFile(file, "rw");
        this.file.setLength(0);
        this.file.write(header.array());
    }

    /**
     * @param regs x0-x30, sp, nzcv; only the registers selected by regMask are written
     */
    void writeRecord(long timestamp, long pc, long regMask, int tid, int insn, int flags, int invocationId, long[] regs) throws IOException {
        if (buffer.remaining() < MAX_RECORD_SIZE) {
            flush();
        }
        int start = buffer.position();
        buffer.putLong(timestamp);
        buffer.putLong(pc);
        buffer.putLong(regMask);
        buffer.putInt(tid);
        buffer.putInt(insn);
        buffer.putShort((short) 0); // cpu
        buffer.putShort((short) flags);
        buffer.putInt(invocationId);
        for (int i = 0; i < REG_COUNT; i++) {
            if ((regMask & (1L << i)) != 0) {
                buffer.putLong(regs[i]);
            }
        }
        bodyBytes += buffer.position() - start;
    }

    /**
     * Appends the META and MAPS trailer entries and marks the file as version 2.
     *
     * @param maps /proc/pid/maps style text
     */
    void finish(long totalSteps, long extSkips, int cfgFlags, String maps) throws IOException {
        flush();
        long trailerOffset = HEADER_SIZE + bodyBytes;

        ByteBuffer meta = ByteBuffer.allocate(META_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        meta.putLong(1000000000L); // cntfrq: timestamps are System.nanoTime()
        meta.putLong(totalSteps);
        meta.putLong(0); // dropped_records
        meta.putLong(0); // atomic_skips
        meta.putLong(extSkips);
        meta.putInt(cfgFlags);
        meta.putInt(0); // snap_read_errors
        meta.putLong(0); // dropped_snap
        meta.putLong(bodyBytes); // produced_bytes
        meta.putLong(bodyBytes); // written_bytes
        meta.putLong(0); // slot_failures
        meta.putLong(0); // record_errors
        meta.putLong(0); // loop_breaks
        meta.putInt(STOP_REQUEST);
        meta.putInt(RESULT_STATUS | RESULT_ACCOUNTING);
        meta.putLong(0); // vec_missing
        byte[] mapsBytes = maps.getBytes(StandardCharsets.UTF_8);

        int tlvBytes = TLV_HEADER_SIZE + META_SIZE + TLV_HEADER_SIZE + mapsBytes.length;
        ByteBuffer trailer = ByteBuffer.allocate(tlvBytes + TRAILER_FOOTER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        trailer.putInt(TLV_META).putInt(META_SIZE).put(meta.array());
        trailer.putInt(TLV_MAPS).putInt(mapsBytes.length).put(mapsBytes);
        trailer.putLong(trailerOffset);
        trailer.putLong(tlvBytes + TRAILER_FOOTER_SIZE);
        trailer.putInt(2); // tlv_count
        trailer.putInt(0); // flags
        trailer.putInt(TRAILER_MAGIC);
        trailer.putInt(TRAILER_VERSION);
        file.write(trailer.array());

        file.seek(4);
        file.write(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(FILE_VERSION_V2).array());
    }

    private void flush() throws IOException {
        file.write(buffer.array(), 0, buffer.position());
        buffer.clear();
    }

    @Override
    public void close() throws IOException {
        file.close();
    }
}
