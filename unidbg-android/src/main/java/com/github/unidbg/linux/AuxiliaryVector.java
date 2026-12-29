package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.linux.syscall.Credentials;
import com.github.unidbg.pointer.UnidbgPointer;
import net.fornwall.jelf.ElfFile;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * With this the kernel tells a program of the CPU and of itself, on the stack and in /proc/self/auxv. An app has that of the
 * process that it was forked from, which root started. Only since Android 16 that and the linker are there, before it
 * nothing tells where they are.
 */
final class AuxiliaryVector {

    private static final int AT_NULL = 0;
    private static final int AT_PHDR = 3; // the program headers
    private static final int AT_PHENT = 4;
    private static final int AT_PHNUM = 5;
    private static final int AT_PAGESZ = 6;
    private static final int AT_BASE = 7; // the linker
    private static final int AT_FLAGS = 8;
    private static final int AT_ENTRY = 9;
    private static final int AT_UID = 11;
    private static final int AT_EUID = 12;
    private static final int AT_GID = 13;
    private static final int AT_EGID = 14;
    private static final int AT_PLATFORM = 15; // a pointer to the name of the CPU
    private static final int AT_HWCAP = 16;
    private static final int AT_CLKTCK = 17;
    private static final int AT_SECURE = 23;
    private static final int AT_RANDOM = 25; // a pointer to 16 bytes of randomness on the stack
    private static final int AT_HWCAP2 = 26;
    private static final int AT_EXECFN = 31; // a pointer to the path of the program

    private static final int MAX_ENTRIES = 19; // all of the above
    private static final int USER_HZ = 100;

    private final Emulator<?> emulator;
    private final Map<Integer, Long> values = new LinkedHashMap<>();
    private final UnidbgPointer pointer;

    private String executable;

    /**
     * @param stack where the program finds it, of the size that {@link #getMaxSize} gives
     */
    AuxiliaryVector(Emulator<?> emulator, UnidbgPointer stack, long hwcap, long hwcap2, UnidbgPointer random) {
        this.emulator = emulator;
        this.pointer = stack;
        Credentials credentials = ((AndroidSyscallHandler) emulator.getSyscallHandler()).getCredentials();
        values.put(AT_HWCAP, hwcap);
        values.put(AT_PAGESZ, (long) emulator.getPageSize());
        values.put(AT_CLKTCK, (long) USER_HZ);
        values.put(AT_FLAGS, 0L);
        values.put(AT_UID, (long) credentials.getUid());
        values.put(AT_EUID, (long) credentials.getUid());
        values.put(AT_GID, (long) credentials.getGid());
        values.put(AT_EGID, (long) credentials.getGid());
        values.put(AT_SECURE, 0L);
        values.put(AT_RANDOM, random.peer);
        values.put(AT_HWCAP2, hwcap2);
        write();
    }

    static int getMaxSize(Emulator<?> emulator) {
        return MAX_ENTRIES * 2 * emulator.getPointerSize();
    }

    void setPlatform(String platform) {
        values.put(AT_PLATFORM, writeString(platform));
        write();
    }

    /**
     * @param path of the program that the process runs
     */
    void setExecutable(String path) {
        this.executable = path;
        values.put(AT_EXECFN, writeString(path));
        write();
    }

    String getExecutable() {
        return executable;
    }

    /**
     * @param base where it is, 0 for a program that is linked statically
     */
    void setLinker(long base) {
        values.put(AT_BASE, base);
        write();
    }

    /**
     * @param base what is added to the addresses in the file
     */
    void setProgram(ElfFile file, long base, String path) throws IOException {
        values.put(AT_PHDR, base + file.getHeadersAddress());
        values.put(AT_PHENT, (long) file.ph_entry_size);
        values.put(AT_PHNUM, (long) file.num_ph);
        values.put(AT_ENTRY, base + file.entry_point);
        setExecutable(path);
    }

    private long writeString(String value) {
        return emulator.getSvcMemory().writeStackString(value).peer;
    }

    private void write() {
        byte[] bytes = getBytes();
        pointer.write(0, bytes, 0, bytes.length);
    }

    byte[] getBytes() {
        ByteBuffer buffer = ByteBuffer.allocate((values.size() + 1) * 2 * emulator.getPointerSize()).order(ByteOrder.LITTLE_ENDIAN);
        for (Map.Entry<Integer, Long> entry : values.entrySet()) {
            put(buffer, entry.getKey(), entry.getValue());
        }
        put(buffer, AT_NULL, 0);
        return buffer.array();
    }

    private void put(ByteBuffer buffer, long... entry) {
        for (long value : entry) {
            if (emulator.is64Bit()) {
                buffer.putLong(value);
            } else {
                buffer.putInt((int) value);
            }
        }
    }

}
