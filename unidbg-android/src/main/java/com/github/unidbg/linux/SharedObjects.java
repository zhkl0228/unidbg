package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.GuestProcesses;
import net.fornwall.jelf.ElfSegment;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.LongStream;
import java.util.stream.Stream;

/**
 * What the linker of Android 16 has in its own memory of the libraries that are loaded, for native code that looks there,
 * as Frida does: the list of soinfo, and r_debug, the one for debuggers. The structures are those of linker_soinfo.h and
 * link.h in android-16.0.0_r1, the addresses those in the linker64 of the resources.
 * <p>
 * An soinfo tells neither which libraries need which, nor the file by its number.
 */
final class SharedObjects {

    /**
     * Variables of the linker.
     */
    static final int R_DEBUG = 0x190be0;
    static final int R_DEBUG_TAIL = 0x1a3580;
    static final int SOLIST = 0x1abd78, SOMAIN = 0x1abd80, SONEXT = 0x1abd70;

    /**
     * void notify_gdb_of_libraries(), which calls the empty function rtld_db_dlactivity before and after a change of the
     * list: a debugger has a breakpoint there, and Frida its hook.
     */
    static final int NOTIFY_GDB_OF_LIBRARIES = 0x101f38;
    static final int DL_ACTIVITY = 0x4d064;
    private static final int RET = 0xd65f03c0;

    private static final int R_DEBUG_MAP = 8;

    private static final int SOINFO_SIZE = 0x300; // rounded up
    private static final int SOINFO_NEXT = 40;
    private static final int SOINFO_LINK_MAP = 208;
    private static final int LINK_MAP_NEXT = 24, LINK_MAP_PREV = 32;

    private static final int FLAG_LINKED = 1;
    private static final int FLAG_EXE = 4;
    private static final int FLAG_LINKER = 0x10;
    private static final int FLAG_GNU_HASH = 0x40;
    private static final int FLAG_IMAGE_LINKED = 0x100;
    private static final int FLAG_NEW_SOINFO = 0x40000000;

    private static final int RTLD_GLOBAL = 0x100;

    private static final int DT_DEBUG = 21;

    private static final int BLOCK_SIZE = 0x10000; // of what is mapped at once

    private final Emulator<?> emulator;
    private final AndroidElfLoader loader;
    private final LinuxModule linker;
    private final long begin, end;
    private final Set<Long> blocks = new TreeSet<>(); // of all processes

    /**
     * @param begin where the memory for the soinfo is, as long as there is room
     */
    SharedObjects(Emulator<?> emulator, AndroidElfLoader loader, LinuxModule linker, long begin, long end) {
        this.emulator = emulator;
        this.loader = loader;
        this.linker = linker;
        this.begin = begin;
        this.end = end;
    }

    private UnidbgPointer pointer(long address) {
        return Objects.requireNonNull(UnidbgPointer.pointer(emulator, address));
    }

    private UnidbgPointer variable(int offset) {
        return pointer(linker.base + offset);
    }

    /**
     * @return where the main program has to have the address of r_debug
     */
    private long getDebugger() {
        return linker.base + R_DEBUG;
    }

    /**
     * Appends a library that is relocated.
     *
     * @param program whether it is the main program, which debuggers have first
     */
    void add(LinuxModule module, boolean program) throws IOException {
        beforeChange();
        UnidbgPointer soinfo = allocate();
        soinfo.write(create(module, soinfo.peer, program));
        module.setSharedObject(soinfo.peer);

        UnidbgPointer last = variable(SONEXT).getPointer(0);
        (last == null ? variable(SOLIST) : last.share(SOINFO_NEXT)).setPointer(0, soinfo);
        variable(SONEXT).setPointer(0, soinfo);

        UnidbgPointer map = soinfo.share(SOINFO_LINK_MAP, 0), first = variable(R_DEBUG + R_DEBUG_MAP), tail = variable(R_DEBUG_TAIL);
        if (program) {
            variable(SOMAIN).setPointer(0, soinfo);
            link(map, first.getPointer(0));
            first.setPointer(0, map);
        } else {
            link(tail.getPointer(0), map);
            tail.setPointer(0, map);
            if (first.getPointer(0) == null) {
                first.setPointer(0, map);
            }
        }
    }

    private static void link(UnidbgPointer map, UnidbgPointer next) {
        if (map != null) {
            map.setPointer(LINK_MAP_NEXT, next);
        }
        if (next != null) {
            next.setPointer(LINK_MAP_PREV, map);
        }
    }

    /**
     * Takes a library out of both lists.
     */
    void remove(LinuxModule module) {
        beforeChange();
        UnidbgPointer soinfo = pointer(module.getSharedObject()), next = soinfo.getPointer(SOINFO_NEXT);
        UnidbgPointer last = variable(SOLIST).getPointer(0); // the linker, which never goes
        while (last.getPointer(SOINFO_NEXT).peer != soinfo.peer) {
            last = last.getPointer(SOINFO_NEXT);
        }
        last.setPointer(SOINFO_NEXT, next);
        if (next == null) {
            variable(SONEXT).setPointer(0, last);
        }

        UnidbgPointer map = soinfo.share(SOINFO_LINK_MAP, 0), before = map.getPointer(LINK_MAP_PREV), behind = map.getPointer(LINK_MAP_NEXT);
        link(before, behind);
        if (before == null) {
            variable(R_DEBUG + R_DEBUG_MAP).setPointer(0, behind);
            if (behind != null) {
                behind.setPointer(LINK_MAP_PREV, null);
            }
        }
        if (behind == null) {
            variable(R_DEBUG_TAIL).setPointer(0, before);
        }
    }

    /**
     * @return the function to call after a change, 0 when nobody is there to notice it
     */
    long getNotifier() {
        return variable(DL_ACTIVITY).getInt(0) == RET ? 0 : linker.base + NOTIFY_GDB_OF_LIBRARIES;
    }

    /**
     * Only the linker writes to this memory, which is read-only, so another process may have the same one so far.
     */
    private void beforeChange() {
        GuestProcesses processes = emulator.getThreadDispatcher().getProcesses();
        getBlocks().forEach(block -> processes.beforeChange(block, block + BLOCK_SIZE));
    }

    /**
     * @return those that the current process has
     */
    private Stream<Long> getBlocks() {
        return blocks.stream().filter(loader::isLinkerMemory);
    }

    private UnidbgPointer allocate() {
        Set<Long> used = loader.getModules().stream().map(LinuxModule::getSharedObject).collect(Collectors.toSet());
        return pointer(getBlocks().flatMap(block -> LongStream.range(0, BLOCK_SIZE / SOINFO_SIZE).mapToObj(i -> block + i * SOINFO_SIZE))
                .filter(soinfo -> !used.contains(soinfo)).findFirst().orElseGet(this::mapBlock));
    }

    private long mapBlock() {
        long block = loader.mapLinkerMemory(begin, end, BLOCK_SIZE);
        blocks.add(block);
        return block;
    }

    private byte[] create(LinuxModule module, long soinfo, boolean program) throws IOException {
        ByteBuffer buffer = ByteBuffer.allocate(SOINFO_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        UnidbgPointer path = module.createPathMemory(emulator);
        long dynamic = 0;
        for (int i = 0; i < module.elfFile.num_ph; i++) {
            ElfSegment ph = module.elfFile.getProgramHeader(i);
            if (ph.type == ElfSegment.PT_DYNAMIC) {
                dynamic = module.base + ph.virtual_address;
            }
        }

        int flags = FLAG_NEW_SOINFO | FLAG_LINKED | FLAG_IMAGE_LINKED | (program ? FLAG_EXE : 0) | (module == linker ? FLAG_LINKER : 0);
        buffer.putLong(0, module.getHeadersAddress());
        buffer.putLong(8, module.elfFile.num_ph);
        buffer.putLong(16, module.getBaseHeader());
        buffer.putLong(24, module.base + module.size - module.getBaseHeader());
        buffer.putLong(32, dynamic);
        buffer.putLong(200, 1); // ref_count_
        buffer.putLong(SOINFO_LINK_MAP, module.base);
        buffer.putLong(SOINFO_LINK_MAP + 8, path.peer);
        buffer.putLong(SOINFO_LINK_MAP + 16, dynamic);
        buffer.put(248, (byte) 1); // constructors_called: unidbg does it
        buffer.putLong(256, module.base);
        buffer.putInt(268, SOINFO_VERSION);
        buffer.putInt(312, program ? RTLD_GLOBAL : 0);
        buffer.putLong(368, soinfo); // local_group_root_
        putString(buffer, 392, module.name, null);
        putString(buffer, 416, module.getLinkerPath(emulator), path);
        buffer.putInt(480, BionicLinker.SDK); // target_sdk_version_
        if (dynamic != 0) {
            flags |= putDynamicSection(buffer, module.base, pointer(dynamic), program);
        }
        buffer.putInt(48, flags);
        return buffer.array();
    }

    private static final int SOINFO_VERSION = 6;

    /**
     * Writes a std::string of libc++, which has up to 22 characters in itself.
     *
     * @param memory where the string is already, null for memory of its own
     */
    private void putString(ByteBuffer buffer, int offset, String string, UnidbgPointer memory) {
        byte[] bytes = string.getBytes(StandardCharsets.UTF_8);
        if (bytes.length <= 22) {
            buffer.put(offset, (byte) (bytes.length << 1));
            for (int i = 0; i < bytes.length; i++) {
                buffer.put(offset + 1 + i, bytes[i]);
            }
        } else {
            buffer.putLong(offset, ARM.alignSize(bytes.length + 1, 16) | 1);
            buffer.putLong(offset + 8, bytes.length);
            buffer.putLong(offset + 16, (memory == null ? emulator.getSvcMemory().writeStackString(string) : memory).peer);
        }
    }

    /**
     * @return the flags that it adds
     */
    private int putDynamicSection(ByteBuffer buffer, long base, UnidbgPointer dynamic, boolean program) {
        int flags = 0;
        for (UnidbgPointer entry = dynamic; entry.getLong(0) != 0; entry = entry.share(16, 0)) {
            long value = entry.getLong(8), address = base + value;
            switch ((int) entry.getLong(0)) {
                case DT_DEBUG:
                    if (program) {
                        entry.setLong(8, getDebugger());
                    }
                    break;
                case 5: // DT_STRTAB
                    buffer.putLong(56, address);
                    break;
                case 6: // DT_SYMTAB
                    buffer.putLong(64, address);
                    break;
                case 4: { // DT_HASH
                    UnidbgPointer hash = pointer(address);
                    int buckets = hash.getInt(0);
                    buffer.putLong(72, buckets);
                    buffer.putLong(80, hash.getInt(4));
                    buffer.putLong(88, address + 8);
                    buffer.putLong(96, address + 8 + buckets * 4L);
                    break;
                }
                case 0x6ffffef5: { // DT_GNU_HASH
                    UnidbgPointer hash = pointer(address);
                    int buckets = hash.getInt(0), firstSymbol = hash.getInt(4), words = hash.getInt(8);
                    long bucket = address + 16 + words * 8L;
                    buffer.putLong(328, buckets);
                    buffer.putLong(336, bucket);
                    buffer.putLong(344, bucket + (buckets - firstSymbol) * 4L);
                    buffer.putInt(352, words - 1);
                    buffer.putInt(356, hash.getInt(12));
                    buffer.putLong(360, address + 16);
                    flags |= FLAG_GNU_HASH;
                    break;
                }
                case 23: // DT_JMPREL
                    buffer.putLong(104, address);
                    break;
                case 2: // DT_PLTRELSZ
                    buffer.putLong(112, value / 24);
                    break;
                case 7: // DT_RELA
                    buffer.putLong(120, address);
                    break;
                case 8: // DT_RELASZ
                    buffer.putLong(128, value / 24);
                    break;
                case 32: // DT_PREINIT_ARRAY
                    buffer.putLong(136, address);
                    break;
                case 33: // DT_PREINIT_ARRAYSZ
                    buffer.putLong(144, value / 8);
                    break;
                case 25: // DT_INIT_ARRAY
                    buffer.putLong(152, address);
                    break;
                case 27: // DT_INIT_ARRAYSZ
                    buffer.putLong(160, value / 8);
                    break;
                case 26: // DT_FINI_ARRAY
                    buffer.putLong(168, address);
                    break;
                case 28: // DT_FINI_ARRAYSZ
                    buffer.putLong(176, value / 8);
                    break;
                case 12: // DT_INIT
                    buffer.putLong(184, address);
                    break;
                case 13: // DT_FINI
                    buffer.putLong(192, address);
                    break;
                case 10: // DT_STRSZ
                    buffer.putLong(320, value);
                    break;
                case 0x6ffffffb: // DT_FLAGS_1
                    buffer.putInt(316, (int) value);
                    break;
                case 0x6ffffff0: // DT_VERSYM
                    buffer.putLong(440, address);
                    break;
                default: // what is for relocations and versions only, which are done
                    break;
            }
        }
        return flags;
    }

}
