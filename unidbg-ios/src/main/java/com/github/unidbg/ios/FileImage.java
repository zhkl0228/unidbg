package com.github.unidbg.ios;

import com.github.unidbg.spi.LibraryFile;
import io.kaitai.MachO;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

/**
 * An image as its file holds it, read at the addresses the file gives, before the image slides. A pointer there is
 * what dyld fixes up on load: with dyld info a rebase holds its target and a bind is named by the bind opcodes; with
 * chained fixups a rebase encodes its target and a bind the import it binds, each with the next fixup of the chain.
 */
public final class FileImage {

    private final MachOModule module;
    /** Of an image in the dyld shared cache, whose pointers may lead into other images of it. */
    private final DyldSharedCache cache;
    private final ByteBuffer buffer;

    /** The address of the mach header: the targets of some chained formats are offsets from it. */
    private final long headerAddress;

    /** The DYLD_CHAINED_PTR_* of the image, 0 with dyld info. */
    private final int pointerFormat;
    /** The file offsets of the imports and of their names, with chained fixups. */
    private final int importsOffset, symbolsOffset;

    public FileImage(MachOModule module) {
        this.module = module;
        LibraryFile libraryFile = module.getLibraryFile();
        this.cache = libraryFile instanceof SharedCacheImage ? ((SharedCacheImage) libraryFile).cache : null;
        this.buffer = module.buffer.duplicate().order(ByteOrder.LITTLE_ENDIAN);
        this.headerAddress = module.machHeader - module.base;

        MachO.LinkeditDataCommand chainedFixups = module.chainedFixups;
        if (chainedFixups == null) {
            pointerFormat = 0;
            importsOffset = 0;
            symbolsOffset = 0;
            return;
        }
        int header = (int) chainedFixups.dataOff(); // dyld_chained_fixups_header
        int importsFormat = buffer.getInt(header + 20);
        if (importsFormat != FixupChains.DYLD_CHAINED_IMPORT) {
            throw new UnsupportedOperationException("imports_format=" + importsFormat + " in " + module.name);
        }
        importsOffset = header + buffer.getInt(header + 8);
        symbolsOffset = header + buffer.getInt(header + 12);
        int startsInImage = header + buffer.getInt(header + 4);
        int format = 0;
        for (int i = 0, count = buffer.getInt(startsInImage); i < count && format == 0; i++) {
            int startsInSegment = buffer.getInt(startsInImage + 4 + 4 * i);
            if (startsInSegment != 0) { // The loader checked that every segment has the same format
                format = buffer.getShort(startsInImage + startsInSegment + 6) & 0xffff;
            }
        }
        switch (format) {
            case FixupChains.DYLD_CHAINED_PTR_64:
            case FixupChains.DYLD_CHAINED_PTR_64_OFFSET:
            case FixupChains.DYLD_CHAINED_PTR_ARM64E:
            case FixupChains.DYLD_CHAINED_PTR_ARM64E_USERLAND24:
                pointerFormat = format;
                break;
            default:
                throw new UnsupportedOperationException("pointer_format=" + format + " in " + module.name);
        }
    }

    /**
     * @return the file with this address, from there on
     */
    private ByteBuffer getBuffer(long address) {
        return cache == null ? getBuffer(module.virtualMemoryAddressToFileOffset(address)) : cache.getBuffer(address);
    }

    private ByteBuffer getBuffer(int offset) {
        ByteBuffer buffer = this.buffer.duplicate().order(ByteOrder.LITTLE_ENDIAN);
        buffer.position(offset);
        return buffer;
    }

    public int readInt(long address) {
        return getBuffer(address).getInt();
    }

    public long readLong(long address) {
        return getBuffer(address).getLong();
    }

    public String readCString(long address) {
        return readCString(getBuffer(address));
    }

    private static String readCString(ByteBuffer buffer) {
        int begin = buffer.position(), end = begin;
        while (buffer.get(end) != 0) {
            end++;
        }
        byte[] data = new byte[end - begin];
        buffer.get(data);
        return new String(data, StandardCharsets.UTF_8);
    }

    /**
     * @param method in a list that the builder of a dyld shared cache has made, whose first member leads to its name
     */
    public String readMethodName(long method) {
        SharedCacheLoader loader = (SharedCacheLoader) module.loader;
        long base = loader.getLibraryVersion() < 15 ? method : loader.getObjcOptimizations().selectorBase;
        return readCString(base + readInt(method));
    }

    /** The target of the rebase at the address. */
    public long readRebase(long address) {
        long raw = readLong(address);
        if (cache != null) {
            return cache.decodePointer(address, raw);
        }
        if (pointerFormat == 0) {
            return raw;
        }
        if (isBind(raw)) {
            throw new IllegalStateException(String.format("A bind where a rebase is expected at 0x%x in %s: 0x%016x", address, module.name, raw));
        }
        if (isPtr64Format()) {
            // dyld_chained_ptr_64_rebase: target 36, high8 8, reserved 7, next 12, bind 1
            long target = ((raw >>> 36 & 0xff) << 56) | (raw & 0xfffffffffL);
            return pointerFormat == FixupChains.DYLD_CHAINED_PTR_64 ? target : headerAddress + target;
        }
        if (raw < 0) { // dyld_chained_ptr_arm64e_auth_rebase: target 32 (an offset), diversity 16, addrDiv 1, key 2, next 11, bind 1, auth 1
            return headerAddress + (raw & 0xffffffffL);
        }
        // dyld_chained_ptr_arm64e_rebase: target 43, high8 8, next 11, bind 1, auth 1
        long target = ((raw >>> 43 & 0xff) << 56) | (raw & 0x7ffffffffffL);
        return pointerFormat == FixupChains.DYLD_CHAINED_PTR_ARM64E ? target : headerAddress + target;
    }

    /** The symbol bound at the address, or null for a rebase there. */
    public String readBind(long address) {
        if (cache != null) {
            return null; // the images are bound to each other already
        }
        if (pointerFormat == 0) {
            return module.findSymbolNameByAddress(module.base + address);
        }
        long raw = readLong(address);
        if (!isBind(raw)) {
            return null;
        }
        // dyld_chained_ptr_64_bind: ordinal 24, addend 8, reserved 19, next 12, bind 1
        // dyld_chained_ptr_arm64e_bind and _auth_bind: ordinal 16, or 24 in the 24 formats, first
        boolean ordinal24 = isPtr64Format() || pointerFormat == FixupChains.DYLD_CHAINED_PTR_ARM64E_USERLAND24;
        int ordinal = (int) (raw & (ordinal24 ? 0xffffff : 0xffff));
        int nameOffset = buffer.getInt(importsOffset + 4 * ordinal) >>> 9; // dyld_chained_import: lib_ordinal 8, weak_import 1, name_offset 23
        return readCString(getBuffer(symbolsOffset + nameOffset));
    }

    private boolean isPtr64Format() {
        return pointerFormat == FixupChains.DYLD_CHAINED_PTR_64 || pointerFormat == FixupChains.DYLD_CHAINED_PTR_64_OFFSET;
    }

    /** Whether the chained pointer is a bind: the top bit in the 64 formats, bit 62 in the arm64e ones. */
    private boolean isBind(long raw) {
        return isPtr64Format() ? raw < 0 : (raw >>> 62 & 1) != 0;
    }

}
