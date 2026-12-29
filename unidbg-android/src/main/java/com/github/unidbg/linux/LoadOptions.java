package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * What android_dlopen_ext can ask for: android_dlextinfo of dlext.h.
 */
final class LoadOptions {

    private static final Logger log = LoggerFactory.getLogger(LoadOptions.class);

    private static final int RESERVED_ADDRESS = 1;
    private static final int RESERVED_ADDRESS_HINT = 2;
    private static final int WRITE_RELRO = 4;
    private static final int USE_RELRO = 8;
    private static final int USE_LIBRARY_FD = 0x10;
    private static final int USE_LIBRARY_FD_OFFSET = 0x20;
    private static final int FORCE_LOAD = 0x40;
    private static final int USE_NAMESPACE = 0x200;
    private static final int VALID_FLAGS = 0x7ff; // also those that only Android 6 or only later ones have

    static final LoadOptions NONE = new LoadOptions(0, 0, 0, 0, 0, null);

    /**
     * @param info null for none
     */
    static LoadOptions read(Emulator<?> emulator, Pointer info, DynamicLinker linker) throws LinkerException {
        if (info == null) {
            return NONE;
        }
        int pointerSize = emulator.getPointerSize();
        long flags = info.getLong(0);
        if ((flags & ~VALID_FLAGS) != 0) {
            throw new LinkerException("invalid extended flags to android_dlopen_ext: 0x" + Long.toHexString(flags));
        }
        if ((flags & (USE_LIBRARY_FD | USE_LIBRARY_FD_OFFSET)) == USE_LIBRARY_FD_OFFSET) {
            throw new LinkerException("invalid extended flag combination (ANDROID_DLEXT_USE_LIBRARY_FD_OFFSET without ANDROID_DLEXT_USE_LIBRARY_FD): 0x" + Long.toHexString(flags));
        }
        if ((flags & (WRITE_RELRO | USE_RELRO)) != 0) {
            log.warn("The memory of the relocations of a library is not shared: flags=0x{}, LR={}", Long.toHexString(flags), emulator.getContext().getLRPointer());
        }
        Pointer rest = info.share(8 + pointerSize * 2L); // relro_fd, library_fd, library_fd_offset and library_namespace
        LinkerNamespace namespace = (flags & USE_NAMESPACE) == 0 ? null : linker.getNamespace(rest.getInt(16));
        return new LoadOptions((int) flags, getSize(emulator, info.share(8)), getSize(emulator, info.share(8 + pointerSize)), rest.getInt(4), rest.getLong(8), namespace);
    }

    private static long getSize(Emulator<?> emulator, Pointer pointer) {
        return emulator.is64Bit() ? pointer.getLong(0) : pointer.getInt(0) & 0xffffffffL;
    }

    private final int flags;
    final long reservedAddress;
    private final long reservedSize;
    final int fd;
    private final long offset;
    final LinkerNamespace namespace;

    /**
     * @param namespace that the library belongs to, null for that of the system
     */
    private LoadOptions(int flags, long reservedAddress, long reservedSize, int fd, long offset, LinkerNamespace namespace) {
        this.flags = flags;
        this.reservedAddress = reservedAddress;
        this.reservedSize = reservedSize;
        this.fd = fd;
        this.offset = offset;
        this.namespace = namespace;
    }

    /**
     * @return whether the caller says which namespace the library belongs to
     */
    boolean hasNamespace() {
        return (flags & USE_NAMESPACE) != 0;
    }

    /**
     * @return the same for a library of the namespace
     */
    LoadOptions in(LinkerNamespace namespace) {
        return namespace == this.namespace ? this : new LoadOptions(flags, reservedAddress, reservedSize, fd, offset, namespace);
    }

    boolean isFromDescriptor() {
        return (flags & USE_LIBRARY_FD) != 0;
    }

    /**
     * @return where in the file the library begins
     */
    long getOffset() {
        return (flags & USE_LIBRARY_FD_OFFSET) == 0 ? 0 : offset;
    }

    /**
     * @return whether to load a library once more that is loaded already
     */
    boolean isForced() {
        return (flags & FORCE_LOAD) != 0;
    }

    /**
     * @param size that the library takes
     * @return whether it goes to the memory that the caller has reserved
     */
    boolean fitsReserved(String name, long size) throws LinkerException {
        if ((flags & (RESERVED_ADDRESS | RESERVED_ADDRESS_HINT)) == 0) {
            return false;
        }
        if (size > reservedSize && (flags & RESERVED_ADDRESS) != 0) {
            throw new LinkerException("reserved address space " + (reservedSize - size) + " smaller than " + size + " bytes needed for \"" + name + "\"");
        }
        return size <= reservedSize;
    }

}
