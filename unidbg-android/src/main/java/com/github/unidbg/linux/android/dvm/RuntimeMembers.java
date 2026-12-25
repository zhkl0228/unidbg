package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.linux.AndroidElfLoader;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.pointer.UnidbgPointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.UnicornConst;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The methods and fields of the Java runtime in guest memory. As on a device, a jmethodID or a jfieldID is the address of
 * the runtime's structure for the member, and members asked for one after the other lie next to each other.
 * <p>
 * The structures have the layout of the runtime of the sdk, and hold what unidbg knows of a member. What it does not know
 * is told apart from a real value: a number is made of 0x88 bytes, and a pointer leads to an address that stands for the
 * missing object and is never mapped, so that using it fails and the log names the object.
 */
abstract class RuntimeMembers {

    private static final Logger log = LoggerFactory.getLogger(RuntimeMembers.class);

    static final int ACC_STATIC = 0x8;
    static final int ACC_NATIVE = 0x100;
    static final int ACC_CONSTRUCTOR = 0x10000;

    /**
     * The value of a number unidbg does not know. Not -1, which has a meaning: ART takes a method with that
     * dex_method_index_ for one of the runtime.
     */
    static final int UNKNOWN = 0x88888888;

    // Between the stack, which ends at 0xe5000000, and what the backends keep from 0xf0000000 on. Below 4 GB in 64-bit
    // code too, where ART refers to its objects with 32 bits.
    private static final long MISSING_BASE = 0xe6000000L;
    private static final long MISSING_END = 0xed000000L;
    private static final long ARGUMENTS_BASE = MISSING_END;
    private static final int MISSING_SIZE = 0x400;

    private static final long ARENA_BASE_32 = 0xee000000L;
    private static final long ARENA_BASE_64 = 0x700000000L;
    private static final int ARENA_SIZE = 0x800000;
    private static final int ARENA_CHUNK = 0x10000;

    static RuntimeMembers create(AndroidEmulator emulator) {
        int sdk = ((AndroidSyscallHandler) emulator.getSyscallHandler()).getSdk();
        if (sdk == 19 && emulator.is32Bit()) {
            return new DalvikMembers(emulator);
        }
        if (sdk == 23) {
            return new ArtMembers(emulator);
        }
        if (sdk == 36) {
            return new ArtMembers36(emulator);
        }
        return new UnknownMembers(emulator, sdk);
    }

    final AndroidEmulator emulator;

    RuntimeMembers(AndroidEmulator emulator) {
        this.emulator = emulator;
    }

    /**
     * @param fnPtr the native function of the method, null when it is not known to have one.
     * @return the jmethodID.
     */
    abstract long addMethod(DvmMethod method, UnidbgPointer fnPtr);

    /**
     * Make a method that has an id a native one, as RegisterNatives does.
     */
    abstract void registerNative(long id, DvmMethod method, UnidbgPointer fnPtr);

    /**
     * @return the jfieldID.
     */
    abstract long addField(DvmField field);

    /**
     * Put the object arguments of a native method where the runtime has them.
     * @return the address of the 32-bit reference to the first one, which the others follow and which are the jobjects to
     * pass, or null when the runtime passes indirect references.
     */
    UnidbgPointer pushHandleScope(List<DvmObject<?>> objects) {
        return null;
    }

    private List<DvmObject<?>> arguments = Collections.emptyList();

    final void setArguments(List<DvmObject<?>> arguments) {
        this.arguments = arguments;
    }

    /**
     * @return the address that stands for an object argument until the next call, not one for each object there ever was.
     */
    final long getArgumentAddress(DvmObject<?> object) {
        int index = 0;
        while (arguments.get(index) != object) {
            index++;
        }
        return ARGUMENTS_BASE + (long) index * MISSING_SIZE;
    }

    private final List<String> missingNames = new ArrayList<>();
    private final Map<String, Long> missingAddresses = new HashMap<>();

    /**
     * @return the address that stands for an object of the runtime unidbg does not have, the same for the same name.
     */
    final long missing(String name) {
        Long address = missingAddresses.get(name);
        if (address == null) {
            address = MISSING_BASE + (long) missingNames.size() * MISSING_SIZE;
            if (address >= MISSING_END) {
                throw new IllegalStateException("No address left for " + name);
            }
            missingNames.add(name);
            missingAddresses.put(name, address);
        }
        return address;
    }

    /**
     * @return what an address stands for that is not mapped, null when it is none of these.
     */
    final String describeMissing(long address) {
        int offset = (int) (address % MISSING_SIZE);
        long index = (address - MISSING_BASE) / MISSING_SIZE;
        if (address >= MISSING_BASE && index < missingNames.size()) {
            return missingNames.get((int) index) + "+0x" + Integer.toHexString(offset);
        }
        index = (address - ARGUMENTS_BASE) / MISSING_SIZE;
        if (address >= ARGUMENTS_BASE && index < arguments.size()) {
            return "mirror::Object of " + arguments.get((int) index) + "+0x" + Integer.toHexString(offset);
        }
        return null;
    }

    private int arenas;

    /**
     * Memory for structures of one kind, one after the other.
     */
    final class Arena {
        private final long end;
        private long next;
        private long mapped;
        Arena() {
            this.next = (emulator.is64Bit() ? ARENA_BASE_64 : ARENA_BASE_32) + (long) arenas++ * ARENA_SIZE;
            this.mapped = next;
            this.end = next + ARENA_SIZE;
        }
        UnidbgPointer allocate(int size) {
            while (next + size > mapped) {
                if (mapped == end) {
                    throw new IllegalStateException("No memory left for the methods and fields of the runtime");
                }
                emulator.getMemory().mmap2(mapped, ARENA_CHUNK, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE,
                        AndroidElfLoader.MAP_FIXED | AndroidElfLoader.MAP_ANONYMOUS, -1, 0);
                mapped += ARENA_CHUNK;
            }
            UnidbgPointer pointer = UnidbgPointer.pointer(emulator, next);
            next += size;
            return pointer;
        }
    }

    private static class UnknownMembers extends RuntimeMembers {
        private final int sdk;
        private boolean warned;
        UnknownMembers(AndroidEmulator emulator, int sdk) {
            super(emulator);
            this.sdk = sdk;
        }
        private long missingMember(String name) {
            if (!warned) {
                warned = true;
                log.warn("The method and field structures of sdk {} are not known: a jmethodID or jfieldID is an address that is not mapped, and native code that reads there fails", sdk);
            }
            return missing(name);
        }
        @Override
        long addMethod(DvmMethod method, UnidbgPointer fnPtr) {
            return missingMember((method.isStatic() ? "static " : "") + "method " + method.getSignature());
        }
        @Override
        void registerNative(long id, DvmMethod method, UnidbgPointer fnPtr) {
        }
        @Override
        long addField(DvmField field) {
            return missingMember((field.isStatic() ? "static " : "") + "field " + field.getSignature());
        }
    }

}
