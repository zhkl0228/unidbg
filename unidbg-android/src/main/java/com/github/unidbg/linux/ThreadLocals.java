package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The thread local variables of ELF, for which the linker of Android 10 and later cares. The variables of a library lie in
 * a block that a thread gets when it first uses one of them. Those of a program lie behind the thread pointer, at a
 * distance that is fixed when the program is linked. The variables of a library that starts with the program may lie there
 * too: libc.so has such ones since Android 11. Without a program that is the library loaded first, with those it needs.
 */
public class ThreadLocals {

    /**
     * The slots of bionic at the thread pointer.
     */
    private static final int SLOTS = 8;

    /**
     * The linker writes it to a program, without a relocation.
     */
    private static final int PROGRAM_ID = 1;

    /**
     * The PT_TLS of a library or a program.
     */
    static class Segment {

        /**
         * For a weak variable that no library has.
         */
        static final Segment NONE = new Segment(0, null, 0, 0, 0);

        final int id;
        final UnidbgPointer image;
        final int imageSize;
        final int size;
        final long alignment;

        /**
         * Where the variables are behind the thread pointer, 0 when each thread has a block for them.
         */
        long threadOffset;

        private Segment(int id, UnidbgPointer image, int imageSize, int size, long alignment) {
            this.id = id;
            this.image = image;
            this.imageSize = imageSize;
            this.size = size;
            this.alignment = alignment;
        }

        void initialize(UnidbgPointer block) {
            block.write(0, image.getByteArray(0, imageSize), 0, imageSize);
        }

        boolean isProgram() {
            return id == PROGRAM_ID;
        }

    }

    private final Emulator<?> emulator;
    private final Map<Integer, Segment> segments = new HashMap<>();
    private int lastId = PROGRAM_ID;

    /**
     * The blocks of the threads, by the thread pointer.
     */
    private final Map<Long, Map<Segment, UnidbgPointer>> blocks = new HashMap<>();

    /**
     * What each thread has behind the thread pointer.
     */
    private final List<Segment> threadSegments = new ArrayList<>();
    private long threadSize;

    /**
     * Until the main thread starts there is a place behind the thread pointer for more.
     */
    private boolean starting = true;

    ThreadLocals(Emulator<?> emulator) {
        this.emulator = emulator;
        this.threadSize = getSlotsSize();
    }

    /**
     * @return gives this back what it knows of the current process
     */
    Runnable save() {
        Map<Integer, Segment> segments = new HashMap<>(this.segments);
        Map<Long, Map<Segment, UnidbgPointer>> blocks = copy(this.blocks);
        List<Segment> threadSegments = new ArrayList<>(this.threadSegments);
        int lastId = this.lastId;
        long threadSize = this.threadSize;
        boolean starting = this.starting;
        return () -> {
            this.segments.clear();
            this.segments.putAll(segments);
            this.blocks.clear();
            this.blocks.putAll(copy(blocks));
            this.threadSegments.clear();
            this.threadSegments.addAll(threadSegments);
            this.lastId = lastId;
            this.threadSize = threadSize;
            this.starting = starting;
        };
    }

    private static Map<Long, Map<Segment, UnidbgPointer>> copy(Map<Long, Map<Segment, UnidbgPointer>> blocks) {
        Map<Long, Map<Segment, UnidbgPointer>> copy = new HashMap<>();
        blocks.forEach((thread, map) -> copy.put(thread, new HashMap<>(map)));
        return copy;
    }

    private int getSlotsSize() {
        return SLOTS * emulator.getPointerSize();
    }

    Segment addSegment(boolean program, UnidbgPointer image, int imageSize, int size, long alignment) {
        Segment segment = new Segment(program ? PROGRAM_ID : ++lastId, image, imageSize, size, alignment);
        segments.put(segment.id, segment);
        return segment;
    }

    void removeSegment(Segment segment) {
        segments.remove(segment.id, segment);
        threadSegments.remove(segment);
        for (Map<Segment, UnidbgPointer> map : blocks.values()) {
            UnidbgPointer block = map.remove(segment);
            if (block != null) {
                unmap(block);
            }
        }
    }

    /**
     * @param segment null when the program has no thread local variables of its own
     */
    void loadProgram(Segment segment) {
        if (threadSegments.isEmpty()) {
            starting = true;
        } else if (segment != null) {
            throw new UnsupportedOperationException("The thread local variables of what was loaded before are where those of the program have to be");
        }
        if (segment != null) {
            // The ABI has two words at the thread pointer, bionic has more: the linker of a device fails alike
            long offset = ARM.alignSize(2L * emulator.getPointerSize(), segment.alignment);
            if (offset < getSlotsSize()) {
                throw new IllegalStateException("The TLS segment of the program is underaligned: alignment is " + segment.alignment + ", needs to be at least " + getSlotsSize());
            }
            addThreadSegment(segment, offset);
        }
    }

    boolean isStarting() {
        return starting;
    }

    /**
     * Called once the libraries are relocated, before their init functions run.
     *
     * @param threadPointer the thread pointer of the main thread
     * @return the one it has from now on
     */
    UnidbgPointer start(UnidbgPointer threadPointer) {
        starting = false;
        return startThread(threadPointer);
    }

    /**
     * The same for Android 16.
     */
    UnidbgPointer start(BionicLinker linker, UnidbgPointer arguments) {
        starting = false;
        return linker.startMainThread(arguments, threadSegments, threadSize);
    }

    private void addThreadSegment(Segment segment, long offset) {
        if (((AndroidSyscallHandler) emulator.getSyscallHandler()).getSdk() == 19) {
            throw new UnsupportedOperationException("The libc.so of Android 4.4 keeps the values of pthread_setspecific where a program has its thread local variables");
        }
        segment.threadOffset = offset;
        threadSize = offset + segment.size;
        threadSegments.add(segment);
    }

    private long getThreadOffset(Segment segment) {
        if (segment.threadOffset == 0) {
            if (!starting) {
                throw new UnsupportedOperationException("A library that dlopen loads uses the IE access model for a thread local variable, which fails on a device");
            }
            for (Map<Segment, UnidbgPointer> map : blocks.values()) {
                if (map.containsKey(segment)) {
                    throw new UnsupportedOperationException("The program uses thread local variables of a library that was loaded and used before it");
                }
            }
            addThreadSegment(segment, ARM.alignSize(threadSize, segment.alignment));
        }
        return segment.threadOffset;
    }

    /**
     * @param threadPointer the slots of bionic for the thread
     * @return the thread pointer for the thread, which has the variables of the program behind copies of the slots
     */
    public UnidbgPointer startThread(UnidbgPointer threadPointer) {
        if (threadSegments.isEmpty()) {
            return threadPointer;
        }
        UnidbgPointer thread = emulator.getMemory().mmap((int) threadSize, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
        thread.write(0, threadPointer.getByteArray(0, getSlotsSize()), 0, getSlotsSize());
        for (Segment segment : threadSegments) {
            segment.initialize(thread.share(segment.threadOffset, 0));
        }
        Map<Segment, UnidbgPointer> map = blocks.remove(threadPointer.peer);
        if (map != null) { // of the main thread, which ran before the program was loaded
            blocks.put(thread.peer, map);
        }
        return thread;
    }

    /**
     * @param slots what {@link #startThread(UnidbgPointer)} got for the thread
     * @param threadPointer and what it returned
     */
    public void exitThread(UnidbgPointer slots, UnidbgPointer threadPointer) {
        Map<Segment, UnidbgPointer> map = blocks.remove(threadPointer.peer);
        if (map != null) {
            for (UnidbgPointer block : map.values()) {
                unmap(block);
            }
        }
        if (threadPointer.peer != slots.peer) {
            unmap(threadPointer);
        }
    }

    private void unmap(UnidbgPointer pointer) {
        emulator.getMemory().munmap(pointer.peer, (int) pointer.getSize());
    }

    private UnidbgPointer getThreadPointer() {
        return UnidbgPointer.register(emulator, emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_TPIDR_EL0 : ArmConst.UC_ARM_REG_C13_C0_3);
    }

    /**
     * @return where the thread that runs has the variables, null when it has not used one yet
     */
    UnidbgPointer findBlock(Segment segment) {
        UnidbgPointer thread = getThreadPointer();
        return segment.threadOffset == 0 ? blocks.getOrDefault(thread.peer, Collections.emptyMap()).get(segment) : thread.share(segment.threadOffset, 0);
    }

    /**
     * @return the address of a variable for the thread that runs
     */
    long getAddress(Segment segment, long offset) {
        UnidbgPointer thread = getThreadPointer();
        if (segment.threadOffset != 0) {
            return thread.peer + segment.threadOffset + offset;
        }
        return blocks.computeIfAbsent(thread.peer, peer -> new HashMap<>()).computeIfAbsent(segment, s -> {
            UnidbgPointer block = emulator.getMemory().mmap(s.size, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
            s.initialize(block);
            return block;
        }).peer + offset;
    }

    /**
     * __tls_get_addr
     *
     * @param index the module and the offset, which the relocations of a variable of 32-bit code leave
     */
    public long getAddress(Pointer index) {
        Segment segment = segments.get(index.getInt(0));
        if (segment == null) {
            throw createMissingVariableException(index);
        }
        return getAddress(segment, index.getInt(4));
    }

    private UnidbgPointer descriptorResolver;

    /**
     * A TLS descriptor has the function that 64-bit code calls with the address of the descriptor in x0, and an argument for
     * it. The function returns the distance of the variable from the thread pointer.
     */
    private UnidbgPointer getDescriptorResolver() {
        if (descriptorResolver == null) {
            descriptorResolver = emulator.getSvcMemory().registerSvc(new Arm64Svc("tlsdesc_resolver") {
                @Override
                public long handle(Emulator<?> emulator) {
                    long argument = UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_X0).getLong(8);
                    int id = (int) (argument >>> 32);
                    int offset = (int) argument;
                    return (id == Segment.NONE.id ? offset : getAddress(segments.get(id), offset)) - getThreadPointer().peer;
                }
            });
        }
        return descriptorResolver;
    }

    private UnidbgPointer missingVariable;

    /**
     * For the descriptor of a variable that no library has, as long as that is so.
     */
    private UnidbgPointer getMissingVariable() {
        if (missingVariable == null) {
            missingVariable = emulator.getSvcMemory().registerSvc(new Arm64Svc("MissingVariable") {
                @Override
                public long handle(Emulator<?> emulator) {
                    throw createMissingVariableException(UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_X0));
                }
            });
        }
        return missingVariable;
    }

    private RuntimeException createMissingVariableException(Pointer slot) {
        return ((AndroidElfLoader) emulator.getMemory()).createMissingSymbolException(slot);
    }

    void relocate(int type, Pointer relocationAddr, Segment segment, long offset) {
        switch (type) {
            case ARMEmulator.R_ARM_TLS_DTPMOD32:
                relocationAddr.setInt(0, segment.id);
                break;
            case ARMEmulator.R_ARM_TLS_DTPOFF32:
                relocationAddr.setInt(0, (int) offset);
                break;
            case ARMEmulator.R_ARM_TLS_TPOFF32:
                relocationAddr.setInt(0, (int) (getThreadOffset(segment) + offset));
                break;
            case ARMEmulator.R_AARCH64_TLSDESC:
                relocationAddr.setPointer(0, getDescriptorResolver());
                relocationAddr.setLong(8, (long) segment.id << 32 | offset & 0xffffffffL);
                break;
            case ARMEmulator.R_AARCH64_TLS_TPREL64:
                relocationAddr.setLong(0, getThreadOffset(segment) + offset);
                break;
            default:
                throw new IllegalStateException("type=" + type);
        }
    }

    /**
     * No library has the variable yet.
     */
    void relocateMissing(int type, Pointer relocationAddr) {
        if (type == ARMEmulator.R_AARCH64_TLSDESC) {
            relocationAddr.setPointer(0, getMissingVariable());
        }
    }

}
