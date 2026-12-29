package com.github.unidbg.ios.mach;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.thread.Task;
import unicorn.Arm64Const;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

/**
 * The code that a thread starts again when it was interrupted in it, as osfmk/kern/restartable.c has it: libobjc of iOS 13 and later
 * looks a method up without a lock, and asks for the other threads to begin anew before it frees an old table of methods.
 */
final class RestartableRanges implements Mach {

    private static final class Range {
        final long location;
        final int length;
        final int recovery;

        Range(ByteBuffer buffer) {
            this.location = buffer.getLong();
            this.length = buffer.getShort() & 0xffff;
            this.recovery = buffer.getShort() & 0xffff;
            buffer.getInt(); // the flags, of which there are none
        }

        boolean contains(long pc) {
            return pc > location && pc < location + length;
        }
    }

    private final Emulator<?> emulator;
    private final List<Range> ranges = new ArrayList<>();

    RestartableRanges(Emulator<?> emulator) {
        this.emulator = emulator;
    }

    /**
     * The code is that of a child too, whose threads need this as much, though macOS forgets it.
     */
    void inherit(RestartableRanges parent) {
        ranges.addAll(parent.ranges);
    }

    int register(ByteBuffer arguments) {
        int count = arguments.getInt();
        for (int i = 0; i < count; i++) {
            ranges.add(new Range(arguments));
        }
        return KERN_SUCCESS;
    }

    /**
     * @param running the thread that asks
     */
    int synchronize(Task running) {
        Backend backend = emulator.getBackend();
        long context = backend.context_alloc();
        backend.context_save(context);
        for (Task thread : emulator.getThreadDispatcher().getTaskList()) {
            if (thread == running || !thread.isContextSaved()) {
                continue;
            }
            thread.restoreContext(emulator);
            long pc = backend.reg_read(Arm64Const.UC_ARM64_REG_PC).longValue();
            for (Range range : ranges) {
                if (range.contains(pc)) {
                    backend.reg_write(Arm64Const.UC_ARM64_REG_PC, range.location + range.recovery);
                    thread.saveContext(emulator);
                }
            }
        }
        backend.context_restore(context);
        backend.context_free(context);
        return KERN_SUCCESS;
    }

}
