package com.github.unidbg.ios.thread;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.ios.struct.kernel.Pthread;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.AbstractWaiter;
import com.github.unidbg.thread.ThreadTask;
import com.sun.jna.Pointer;
import unicorn.Arm64Const;

/**
 * A thread that the kernel makes for libdispatch, which runs the blocks of the global queues on it. When it has none left
 * it goes back to the kernel, which runs it from its start again for the next request.
 */
public class WorkqueueThread extends ThreadTask {

    private static final int STACK_SIZE = 0x80000; // what _pthread_wqthread takes it to have
    private static final int RED_ZONE = 0x80;

    private static final int WQ_FLAG_THREAD_REUSE = 0x20000; /* thread is being reused */
    private static final int WQ_FLAG_THREAD_NEWSPI = 0x40000; /* the call is with new SPIs */

    private final int threadPort;
    private final UnidbgPointer start;
    private final UnidbgPointer stack;
    private final UnidbgPointer thread;

    private int request;

    /**
     * @param threadPort the name of its port, of which it gets the reference
     * @param start start_wqthread of libsystem_pthread
     * @param request the priority with WORKQUEUE_OVERCOMMIT, as libdispatch asks for it
     */
    public WorkqueueThread(Emulator<?> emulator, int tid, int threadPort, UnidbgPointer start, int pthreadSize, int request) {
        super(tid, emulator.getReturnAddress());
        int guardSize = emulator.getPageSize();
        MemoryBlock block = emulator.getMemory().malloc(guardSize + STACK_SIZE + pthreadSize, true);
        this.threadPort = threadPort;
        this.start = start;
        this.stack = block.getPointer().share(guardSize, 0);
        this.thread = this.stack.share(STACK_SIZE, 0);
        this.request = request;
    }

    private void setRegisters(Emulator<?> emulator, int flags) {
        Backend backend = emulator.getBackend();
        backend.reg_write(Arm64Const.UC_ARM64_REG_X0, thread.peer);
        backend.reg_write(Arm64Const.UC_ARM64_REG_X1, threadPort);
        backend.reg_write(Arm64Const.UC_ARM64_REG_X2, stack.peer);
        backend.reg_write(Arm64Const.UC_ARM64_REG_X3, 0);
        backend.reg_write(Arm64Const.UC_ARM64_REG_X4, request | WQ_FLAG_THREAD_NEWSPI | flags);
        backend.reg_write(Arm64Const.UC_ARM64_REG_X29, 0); // the first frame
        backend.reg_write(Arm64Const.UC_ARM64_REG_SP, thread.peer - RED_ZONE);
        backend.reg_write(Arm64Const.UC_ARM64_REG_LR, until);
    }

    @Override
    protected Number runThread(AbstractEmulator<?> emulator) {
        setRegisters(emulator, 0);
        return emulator.emulate(start.peer, until);
    }

    /**
     * The thread came back to the kernel, and waits there for {@link #reuse}.
     */
    public void park(Emulator<?> emulator) {
        setWaiter(emulator, new ParkedWaiter());
    }

    /**
     * Runs a parked thread again.
     */
    public void reuse(int request) {
        this.request = request;
        ((ParkedWaiter) getWaiter()).requested = true;
    }

    private class ParkedWaiter extends AbstractWaiter {

        private boolean requested;

        @Override
        public boolean canDispatch() {
            return requested;
        }

        @Override
        public void onContinueRun(Emulator<?> emulator) {
            setRegisters(emulator, WQ_FLAG_THREAD_REUSE);
            emulator.getBackend().reg_write(Arm64Const.UC_ARM64_REG_PC, start.peer);
        }
    }

    @Override
    public boolean setErrno(Emulator<?> emulator, int errno) {
        Pointer errnoPointer = Pthread.create(emulator, thread).getErrnoPointer(emulator);
        if (errnoPointer != null) {
            errnoPointer.setInt(0, errno);
            return true;
        }
        return super.setErrno(emulator, errno);
    }

    @Override
    public String toThreadString() {
        return "WorkqueueThread tid=" + getId() + ", request=0x" + Integer.toHexString(request) + ", stack=" + thread;
    }
}
