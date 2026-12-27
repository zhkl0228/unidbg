package com.github.unidbg.spi;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.GuestFaultException;
import com.github.unidbg.arm.backend.InterruptHook;
import com.github.unidbg.debugger.Breaker;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.serialize.Serializable;
import com.github.unidbg.thread.MainTask;
import com.github.unidbg.unix.FileListener;

/**
 * syscall handler
 * Created by zhkl0228 on 2017/5/9.
 */

public interface SyscallHandler<T extends NewFileIO> extends InterruptHook, Serializable {

    int DARWIN_SWI_SYSCALL = 0x80;

    /**
     * Of several resolvers the one added last is asked first.
     */
    void addIOResolver(IOResolver<T> resolver);

    int open(Emulator<T> emulator, String pathname, int oflags);

    void setVerbose(boolean verbose);
    boolean isVerbose();
    void setFileListener(FileListener fileListener);

    void setBreaker(Breaker breaker);

    void setEnableThreadDispatcher(boolean threadDispatcherEnabled);
    boolean isThreadDispatcherEnabled();

    MainTask createSignalHandlerTask(Emulator<?> emulator, int sig);

    /**
     * @return whether the guest has a handler for the signal that the kernel sends its thread for the fault, which then runs
     * before the thread goes on
     */
    default boolean raiseFault(Emulator<?> emulator, GuestFaultException fault) {
        return false;
    }

    /**
     * The thread dispatcher calls it again and again, each time before it looks which threads can run.
     */
    default void onDispatch(Emulator<?> emulator) {
    }

    /**
     * @return whether the threads may take turns where the code that runs now makes no system call
     */
    default boolean isPreemptible(Emulator<?> emulator) {
        return true;
    }

    /**
     * @return how long until a timer sends a signal, in nanoseconds, for {@link #onDispatch(Emulator)} to be called then:
     * Long.MAX_VALUE for one that has yet to go on, negative when there is none.
     */
    default long getNextSignalNanos() {
        return -1;
    }

    FileIO getFileIO(int fd);

    void closeFileIO(int fd);

    int addFileIO(T io);

    void destroy();

}
