package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.ios.file.NamedSemaphore;
import com.github.unidbg.ios.file.SemaphoreFileIO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;
import com.github.unidbg.unix.thread.PollWaiter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.function.ToLongFunction;

/**
 * The semaphores of sem_open, for each of which every call of it gives another descriptor. Those of sem_init do not exist
 * on Darwin.
 */
final class NamedSemaphores {

    private static final Logger log = LoggerFactory.getLogger(NamedSemaphores.class);

    private static final int MAX_NAME = 31; // with the zero at the end
    private static final int MAX_VALUE = 32767;

    private final DarwinSyscallHandler handler;
    private final Map<Integer, DarwinFileIO> files;
    private final Map<String, NamedSemaphore> names = new HashMap<>();

    NamedSemaphores(DarwinSyscallHandler handler, Map<Integer, DarwinFileIO> files) {
        this.handler = handler;
        this.files = files;
    }

    void addTo(Map<String, Syscall> calls) {
        calls.put("sem_open", (emulator, arguments) -> open(arguments));
        calls.put("sem_unlink", (emulator, arguments) -> unlink(arguments));
        calls.put("sem_close", (emulator, arguments) -> withSemaphore(arguments, semaphore -> handler.close(emulator, arguments.getInt(0))));
        calls.put("sem_post", (emulator, arguments) -> withSemaphore(arguments, semaphore -> {
            semaphore.post();
            return 0;
        }));
        calls.put("sem_trywait", (emulator, arguments) -> withSemaphore(arguments, semaphore -> semaphore.canTake() ? take(semaphore) : -UnixEmulator.EAGAIN));
        calls.put("sem_wait", this::await);
        calls.put("sem_wait_nocancel", this::await);
        calls.put("sem_init", (emulator, arguments) -> -UnixEmulator.ENOSYS);
        calls.put("sem_destroy", (emulator, arguments) -> -UnixEmulator.ENOSYS);
    }

    /**
     * @return null when it is too long
     */
    private static String getName(Arguments arguments) {
        String name = arguments.getPointer(0).getString(0);
        return name.getBytes(StandardCharsets.UTF_8).length < MAX_NAME ? name : null;
    }

    private int open(Arguments arguments) {
        String name = getName(arguments);
        int flags = arguments.getInt(1);
        if (name == null) {
            return -UnixEmulator.ENAMETOOLONG;
        }
        boolean creates = (flags & IOConstants.O_CREAT) != 0;
        int value = arguments.getInt(3);
        if (creates && (value < 0 || value > MAX_VALUE)) {
            return -UnixEmulator.EINVAL;
        }
        NamedSemaphore semaphore = names.get(name);
        if (semaphore != null && creates && (flags & IOConstants.O_EXCL) != 0) {
            return -UnixEmulator.EEXIST;
        }
        if (semaphore == null) {
            if (!creates) {
                return -UnixEmulator.ENOENT;
            }
            semaphore = new NamedSemaphore(name, value);
            names.put(name, semaphore);
        }
        int fd = handler.addFileIO(new SemaphoreFileIO(flags, semaphore));
        log.debug("sem_open flags=0x{}, semaphore={}, fd={}", Integer.toHexString(flags), semaphore, fd);
        return fd;
    }

    private int unlink(Arguments arguments) {
        String name = getName(arguments);
        if (name == null) {
            return -UnixEmulator.ENAMETOOLONG;
        }
        return names.remove(name) == null ? -UnixEmulator.ENOENT : 0;
    }

    private long withSemaphore(Arguments arguments, ToLongFunction<NamedSemaphore> call) {
        DarwinFileIO file = files.get(arguments.getInt(0));
        return file instanceof SemaphoreFileIO ? call.applyAsLong(((SemaphoreFileIO) file).getSemaphore()) : -UnixEmulator.EBADF;
    }

    private static int take(NamedSemaphore semaphore) {
        semaphore.take();
        return 0;
    }

    private long await(Emulator<?> emulator, Arguments arguments) {
        return withSemaphore(arguments, semaphore -> {
            if (semaphore.canTake()) {
                return take(semaphore);
            }
            if (!handler.canWait(emulator)) {
                log.warn("sem_wait does not wait for {}: no other thread runs meanwhile, LR={}", semaphore, emulator.getContext().getLRPointer());
                return 0;
            }
            return DarwinSyscallHandler.waitFor(emulator, new PollWaiter(semaphore::canTake, () -> take(semaphore), -1));
        });
    }

}
