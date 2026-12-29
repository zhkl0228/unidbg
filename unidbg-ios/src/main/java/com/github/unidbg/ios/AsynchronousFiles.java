package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.ios.signal.Signals;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;

import java.util.HashMap;
import java.util.Map;

/**
 * The calls of aio.h. What they ask for is done at once, and the guest finds out when it asks for that.
 */
final class AsynchronousFiles {

    // The offsets in a struct aiocb
    private static final int FILE = 0;
    private static final int OFFSET = 8;
    private static final int BUFFER = 16;
    private static final int SIZE = 24;
    private static final int EVENT = 40;
    private static final int OPERATION = 72;

    private static final int LIO_NOP = 0;
    private static final int LIO_READ = 1;
    private static final int LIO_WRITE = 2;
    private static final int LIO_NOWAIT = 1;
    private static final int LIO_WAIT = 2;
    private static final int AIO_LISTIO_MAX = 16;

    private static final int AIO_ALLDONE = 1;

    private static final int SIGEV_NONE = 0;
    private static final int SIGEV_SIGNAL = 1;

    private final DarwinSyscallHandler handler;
    private final Map<Integer, DarwinFileIO> files;
    private final Map<Long, Integer> results = new HashMap<>(); // by the address of the aiocb: the size, or a negative errno

    AsynchronousFiles(DarwinSyscallHandler handler, Map<Integer, DarwinFileIO> files) {
        this.handler = handler;
        this.files = files;
    }

    /**
     * @return gives this back what the current process has now
     */
    Runnable save() {
        Map<Long, Integer> results = new HashMap<>(this.results);
        return () -> {
            this.results.clear();
            this.results.putAll(results);
        };
    }

    /**
     * A child knows nothing of what its parent has started.
     */
    void onForked() {
        results.clear();
    }

    void addTo(Map<String, Syscall> calls) {
        calls.put("aio_read", (emulator, arguments) -> start(emulator, arguments, LIO_READ));
        calls.put("aio_write", (emulator, arguments) -> start(emulator, arguments, LIO_WRITE));
        calls.put("aio_fsync", this::synchronize);
        calls.put("aio_error", (emulator, arguments) -> getError(arguments.getLong(0)));
        calls.put("aio_return", (emulator, arguments) -> takeResult(arguments.getLong(0)));
        calls.put("aio_suspend", (emulator, arguments) -> await(arguments));
        calls.put("aio_suspend_nocancel", (emulator, arguments) -> await(arguments));
        calls.put("aio_cancel", (emulator, arguments) -> files.containsKey(arguments.getInt(0)) ? AIO_ALLDONE : -UnixEmulator.EBADF);
        calls.put("lio_listio", this::startAll);
    }

    /**
     * @return 0, or a negative errno
     */
    private static int checkEvent(Pointer event) {
        switch (event.getInt(0)) {
            case SIGEV_NONE:
                return 0;
            case SIGEV_SIGNAL:
                return Signals.isForHandler(event.getInt(4)) ? 0 : -UnixEmulator.EINVAL;
            default:
                return -UnixEmulator.EINVAL;
        }
    }

    private static int checkFile(Emulator<?> emulator, DarwinFileIO file, boolean writes) {
        if (file == null || FileCalls.getAccessMode(emulator, file) == (writes ? IOConstants.O_RDONLY : IOConstants.O_WRONLY)) {
            return -UnixEmulator.EBADF;
        }
        return file.lseek(0, FileIO.SEEK_CUR) == -UnixEmulator.ESPIPE ? -UnixEmulator.ESPIPE : 0;
    }

    private int start(Emulator<?> emulator, Arguments arguments, int operation) {
        Pointer block = arguments.getPointer(0);
        int result = run(emulator, block, arguments.getLong(0), operation);
        return result == 0 ? DarwinSyscallHandler.handleSignal(signal(emulator, block.share(EVENT))) : result;
    }

    /**
     * @return whether a handler is to run
     */
    private boolean signal(Emulator<?> emulator, Pointer event) {
        return event.getInt(0) == SIGEV_SIGNAL && handler.sendToProcess(emulator, event.getInt(4));
    }

    /**
     * @return 0, or a negative errno when it does not take the request
     */
    private int run(Emulator<?> emulator, Pointer block, long address, int operation) {
        long offset = block.getLong(OFFSET);
        Pointer buffer = block.getPointer(BUFFER);
        long size = block.getLong(SIZE);
        if (buffer == null || offset < 0 || size < 0 || size > Integer.MAX_VALUE) {
            return -UnixEmulator.EINVAL;
        }
        DarwinFileIO file = files.get(block.getInt(FILE));
        int error = checkEvent(block.share(EVENT));
        if (error == 0) {
            error = checkFile(emulator, file, operation == LIO_WRITE);
        }
        if (error == 0) {
            results.put(address, operation == LIO_WRITE ? handler.pwrite(emulator, file, buffer.getByteArray(0, (int) size), offset) :
                    handler.pread(emulator, file, buffer, (int) size, offset));
        }
        return error;
    }

    private int synchronize(Emulator<?> emulator, Arguments arguments) {
        int operation = arguments.getInt(0);
        Pointer block = arguments.getPointer(1);
        if (operation != 0 && operation != IOConstants.O_SYNC && operation != IOConstants.O_DSYNC) {
            return -UnixEmulator.EINVAL;
        }
        int error = checkEvent(block.share(EVENT));
        if (error == 0) {
            error = checkFile(emulator, files.get(block.getInt(FILE)), true);
        }
        if (error != 0) {
            return error;
        }
        results.put(arguments.getLong(1), 0);
        return DarwinSyscallHandler.handleSignal(signal(emulator, block.share(EVENT)));
    }

    private int getError(long address) {
        Integer result = results.get(address);
        if (result == null) {
            return -UnixEmulator.EINVAL;
        }
        return result < 0 ? DarwinErrno.fromLinux(-result) : 0;
    }

    private int takeResult(long address) {
        Integer result = results.remove(address);
        return result == null ? -UnixEmulator.EINVAL : result;
    }

    /**
     * All that was asked for is done. For anything else the time is up at once: nothing would end the wait.
     */
    private int await(Arguments arguments) {
        int count = arguments.getInt(1);
        if (results.isEmpty() || count < 1) {
            return -UnixEmulator.EINVAL;
        }
        Pointer list = arguments.getPointer(0);
        for (int i = 0; i < count; i++) {
            if (results.containsKey(list.getLong(i * 8L))) {
                return 0;
            }
        }
        return -UnixEmulator.EAGAIN;
    }

    private int startAll(Emulator<?> emulator, Arguments arguments) {
        int mode = arguments.getInt(0);
        int count = arguments.getInt(2);
        if (mode != LIO_NOWAIT && mode != LIO_WAIT || count < 1 || count > AIO_LISTIO_MAX) {
            return -UnixEmulator.EINVAL;
        }
        Pointer list = arguments.getPointer(1);
        Pointer event = arguments.getOptionalPointer(3);
        int result = event == null ? 0 : checkEvent(event);
        if (result != 0) {
            return result;
        }
        boolean handled = false;
        for (int i = 0; i < count; i++) {
            Pointer block = list.getPointer(i * 8L);
            int operation = block == null ? LIO_NOP : block.getInt(OPERATION);
            if (operation == LIO_NOP) {
                continue;
            }
            int error = operation == LIO_READ || operation == LIO_WRITE ? run(emulator, block, list.getLong(i * 8L), operation) : -UnixEmulator.EINVAL;
            result = result == 0 ? error : result;
            handled |= error == 0 && mode == LIO_WAIT && signal(emulator, block.share(EVENT));
        }
        if (mode == LIO_NOWAIT && event != null) {
            handled |= signal(emulator, event); // once for all of them
        }
        return result == 0 ? DarwinSyscallHandler.handleSignal(handled) : result;
    }

}
