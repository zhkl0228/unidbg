package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.unix.UnixEmulator;

import java.nio.charset.StandardCharsets;

/**
 * comm in /proc/self/task/tid: the name of a thread, which writing changes.
 */
public class ThreadNameFileIO extends ByteArrayFileIO {

    private final AndroidSyscallHandler handler;
    private final int tid;

    public ThreadNameFileIO(int oflags, String path, Emulator<?> emulator, int tid) {
        super(oflags, path, (((AndroidSyscallHandler) emulator.getSyscallHandler()).getThreadName(emulator, tid) + '\n').getBytes(StandardCharsets.UTF_8));
        this.handler = (AndroidSyscallHandler) emulator.getSyscallHandler();
        this.tid = tid;
    }

    @Override
    public int write(byte[] data) {
        if ((oflags & IOConstants.O_ACCMODE) == IOConstants.O_RDONLY) {
            return -UnixEmulator.EBADF;
        }
        handler.setThreadName(tid, new String(data, StandardCharsets.UTF_8));
        return data.length;
    }

}
