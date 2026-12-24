package com.github.unidbg.linux.thread;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.unix.UnixEmulator;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.util.function.IntSupplier;

/**
 * Waits until there is something to read, then makes the call that had to wait for it. A signal ends the wait without
 * it, unless its action has SA_RESTART.
 */
public class ReadWaiter extends AndroidWaiter {

    private final NewFileIO file;
    private final IntSupplier call;

    public ReadWaiter(NewFileIO file, IntSupplier call) {
        this.file = file;
        this.call = call;
    }

    private boolean interrupted;

    @Override
    public void onSignal(SignalTask task) {
        super.onSignal(task);

        if (!isRestart(task) && !file.canRead()) {
            interrupted = true;
        }
    }

    @Override
    public boolean canDispatch() {
        if (interrupted || file.canRead()) {
            return true;
        }
        Thread.yield();
        return false;
    }

    @Override
    public void onContinueRun(Emulator<?> emulator) {
        super.onContinueRun(emulator);

        emulator.getBackend().reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, interrupted ? -UnixEmulator.EINTR : call.getAsInt());
        AndroidSyscallHandler.returnErrno(emulator);
    }

}
