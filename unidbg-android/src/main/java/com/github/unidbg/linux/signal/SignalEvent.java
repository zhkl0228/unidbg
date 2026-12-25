package com.github.unidbg.linux.signal;

import com.github.unidbg.Emulator;
import com.sun.jna.Pointer;

/**
 * A struct sigevent: the signal that a timer sends, and to whom.
 */
public class SignalEvent {

    /** What sigev_notify can be. */
    private static final int SIGEV_SIGNAL = 0;
    private static final int SIGEV_NONE = 1;
    private static final int SIGEV_THREAD = 2; // which the libc makes of the next one, for Linux it is like the first
    private static final int SIGEV_THREAD_ID = 4;

    private static final int LAST_SIGNAL = 64;

    private final int notify;
    final int signum;
    final long value;
    private final int tid;

    private SignalEvent(int notify, int signum, long value, int tid) {
        this.notify = notify;
        this.signum = signum;
        this.value = value;
        this.tid = tid;
    }

    public SignalEvent(Emulator<?> emulator, Pointer event) {
        this.value = emulator.is64Bit() ? event.getLong(0) : event.getInt(0);
        Pointer rest = event.share(emulator.getPointerSize());
        this.signum = rest.getInt(0);
        this.notify = rest.getInt(4);
        this.tid = rest.getInt(8);
    }

    /**
     * That of a timer without one, whose signal has its id.
     */
    static SignalEvent createDefault(int id) {
        return new SignalEvent(SIGEV_SIGNAL, Signals.SIGALRM, id, 0);
    }

    /**
     * @return whether Linux takes it, should there be a thread with the {@link #getThread() id}
     */
    public boolean isValid() {
        return notify == SIGEV_NONE ||
                ((notify == SIGEV_SIGNAL || notify == SIGEV_THREAD || notify == SIGEV_THREAD_ID) && signum > 0 && signum <= LAST_SIGNAL);
    }

    /**
     * @return the id of the thread that gets the signal, 0 when it is for the process
     */
    public int getThread() {
        return notify == SIGEV_THREAD_ID ? tid : 0;
    }

    boolean isSilent() {
        return notify == SIGEV_NONE;
    }

    @Override
    public String toString() {
        return "SignalEvent{notify=" + notify + ", signum=" + signum + ", value=0x" + Long.toHexString(value) + ", tid=" + tid + "}";
    }

}
