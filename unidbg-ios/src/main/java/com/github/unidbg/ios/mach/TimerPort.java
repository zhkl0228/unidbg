package com.github.unidbg.ios.mach;

import java.util.function.LongSupplier;

/**
 * A port of mk_timer_create: it gets a message from the kernel at the time that the timer is armed for.
 */
public final class TimerPort extends MachPort {

    private static final int MESSAGE_SIZE = 48; // mk_timer_expire_msg_t

    private final LongSupplier clock;
    private boolean armed;
    private long expireTime;

    TimerPort(LongSupplier clock) {
        this.clock = clock;
    }

    /**
     * @param expireTime as mach_absolute_time tells the time
     */
    public void arm(long expireTime) {
        this.expireTime = expireTime;
        armed = true;
    }

    /**
     * @return the time that it was armed for, 0 when it was not
     */
    public long cancel() {
        refresh();
        long time = armed ? expireTime : 0;
        armed = false;
        return time;
    }

    @Override
    void refresh() {
        if (armed && clock.getAsLong() >= expireTime) {
            armed = false;
            if (getMessageCount() == 0) { // the timer has only one
                send(new MachMessage(0, copySend(), new byte[MESSAGE_SIZE - MachMessage.HEADER_SIZE]));
            }
        }
    }
}
