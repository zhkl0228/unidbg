package com.github.unidbg.linux.signal;

import com.github.unidbg.signal.KernelTimer;
import com.github.unidbg.thread.Task;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.function.LongSupplier;

/**
 * A timer of timer_create, which sends a signal when it expires.
 */
public class SignalTimer extends KernelTimer {

    private final int id;
    private final Signals signals;
    private final SignalEvent event;
    private final LongSupplier time;

    private SignalInfo waiting; // the signal that no thread has got yet
    private int overrun; // of the signal a thread got last

    /**
     * @param clock as {@link KernelTimer} has it
     * @param time the time that the clock shows the guest
     */
    SignalTimer(int id, Signals signals, SignalEvent event, LongSupplier clock, LongSupplier time) {
        super(clock);
        this.id = id;
        this.signals = signals;
        this.event = event;
        this.time = time;
    }

    public int getId() {
        return id;
    }

    SignalEvent getEvent() {
        return event;
    }

    /**
     * @param timeNanos the time at which it expires the first time, as the clock shows it
     */
    public void startAt(long timeNanos, long intervalNanos) {
        start(timeNanos - time.getAsLong(), intervalNanos);
    }

    /**
     * @return how often the timer has expired between the signal that a thread got last and the time it got that
     */
    public int getOverrun() {
        return overrun;
    }

    /**
     * @return how long until it expires, 0 when it does not
     */
    public long getTimeLeft() {
        if (event.isSilent()) { // nothing else has it go on
            expire();
            goOn();
        }
        return getNextNanos();
    }

    void send() {
        if (waiting != null) { // from before it was set again
            return;
        }
        waiting = new Info(signals.createTimerInfo(event.signum, id, event.value));
        if (event.getThread() == 0) {
            signals.sendToProcess(waiting);
            return;
        }
        Task thread = signals.getThread(event.getThread());
        if (thread != null) {
            signals.send(thread, waiting);
        }
    }

    @Override
    public String toString() {
        return "SignalTimer{id=" + id + ", event=" + event + "}";
    }

    private class Info extends SignalInfo {

        Info(byte[] data) {
            super(data);
        }

        @Override
        boolean isQueued() {
            return true;
        }

        @Override
        byte[] take() {
            waiting = null;
            byte[] data = super.take();
            overrun = (int) Math.min(goOn(), Integer.MAX_VALUE);
            ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).putInt(signals.getInfoOffset() + 4, overrun); // si_overrun
            return data;
        }

        @Override
        void onIgnored() {
            waiting = null;
            goOn();
        }
    }

}
