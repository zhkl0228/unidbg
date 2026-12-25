package com.github.unidbg.linux.signal;

import java.util.ArrayList;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.LongSupplier;

/**
 * The timers of the process that send signals: those of timer_create, and the three of setitimer. A signal comes when the
 * guest makes a system call, its threads wait, or the thread that runs is interrupted for it.
 */
public class SignalTimers {

    /** The timers of setitimer. */
    private static final int ITIMER_REAL = 0;
    private static final int ITIMER_VIRTUAL = 1;
    private static final int ITIMER_PROF = 2;

    private final Signals signals;
    private final Map<Integer, SignalTimer> timers = new TreeMap<>();
    private final KernelTimer realTimer = new KernelTimer(System::nanoTime);
    private final KernelTimer virtualTimer;
    private final KernelTimer profileTimer;
    private int nextId;

    /**
     * @param runClock gives how long the process has run
     */
    SignalTimers(Signals signals, LongSupplier runClock) {
        this.signals = signals;
        this.virtualTimer = new KernelTimer(runClock);
        this.profileTimer = new KernelTimer(runClock);
    }

    /**
     * @param which the number that setitimer has for it
     * @return null without such a one
     */
    public KernelTimer getIntervalTimer(int which) {
        switch (which) {
            case ITIMER_REAL:
                return realTimer;
            case ITIMER_VIRTUAL:
                return virtualTimer;
            case ITIMER_PROF:
                return profileTimer;
            default:
                return null;
        }
    }

    /**
     * @param event null for the one that timers have without
     * @param clock as {@link KernelTimer} has it
     * @param time the time that the clock shows the guest
     */
    public SignalTimer create(SignalEvent event, LongSupplier clock, LongSupplier time) {
        int id = nextId++;
        SignalTimer timer = new SignalTimer(id, signals, event == null ? SignalEvent.createDefault(id) : event, clock, time);
        timers.put(timer.getId(), timer);
        return timer;
    }

    /**
     * @return null without such a one
     */
    public SignalTimer get(int id) {
        return timers.get(id);
    }

    /**
     * A signal of it that waits still comes.
     */
    public void delete(SignalTimer timer) {
        timers.remove(timer.getId());
        timer.stop(0);
    }

    /**
     * The process ends.
     */
    public void clear() {
        timers.clear();
        realTimer.stop(0);
        virtualTimer.stop(0);
        profileTimer.stop(0);
    }

    /**
     * @return whether a signal comes some time
     */
    public boolean isRunning() {
        return realTimer.isRunning() || virtualTimer.isRunning() || profileTimer.isRunning() ||
                timers.values().stream().anyMatch(timer -> timer.isRunning() && !timer.getEvent().isSilent());
    }

    /**
     * @return how long until {@link #expire()} sends a signal: Long.MAX_VALUE when it does not before a handler returns,
     * and negative when no timer runs
     */
    public long getNextNanos() {
        if (!isRunning()) {
            return -1;
        }
        long next = Math.min(getNextNanos(realTimer, Signals.SIGALRM),
                Math.min(getNextNanos(virtualTimer, Signals.SIGVTALRM), getNextNanos(profileTimer, Signals.SIGPROF)));
        for (SignalTimer timer : timers.values()) {
            SignalEvent event = timer.getEvent();
            if (!event.isSilent()) {
                next = Math.min(next, getNextNanos(timer, event.signum));
            }
        }
        return next;
    }

    private long getNextNanos(KernelTimer timer, int signum) {
        return timer.isRunning() && !signals.isHandled(signum) ? timer.getRemainingNanos() : Long.MAX_VALUE;
    }

    /**
     * A thread gets the signal, which has a timer of setitimer go on, whoever sent it.
     */
    void onTaken(int signum) {
        if (signum == Signals.SIGALRM) {
            realTimer.goOn();
        } else {
            onIgnored(signum);
        }
    }

    /**
     * The process ignores the signal: that of the real timer does not go on then, as on Linux.
     */
    void onIgnored(int signum) {
        if (signum == Signals.SIGVTALRM) {
            virtualTimer.goOn();
        } else if (signum == Signals.SIGPROF) {
            profileTimer.goOn();
        }
    }

    /**
     * Sends the signals of the timers whose time has come.
     *
     * @return whether there was one: a handler is to run, or a thread that waits for the signal
     */
    public boolean expire() {
        boolean sent = expire(realTimer, Signals.SIGALRM) | expire(virtualTimer, Signals.SIGVTALRM) | expire(profileTimer, Signals.SIGPROF);
        for (SignalTimer timer : new ArrayList<>(timers.values())) {
            SignalEvent event = timer.getEvent();
            if (!event.isSilent() && isDue(timer, event.signum)) {
                timer.expire();
                timer.send();
                sent = true;
            }
        }
        return sent;
    }

    private boolean expire(KernelTimer timer, int signum) {
        if (isDue(timer, signum)) {
            timer.expire();
            signals.sendToProcess(signals.createKernelInfo(signum));
            return true;
        }
        return false;
    }

    /**
     * Not while a handler of the signal runs: here one can take longer than the interval, and the code it interrupts has
     * to go on some time.
     */
    private boolean isDue(KernelTimer timer, int signum) {
        return timer.isDue() && !signals.isHandled(signum);
    }

}
