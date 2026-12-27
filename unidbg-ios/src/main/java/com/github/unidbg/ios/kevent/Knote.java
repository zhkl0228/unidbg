package com.github.unidbg.ios.kevent;

import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.unix.UnixEmulator;

import java.util.Map;

/**
 * An event that a kqueue watches for.
 */
abstract class Knote {

    static final int EV_CLEAR = 0x0020; /* clear event state after reporting */

    /**
     * What {@link #delete} returns for an event that stays, which is no error.
     */
    static final int KEPT = 1;

    final long ident;
    final short filter;
    int flags;
    private long[] ext;
    private long udata;
    private int priority;
    private boolean disabled;
    private final boolean tellsVanished;
    private boolean vanished; // and the guest is told that in place of the event
    private boolean deleted; // and the guest is told that once more, after which it gets nothing

    Knote(KEvent kev) {
        this.ident = kev.ident;
        this.filter = kev.filter;
        this.flags = kev.flags & 0xffff & ~(EventQueue.EV_SYSFLAGS | EventQueue.EV_VANISHED);
        this.ext = kev.getExtensions();
        this.udata = kev.udata;
        this.disabled = (kev.flags & EventQueue.EV_DISABLE) != 0;
        this.tellsVanished = (kev.flags & EventQueue.EV_VANISHED) != 0;
    }

    /**
     * There may be several with the same identifier for EV_UDATA_SPECIFIC, each with a value of its own.
     */
    final boolean isFor(KEvent kev) {
        boolean specific = (kev.flags & EventQueue.EV_UDATA_SPECIFIC) != 0;
        return ident == kev.ident && filter == kev.filter && specific == ((flags & EventQueue.EV_UDATA_SPECIFIC) != 0) && (!specific || udata == kev.udata);
    }

    final boolean isEnabled() {
        return !disabled;
    }

    final int getPriority() {
        return priority;
    }

    final void setPriority(int priority) {
        this.priority = priority;
    }

    /**
     * What the guest gave last, of which an event may tell it again.
     */
    final void setExtensions(long[] ext) {
        this.ext = ext;
    }

    /**
     * The guest registers the event once more. Its flags stay those of the first time.
     *
     * @return 0 or the negative errno
     */
    final int registerAgain(KEvent kev) {
        int error = deleted || vanished ? 0 : update(kev);
        if (error != 0) {
            return error;
        }
        if ((kev.flags & EventQueue.EV_DISABLE) != 0) {
            disabled = true;
        } else if ((kev.flags & EventQueue.EV_ENABLE) != 0) {
            disabled = false;
        }
        udata = kev.udata;
        return 0;
    }

    /**
     * Takes what the filter gets of an event that is registered once more.
     *
     * @return 0 or the negative errno
     */
    abstract int update(KEvent kev);

    /**
     * @return whether an event that is registered once more has the new priority from then on
     */
    boolean updatesPriority(KEvent kev) {
        return false;
    }

    private boolean isDispatch2() {
        return (flags & EventQueue.EV_DISPATCH2) == EventQueue.EV_DISPATCH2;
    }

    /**
     * The guest does not want the event any more. One that it got last, and that is disabled since, may still be at work in
     * another thread: with EV_DISPATCH2 the guest hears when that has enabled it again.
     *
     * @return 0 when it is to be removed, {@link #KEPT} or the negative errno
     */
    final int delete(KEvent kev) {
        int result = checkDelete(kev);
        if (result != 0) {
            return result;
        }
        if (disabled && isDispatch2() && (kev.flags & EventQueue.EV_ENABLE) == 0) {
            deleted = true;
            return -UnixEmulator.EINPROGRESS;
        }
        return 0;
    }

    /**
     * @return 0 when the guest may have it removed, {@link #KEPT} or the negative errno
     */
    int checkDelete(KEvent kev) {
        return 0;
    }

    /**
     * @param files the open files of the process
     * @return whether the descriptor or the port does not stand for what it was any more
     */
    boolean isSourceGone(Map<Integer, DarwinFileIO> files) {
        return false;
    }

    /**
     * What is watched is gone.
     *
     * @return whether the guest asked to be told
     */
    final boolean vanish() {
        vanished = tellsVanished;
        return vanished;
    }

    /**
     * The process gets a signal.
     */
    void onSignal(int signum) {
    }

    /**
     * @return whether there is something to tell now
     */
    final boolean hasEvent() {
        return isEnabled() && (deleted || vanished || isReady());
    }

    /**
     * @return whether there is something to tell now, also while the event is disabled
     */
    abstract boolean isReady();

    /**
     * Tells it: sets the fflags and the data, and with EV_CLEAR forgets them. Only for one that is ready.
     *
     * @param area where a message goes for which the guest gave no buffer, null when it has to
     */
    abstract void report(KEvent kev, MessageArea area);

    /**
     * Tells of the event, which there is.
     *
     * @return whether it is the last time
     */
    final boolean tell(KEvent kev, MessageArea area) {
        kev.ident = ident;
        kev.filter = filter;
        kev.udata = udata;
        kev.setQos(priority);
        if (deleted || vanished) {
            kev.flags = (short) ((deleted ? EventQueue.EV_DELETE : EventQueue.EV_VANISHED) | EventQueue.EV_DISPATCH2 | EventQueue.EV_ONESHOT);
        } else {
            kev.setExtensions(ext);
            report(kev, area);
            kev.flags = (short) flags;
        }
        if ((kev.flags & EventQueue.EV_ONESHOT) != 0) {
            if (deleted || !isDispatch2()) {
                return true;
            }
            deleted = true;
        }
        if ((flags & EventQueue.EV_DISPATCH) != 0) {
            disabled = true; // until EV_ENABLE
        }
        return false;
    }

}
