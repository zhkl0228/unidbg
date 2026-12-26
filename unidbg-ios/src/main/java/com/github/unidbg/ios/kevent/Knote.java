package com.github.unidbg.ios.kevent;

/**
 * An event that a kqueue watches for.
 */
abstract class Knote {

    static final int EV_CLEAR = 0x0020; /* clear event state after reporting */

    final long ident;
    final short filter;
    int flags;
    private final long[] ext;
    private long udata;
    private boolean disabled;

    Knote(KEvent kev) {
        this.ident = kev.ident;
        this.filter = kev.filter;
        this.flags = kev.flags & 0xffff & ~KQueue.EV_SYSFLAGS;
        this.ext = kev.getExtensions();
        this.udata = kev.udata;
        this.disabled = (kev.flags & KQueue.EV_DISABLE) != 0;
    }

    final boolean isEnabled() {
        return !disabled;
    }

    final void disable() {
        disabled = true;
    }

    /**
     * The guest registers the event once more. Its flags stay those of the first time.
     *
     * @return 0 or the negative errno
     */
    final int registerAgain(KEvent kev) {
        if ((kev.flags & KQueue.EV_DISABLE) != 0) {
            disabled = true;
        } else if ((kev.flags & KQueue.EV_ENABLE) != 0) {
            disabled = false;
        }
        udata = kev.udata;
        return update(kev);
    }

    /**
     * Takes what the filter gets of an event that is registered once more.
     *
     * @return 0 or the negative errno
     */
    abstract int update(KEvent kev);

    /**
     * The process gets a signal.
     */
    void onSignal(int signum) {
    }

    /**
     * @return whether there is something to tell now, also while the event is disabled
     */
    abstract boolean isReady();

    /**
     * Tells it: sets the fflags and the data, and with EV_CLEAR forgets them. Only for one that is ready.
     */
    abstract void report(KEvent kev);

    final void fill(KEvent kev) {
        kev.ident = ident;
        kev.filter = filter;
        kev.udata = udata;
        kev.setExtensions(ext);
        report(kev);
        kev.flags = (short) flags;
    }

}
