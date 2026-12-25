package com.github.unidbg.ios.kevent;

import com.github.unidbg.file.ios.BaseDarwinFileIO;
import com.github.unidbg.pointer.UnidbgStructure;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

public class KEvent extends BaseDarwinFileIO {

    private static final Logger log = LoggerFactory.getLogger(KEvent.class);

    private static final short EVFILT_SIGNAL = (-6); /* attached to struct proc */
    private static final short EVFILT_TIMER = (-7); /* timers */
    private static final short EVFILT_MACHPORT = (-8); /* Mach portsets */
    private static final short EVFILT_USER = (-10); /* User events */
    private static final short EVFILT_VM = (-12); /* Virtual memory events */

    private final Map<Integer, KEvent64> registerMap = new HashMap<>();
    private final Map<KEvent64, Long> timers = new LinkedHashMap<>(); // and the System.nanoTime of each
    final List<KEvent64> pendingEventList = new ArrayList<>();

    /**
     * @return whether there is an event to give, also of a timer that has run out
     */
    final boolean hasEvent() {
        for (Iterator<Map.Entry<KEvent64, Long>> iterator = timers.entrySet().iterator(); iterator.hasNext(); ) {
            Map.Entry<KEvent64, Long> entry = iterator.next();
            if (System.nanoTime() - entry.getValue() >= 0) {
                KEvent64 timer = entry.getKey();
                timer.fflags = 0;
                timer.data = 1; // how often it ran out
                pendingEventList.add(timer);
                iterator.remove();
            }
        }
        return !pendingEventList.isEmpty();
    }

    public KEvent(int oflags) {
        super(oflags);
    }

    private static final int EV_ADD = 0x0001; /* add event to kq (implies enable) */
    private static final int EV_DELETE = 0x0002; /* delete event from kq */
    public static final int EV_ENABLE = 0x0004; /* enable event */
    public static final int EV_DISABLE = 0x0008; /* disable event (not reported) */
    private static final int EV_ONESHOT = 0x0010; /* only report one occurrence */
    private static final int EV_RECEIPT = 0x0040; /* force EV_ERROR on success, data == 0 */
    private static final int EV_ERROR = 0x4000; /* error, data contains errno */

    /*
     * On input, NOTE_TRIGGER causes the event to be triggered for output.
     */
    private static final int NOTE_TRIGGER = 0x01000000;

    private static final int NOTE_NSECONDS = 0x00000004; /* data is nanoseconds */
    private static final int NOTE_ABSOLUTE = 0x00000008; /* absolute timeout */
    private static final int NOTE_LEEWAY = 0x00000010; /* ext[1] holds leeway for power aware timers */

    private void processKev(KEvent64 kev) {
        switch (kev.filter) {
            case EVFILT_USER: {
                if ((kev.fflags & NOTE_TRIGGER) != 0) {
                    KEvent64 reg = registerMap.get(kev.hashCode());
                    if (reg == null) {
                        throw new IllegalStateException();
                    } else {
                        pendingEventList.add(reg);
                    }
                } else {
                    if ((kev.flags & EV_ADD) != 0) {
                        registerMap.put(kev.hashCode(), kev);
                    }
                    if ((kev.flags & EV_DELETE) != 0) {
                        throw new UnsupportedOperationException();
                    }
                    if ((kev.flags & EV_ENABLE) != 0) {
                        throw new UnsupportedOperationException();
                    }
                    if ((kev.flags & EV_DISABLE) != 0) {
                        throw new UnsupportedOperationException();
                    }
                }
                break;
            }
            case EVFILT_TIMER:
                processTimer(kev);
                break;
            case EVFILT_VM:
            case EVFILT_MACHPORT: {
                if ((kev.flags & EV_ADD) != 0) {
                    registerMap.put(kev.hashCode(), kev);
                }
                if ((kev.flags & EV_DELETE) != 0) {
                    throw new UnsupportedOperationException();
                }
                if (kev.isEnabled() && kev.isDisabled()) {
                    throw new UnsupportedOperationException();
                }
                break;
            }
            case EVFILT_SIGNAL:
            default:
                throw new UnsupportedOperationException("filter=" + kev.filter);
        }
    }

    /**
     * The timer that libdispatch has for each of its clocks: once, at a time of the calendar in nanoseconds.
     */
    private void processTimer(KEvent64 kev) {
        if (kev.flags != (EV_ADD | EV_ENABLE | EV_ONESHOT | EV_RECEIPT) || kev.fflags != (NOTE_NSECONDS | NOTE_ABSOLUTE | NOTE_LEEWAY)) {
            throw new UnsupportedOperationException("kev=" + kev);
        }
        Instant now = Instant.now();
        long delay = kev.data - TimeUnit.SECONDS.toNanos(now.getEpochSecond()) - now.getNano();
        timers.keySet().removeIf(timer -> timer.ident == kev.ident); // it sets the timer again
        timers.put(kev, System.nanoTime() + delay);
    }

    /**
     * @param eventlist takes the receipts that the changes ask for, null for none. It may be the changelist itself.
     * @return how many receipts there are. With one the call returns at once, without the events that are there.
     */
    public int processChangeList(Pointer changelist, int nchanges, Pointer eventlist, int nevents) {
        int size = UnidbgStructure.calculateSize(KEvent64.class);
        int receipts = 0;
        Pointer ptr = changelist;
        for (int i = 0; i < nchanges; i++, ptr = ptr.share(size)) {
            KEvent64 kev = new KEvent64(ptr);
            kev.unpack();
            if (log.isDebugEnabled()) {
                log.debug("processChangeList i={}, kev={}", i, kev);
            }
            processKev(kev);
            if ((kev.flags & EV_RECEIPT) != 0 && eventlist != null && receipts < nevents) {
                KEvent64 receipt = new KEvent64(eventlist.share((long) receipts * size));
                receipt.copy(kev);
                receipt.flags = EV_ERROR;
                receipt.data = 0;
                receipt.pack();
                receipts++;
            }
        }
        return receipts;
    }

    @Override
    public void close() {
        registerMap.clear();
        timers.clear();
        pendingEventList.clear();
    }

}
