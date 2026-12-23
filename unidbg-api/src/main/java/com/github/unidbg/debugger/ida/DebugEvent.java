package com.github.unidbg.debugger.ida;

import org.apache.commons.codec.binary.Hex;

/**
 * A debug event as the server packs it (append_debug_event): the event id, the process and thread, the address,
 * whether it is handled, then the data of its kind. The ids are those of event_id_t since IDA 9.
 */
final class DebugEvent {

    static final int PROCESS_STARTED = 1;
    static final int PROCESS_EXITED = 2;
    static final int BREAKPOINT = 5;
    static final int STEP = 6;
    static final int LIB_LOADED = 8;
    static final int PROCESS_ATTACHED = 11;
    static final int PROCESS_DETACHED = 12;
    static final int PROCESS_SUSPENDED = 13;

    static final long BADADDR = -1;

    final int eid;
    private final byte[] data;

    private DebugEvent(int eid, byte[] data) {
        this.eid = eid;
        this.data = data;
    }

    byte[] pack() {
        return data.clone();
    }

    /**
     * Reads an event the client sends back, as extract_debug_event unpacks it; returns its id. Only the kinds the
     * server sends come back.
     */
    static void read(PacketReader reader) {
        int eid = reader.sdd();
        reader.dd(); // pid
        reader.dd(); // tid
        reader.ea();
        reader.dd(); // handled
        switch (eid) {
            case PROCESS_STARTED:
            case PROCESS_ATTACHED:
            case LIB_LOADED:
                reader.skipStr();
                reader.ea(); // base
                reader.ea(); // size
                reader.ea(); // rebase_to
                break;
            case PROCESS_EXITED:
                reader.dd(); // exit_code
                break;
            case BREAKPOINT:
                reader.ea(); // hea
                reader.ea(); // kea
                break;
            case STEP:
            case PROCESS_DETACHED:
            case PROCESS_SUSPENDED:
                break;
            default:
                throw new IllegalArgumentException("Not an event the server sends: " + eid);
        }
        reader.finish();
    }

    private static PacketWriter header(int eid, int pid, long ea, boolean handled) {
        return new PacketWriter().dd(eid).dd(pid).dd(pid).ea(ea).dd(handled ? 1 : 0);
    }

    /**
     * A module event (PROCESS_STARTED, PROCESS_ATTACHED, LIB_LOADED): its name, base, size and the address to rebase
     * the database to, or {@link #BADADDR}.
     */
    static DebugEvent module(int eid, int pid, long ea, String name, long base, long size) {
        return new DebugEvent(eid, header(eid, pid, ea, true).str(name).ea(base).ea(size).ea(DebugEvent.BADADDR).toByteArray());
    }

    /**
     * A breakpoint the client set was reached: no hardware breakpoint, and no kernel address.
     */
    static DebugEvent breakpoint(int pid, long ea) {
        return new DebugEvent(BREAKPOINT, header(BREAKPOINT, pid, ea, false).ea(BADADDR).ea(BADADDR).toByteArray());
    }

    static DebugEvent step(int pid, long ea) {
        return new DebugEvent(STEP, header(STEP, pid, ea, false).toByteArray());
    }

    static DebugEvent suspended(int pid, long ea) {
        return new DebugEvent(PROCESS_SUSPENDED, header(PROCESS_SUSPENDED, pid, ea, false).toByteArray());
    }

    static DebugEvent detached(int pid) {
        return new DebugEvent(PROCESS_DETACHED, header(PROCESS_DETACHED, pid, BADADDR, true).toByteArray());
    }

    static DebugEvent exited(int pid, int exitCode) {
        return new DebugEvent(PROCESS_EXITED, header(PROCESS_EXITED, pid, BADADDR, false).dd(exitCode).toByteArray());
    }

    @Override
    public String toString() {
        return "DebugEvent{eid=" + eid + ", data=" + Hex.encodeHexString(data) + '}';
    }
}
