package com.github.unidbg.ios.kevent;

import com.github.unidbg.pointer.UnidbgStructure;
import com.sun.jna.Pointer;

import java.util.Arrays;
import java.util.List;

/**
 * struct kevent of 64-bit code
 */
public class KEvent extends UnidbgStructure {

    public KEvent(Pointer p) {
        super(p);
    }

    public long ident; /* identifier for this event */
    public short filter; /* filter for event */
    public short flags; /* general flags */
    public int fflags; /* filter-specific flags */
    public long data; /* filter-specific data */
    public long udata; /* opaque user data identifier */

    /**
     * @return the filter-specific extensions, null for this one that has none
     */
    long[] getExtensions() {
        return null;
    }

    void setExtensions(long[] ext) {
    }

    /**
     * @param size how much follows a message that came with the event, which this one cannot tell
     */
    void setAuxiliarySize(int size) {
    }

    /**
     * @return the priority of the thread that is to get the event, 0 for this one that has none
     */
    int getQos() {
        return 0;
    }

    void setQos(int qos) {
    }

    /**
     * Takes the values of another one of the same struct.
     */
    final void set(KEvent other) {
        ident = other.ident;
        filter = other.filter;
        flags = other.flags;
        fflags = other.fflags;
        data = other.data;
        udata = other.udata;
        setExtensions(other.getExtensions());
        setQos(other.getQos());
    }

    @Override
    protected List<String> getFieldOrder() {
        return Arrays.asList("ident", "filter", "flags", "fflags", "data", "udata");
    }

}
