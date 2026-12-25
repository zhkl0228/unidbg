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

    @Override
    protected List<String> getFieldOrder() {
        return Arrays.asList("ident", "filter", "flags", "fflags", "data", "udata");
    }

}
