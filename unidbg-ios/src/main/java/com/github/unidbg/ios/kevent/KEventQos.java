package com.github.unidbg.ios.kevent;

import com.sun.jna.Pointer;

import java.util.Arrays;
import java.util.List;

/**
 * struct kevent_qos_s
 */
public class KEventQos extends KEvent {

    public KEventQos(Pointer p) {
        super(p);
    }

    public int qos; /* quality of service */
    public int xflags; /* extra filter-specific flags */
    public long[] ext = new long[4]; /* filter-specific extensions */

    @Override
    int getQos() {
        return qos;
    }

    @Override
    void setQos(int qos) {
        this.qos = qos;
    }

    @Override
    long[] getExtensions() {
        return ext;
    }

    @Override
    void setExtensions(long[] ext) {
        this.ext = ext;
    }

    @Override
    protected List<String> getFieldOrder() {
        return Arrays.asList("ident", "filter", "flags", "qos", "udata", "fflags", "xflags", "data", "ext");
    }

}
