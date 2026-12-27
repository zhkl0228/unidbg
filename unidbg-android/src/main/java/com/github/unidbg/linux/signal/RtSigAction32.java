package com.github.unidbg.linux.signal;

import com.sun.jna.Pointer;

import java.util.Arrays;
import java.util.List;

/**
 * That of rt_sigaction for 32-bit code: the mask is behind the other fields, and has all 64 signals.
 */
public class RtSigAction32 extends SigAction {

    public RtSigAction32(Pointer p) {
        super(p);
    }

    public int sa_handler; // ptr
    public int sa_restorer; // ptr

    @Override
    public long getSaHandler() {
        return sa_handler;
    }

    @Override
    public void setSaHandler(long sa_handler) {
        this.sa_handler = (int) sa_handler;
    }

    @Override
    public long getSaRestorer() {
        return sa_restorer;
    }

    @Override
    public void setSaRestorer(long sa_restorer) {
        this.sa_restorer = (int) sa_restorer;
    }

    public int sa_flags;
    public int sa_mask;
    public int sa_mask_high; // a long would be aligned

    @Override
    public long getMask() {
        return (long) sa_mask_high << 32 | sa_mask & 0xffffffffL;
    }

    @Override
    public void setMask(long mask) {
        this.sa_mask = (int) mask;
        this.sa_mask_high = (int) (mask >>> 32);
    }

    @Override
    public int getFlags() {
        return sa_flags;
    }

    @Override
    public void setFlags(int flags) {
        this.sa_flags = flags;
    }

    @Override
    protected List<String> getFieldOrder() {
        return Arrays.asList("sa_handler", "sa_flags", "sa_restorer", "sa_mask", "sa_mask_high");
    }

}
