package com.github.unidbg.ios.kevent;

import com.sun.jna.Pointer;

import java.util.ArrayList;
import java.util.List;

/**
 * struct kevent64_s
 */
public class KEvent64 extends KEvent {

    public KEvent64(Pointer p) {
        super(p);
    }

    public long[] ext = new long[2]; /* filter-specific extensions */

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
        List<String> fields = new ArrayList<>(super.getFieldOrder());
        fields.add("ext");
        return fields;
    }

}
