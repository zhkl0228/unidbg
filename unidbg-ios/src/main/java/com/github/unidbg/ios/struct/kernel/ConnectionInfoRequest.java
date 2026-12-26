package com.github.unidbg.ios.struct.kernel;

import com.github.unidbg.pointer.UnidbgStructure;
import com.sun.jna.Pointer;

import java.util.Arrays;
import java.util.List;

/**
 * so_cinforeq64
 */
public class ConnectionInfoRequest extends UnidbgStructure {

    public ConnectionInfoRequest(Pointer p) {
        super(p);
    }

    public int cid;
    public int flags;
    public int ifindex; /* (last) outbound interface */
    public int error; /* most recent error */
    public long src;
    public int src_len;
    public long dst;
    public int dst_len;
    public int aux_type;
    public long aux_data;
    public int aux_len;

    @Override
    protected List<String> getFieldOrder() {
        return Arrays.asList("cid", "flags", "ifindex", "error", "src", "src_len", "dst", "dst_len", "aux_type", "aux_data", "aux_len");
    }

}
