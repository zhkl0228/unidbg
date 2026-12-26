package com.github.unidbg.ios.struct.kernel;

import com.github.unidbg.ios.mach.Mach;
import com.github.unidbg.pointer.UnidbgStructure;
import com.sun.jna.Pointer;

import java.util.Arrays;
import java.util.List;

public class MachMsgPortDescriptor extends UnidbgStructure {

    public MachMsgPortDescriptor(Pointer p) {
        super(p);
    }

    public int name;
    public int pad1;
    public short pad2;
    public byte disposition;
    public byte type;

    /**
     * @param name of a port that the receiver gets a send right to
     */
    public void setSendRight(int name) {
        this.name = name;
        pad1 = 0;
        pad2 = 0;
        disposition = Mach.MACH_MSG_TYPE_MOVE_SEND;
        type = Mach.MACH_MSG_PORT_DESCRIPTOR;
    }

    @Override
    protected List<String> getFieldOrder() {
        return Arrays.asList("name", "pad1", "pad2", "disposition", "type");
    }
}
