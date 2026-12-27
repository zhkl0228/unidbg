package com.github.unidbg.ios.struct.kernel;

import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.pointer.UnidbgStructure;
import com.sun.jna.Pointer;
import com.sun.jna.Structure;

import java.util.Arrays;
import java.util.List;

/**
 * The begin of struct _pthread_registration_data: what libsystem_pthread and the kernel tell each other. That of iOS 7 has none.
 * <p>Since iOS 11 two offsets follow, and then something for the library: the default policy of a mutex, and before it since
 * iOS 12 a hint where to put stacks. It has set both to 0 already, which means its own default and no address.
 */
public class PthreadRegistrationData extends UnidbgStructure {

    private static final int SIZE = 28; // of iOS 10
    private static final int SIZE_WITH_PORT = 40;
    private static final int SIZE_WITH_STACK_HINT = 48;

    private static final int MACH_THREAD_SELF_OFFSET = 32;

    private final int dataSize;
    private final int portOffset; // of the port of a thread in its data, 0 when only the library knows it

    public PthreadRegistrationData(Pointer p, int dataSize) {
        super(p);
        setAlignType(Structure.ALIGN_NONE);
        unpack();
        this.dataSize = dataSize;
        this.portOffset = dataSize < SIZE_WITH_PORT ? 0 : p.getInt(MACH_THREAD_SELF_OFFSET);
    }

    public long version; /* copy-in */
    public long dispatch_queue_offset; /* copy-in */
    public long main_qos; /* copy-out */
    public int tsd_offset; /* copy-in */

    public boolean isKnown() {
        return version == dataSize && (dataSize == SIZE || dataSize == SIZE_WITH_PORT || dataSize == SIZE_WITH_STACK_HINT);
    }

    /**
     * Gives a new thread its port, if the library does not do that itself.
     */
    public void setThreadPort(UnidbgPointer tsd, int port) {
        if (portOffset != 0) {
            tsd.setLong(portOffset, port);
        }
    }

    @Override
    protected List<String> getFieldOrder() {
        return Arrays.asList("version", "dispatch_queue_offset", "main_qos", "tsd_offset");
    }

}
