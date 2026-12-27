package com.github.unidbg.ios.struct.kernel;

import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.pointer.UnidbgStructure;
import com.sun.jna.Pointer;
import com.sun.jna.Structure;

import java.util.Arrays;
import java.util.List;

/**
 * struct _pthread_registration_data: what libsystem_pthread of iOS 12 and the kernel tell each other. That of iOS 7 has none.
 */
public class PthreadRegistrationData extends UnidbgStructure {

    public PthreadRegistrationData(Pointer p) {
        super(p);
        setAlignType(Structure.ALIGN_NONE);
    }

    public long version; /* copy-in */
    public long dispatch_queue_offset; /* copy-in */
    public long main_qos; /* copy-out */
    public int tsd_offset; /* copy-in */
    public int return_to_kernel_offset; /* copy-in */
    public int mach_thread_self_offset; /* copy-in */
    public long stack_addr_hint; /* copy-out */
    public int mutex_default_policy; /* copy-out */

    /**
     * Where the port of a thread is in its data.
     */
    public void setThreadPort(UnidbgPointer tsd, int port) {
        tsd.setLong(mach_thread_self_offset, port);
    }

    @Override
    protected List<String> getFieldOrder() {
        return Arrays.asList("version", "dispatch_queue_offset", "main_qos", "tsd_offset", "return_to_kernel_offset", "mach_thread_self_offset", "stack_addr_hint", "mutex_default_policy");
    }

}
