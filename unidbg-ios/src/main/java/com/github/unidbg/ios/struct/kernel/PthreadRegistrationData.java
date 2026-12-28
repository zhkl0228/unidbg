package com.github.unidbg.ios.struct.kernel;

import com.github.unidbg.Emulator;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.pointer.UnidbgStructure;
import com.sun.jna.Pointer;
import com.sun.jna.Structure;

import java.util.Arrays;
import java.util.List;

/**
 * The begin of struct _pthread_registration_data: what libsystem_pthread and the kernel tell each other. That of iOS 7 has none.
 * <p>The library and the kernel knew where the data of a thread is up to iOS 9, and the version was 0.
 * <p>Since iOS 11 two offsets follow, and then something for the library: the default policy of a mutex, and before it since
 * iOS 12 a hint where to put stacks. It has set both to 0 already, which means its own default and no address. Since iOS 14
 * the library tells where a thread has the bit that somebody may join it, which nobody here asks for, and since iOS 15 where it is
 * to be told that its time is over, which threads take in turn here. Since iOS 27 it gives the kernel one more place in the data of
 * a thread, 0x780, which no library reads: what for is not published.
 */
public class PthreadRegistrationData extends UnidbgStructure {

    private static final int SIZE = 24; // of iOS 8 and 9
    private static final int SIZE_WITH_TSD = 28; // of iOS 10
    private static final int SIZE_WITH_PORT = 40;
    private static final int SIZE_WITH_STACK_HINT = 48;
    private static final int SIZE_WITH_JOINABLE = 52;
    private static final int SIZE_WITH_QUANTUM = 56;
    private static final int SIZE_OF_27 = 60;
    private static final List<Integer> SIZES = Arrays.asList(SIZE_WITH_TSD, SIZE_WITH_PORT, SIZE_WITH_STACK_HINT, SIZE_WITH_JOINABLE, SIZE_WITH_QUANTUM, SIZE_OF_27);

    private static final int TSD_OFFSET = 24;
    private static final int MACH_THREAD_SELF_OFFSET = 32;

    private final int dataSize;
    private final int tsdOffset; // from the pthread_t of a thread to its data, 0 when it is not told
    private final int portOffset; // of the port of a thread in its data, 0 when only the library knows it

    public PthreadRegistrationData(Pointer p, int dataSize) {
        super(p);
        setAlignType(Structure.ALIGN_NONE);
        unpack();
        this.dataSize = dataSize;
        this.tsdOffset = dataSize < SIZE_WITH_TSD ? 0 : p.getInt(TSD_OFFSET);
        this.portOffset = dataSize < SIZE_WITH_PORT ? 0 : p.getInt(MACH_THREAD_SELF_OFFSET);
    }

    public long version; /* copy-in */
    public long dispatch_queue_offset; /* copy-in */
    public long main_qos; /* copy-out */

    public boolean isKnown() {
        return dataSize == SIZE ? version == 0 : version == dataSize && SIZES.contains(dataSize);
    }

    /**
     * @return where a thread has its data, from its pthread_t on
     */
    public int getTsdOffset(Emulator<?> emulator) {
        return tsdOffset == 0 ? Pthread.getTsdOffset(emulator) : tsdOffset;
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
        return Arrays.asList("version", "dispatch_queue_offset", "main_qos");
    }

}
