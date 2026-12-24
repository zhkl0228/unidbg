package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;

import java.io.IOException;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

/**
 * The elements of an array can still be read for a while after their release, which frees them in the end.
 */
public class ReleasedCopiesTest {

    @Test
    public void readAfterRelease() throws IOException {
        try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().build()) {
            VM vm = emulator.createDalvikVM();
            byte[] value = {1, 2, 3, 4};
            UnidbgPointer first = getAndRelease(emulator, vm, value);
            assertArrayEquals(value, first.getByteArray(0, 4));

            long mapped = getMappedSize(emulator);
            for (int i = 1; i < 16; i++) {
                getAndRelease(emulator, vm, new byte[4]);
            }
            assertArrayEquals(value, first.getByteArray(0, 4));
            for (int i = 0; i < 100; i++) {
                getAndRelease(emulator, vm, new byte[4]);
            }
            assertEquals(mapped + 15L * emulator.getPageAlign(), getMappedSize(emulator));
            getAndRelease(emulator, vm, new byte[0x200000]);
            assertEquals(mapped - emulator.getPageAlign() + 0x200000, getMappedSize(emulator));
        }
    }

    private static UnidbgPointer getAndRelease(AndroidEmulator emulator, VM vm, byte[] value) {
        ByteArray array = new ByteArray(vm, value);
        UnidbgPointer pointer = array._GetArrayCritical(emulator, null);
        array._ReleaseArrayCritical(pointer, VM.JNI_ABORT);
        return pointer;
    }

    private static long getMappedSize(AndroidEmulator emulator) {
        return emulator.getMemory().getMemoryMap().stream().mapToLong(map -> map.size).sum();
    }
}
