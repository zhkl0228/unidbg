package com.github.unidbg.linux.android.dvm.array;

import com.github.unidbg.Emulator;
import com.github.unidbg.linux.android.dvm.Array;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;

public interface PrimitiveArray<T> extends Array<T> {

    /**
     * Copy elements to native memory.
     */
    void _GetArrayRegion(int start, int length, Pointer buf);

    /**
     * Copy elements from native memory.
     */
    void _SetArrayRegion(int start, int length, Pointer buf);

    UnidbgPointer _GetArrayCritical(Emulator<?> emulator, Pointer isCopy);

    void _ReleaseArrayCritical(Pointer elems, int mode);

}
