package com.github.unidbg.linux.android.dvm.array;

import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.VM;
import com.sun.jna.Pointer;

abstract class BasePrimitiveArray<T> extends BaseArray<T> implements PrimitiveArray<T> {

    BasePrimitiveArray(DvmClass objectType, T value) {
        super(objectType, value);
    }

    /**
     * What native code stored goes to the array of Java itself, which others may have too.
     */
    @Override
    public final void _ReleaseArrayCritical(Pointer elems, int mode) {
        if (mode == 0 || mode == VM.JNI_COMMIT) {
            _SetArrayRegion(0, length(), elems);
        }
        if (mode == 0 || mode == VM.JNI_ABORT) {
            freeCopy(elems);
        }
    }

}
