package com.github.unidbg.linux.android.dvm.array;

import com.github.unidbg.Emulator;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;

public class BooleanArray extends BaseArray<boolean[]> implements PrimitiveArray<boolean[]> {

    public BooleanArray(VM vm, boolean[] value) {
        super(vm.resolveClass("[Z"), value);
    }

    @Override
    public int length() {
        return value.length;
    }

    public void setValue(boolean[] value) {
        super.value = value;
    }

    @Override
    public void setData(int start, boolean[] data) {
        System.arraycopy(data, 0, value, start, data.length);
    }

    @Override
    public void _GetArrayRegion(int start, int length, Pointer buf) {
        for (int i = 0; i < length; i++) {
            buf.setByte(i, (byte) (value[start + i] ? VM.JNI_TRUE : VM.JNI_FALSE));
        }
    }

    @Override
    public void _SetArrayRegion(int start, int length, Pointer buf) {
        for (int i = 0; i < length; i++) {
            value[start + i] = buf.getByte(i) != VM.JNI_FALSE;
        }
    }

    @Override
    public UnidbgPointer _GetArrayCritical(Emulator<?> emulator, Pointer isCopy) {
        if (isCopy != null) {
            isCopy.setByte(0, (byte) VM.JNI_TRUE);
        }
        UnidbgPointer pointer = this.allocateCopy(emulator, value.length);
        _GetArrayRegion(0, value.length, pointer);
        return pointer;
    }

    @Override
    public void _ReleaseArrayCritical(Pointer elems, int mode) {
        switch (mode) {
            case VM.JNI_COMMIT:
                _SetArrayRegion(0, value.length, elems);
                break;
            case 0:
                _SetArrayRegion(0, value.length, elems);
            case VM.JNI_ABORT:
                this.freeCopy(elems);
                break;
        }
    }
}
