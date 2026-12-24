package com.github.unidbg.linux.android.dvm.array;

import com.github.unidbg.Emulator;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;

public class DoubleArray extends BaseArray<double[]> implements PrimitiveArray<double[]> {

    public DoubleArray(VM vm, double[] value) {
        super(vm.resolveClass("[D"), value);
    }

    @Override
    public int length() {
        return value.length;
    }

    public void setValue(double[] value) {
        super.value = value;
    }

    @Override
    public void setData(int start, double[] data) {
        System.arraycopy(data, 0, value, start, data.length);
    }

    @Override
    public void _GetArrayRegion(int start, int length, Pointer buf) {
        buf.write(0, value, start, length);
    }

    @Override
    public void _SetArrayRegion(int start, int length, Pointer buf) {
        buf.read(0, value, start, length);
    }

    @Override
    public UnidbgPointer _GetArrayCritical(Emulator<?> emulator, Pointer isCopy) {
        if (isCopy != null) {
            isCopy.setByte(0, (byte) VM.JNI_TRUE);
        }
        UnidbgPointer pointer = this.allocateCopy(emulator, value.length * 8);
        pointer.write(0, value, 0, value.length);
        return pointer;
    }

    @Override
    public void _ReleaseArrayCritical(Pointer elems, int mode) {
        switch (mode) {
            case VM.JNI_COMMIT:
                this.setValue(elems.getDoubleArray(0, this.value.length));
                break;
            case 0:
                this.setValue(elems.getDoubleArray(0, this.value.length));
            case VM.JNI_ABORT:
                this.freeCopy(elems);
                break;
        }
    }
}
