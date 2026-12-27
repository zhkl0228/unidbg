package com.github.unidbg.linux.android.dvm.array;

import com.github.unidbg.Emulator;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;

public class CharArray extends BasePrimitiveArray<char[]> {

    public CharArray(VM vm, char[] value) {
        super(vm.resolveClass("[C"), value);
    }

    @Override
    public int length() {
        return value.length;
    }

    public void setValue(char[] value) {
        super.value = value;
    }

    @Override
    public void setData(int start, char[] data) {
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
        UnidbgPointer pointer = this.allocateCopy(emulator, value.length * 2);
        pointer.write(0, value, 0, value.length);
        return pointer;
    }

    @Override
    public String toString() {
        if (value != null && value.length <= 64) {
            return "[C@" + new String(value);
        } else {
            return super.toString();
        }
    }
}
