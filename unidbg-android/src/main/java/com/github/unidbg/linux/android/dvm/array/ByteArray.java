package com.github.unidbg.linux.android.dvm.array;

import com.github.unidbg.Emulator;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;
import org.apache.commons.codec.binary.Hex;

public class ByteArray extends BaseArray<byte[]> implements PrimitiveArray<byte[]> {

    public ByteArray(VM vm, byte[] value) {
        super(vm.resolveClass("[B"), value);
    }

    @Override
    public int length() {
        return value.length;
    }

    public void setValue(byte[] value) {
        super.value = value;
    }

    @Override
    public void setData(int start, byte[] data) {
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
        UnidbgPointer pointer = this.allocateCopy(emulator, value.length);
        pointer.write(0, value, 0, value.length);
        return pointer;
    }

    @Override
    public void _ReleaseArrayCritical(Pointer elems, int mode) {
        switch (mode) {
            case VM.JNI_COMMIT:
                this.setValue(elems.getByteArray(0, this.value.length));
                break;
            case 0:
                this.setValue(elems.getByteArray(0, this.value.length));
            case VM.JNI_ABORT:
                this.freeCopy(elems);
                break;
        }
    }

    @Override
    public String toString() {
        if (value != null && value.length <= 64) {
            return "[B@0x" + Hex.encodeHexString(value);
        } else {
            return super.toString();
        }
    }
}
