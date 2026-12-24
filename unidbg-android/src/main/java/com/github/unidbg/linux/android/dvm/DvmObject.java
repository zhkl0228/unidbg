package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.linux.android.dvm.jni.ProxyDvmObject;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;

import java.util.ArrayList;
import java.util.List;

public class DvmObject<T> {

    private final DvmClass objectType;
    protected T value;
    private final BaseVM vm;

    protected DvmObject(DvmClass objectType, T value) {
        this(objectType == null ? null : objectType.vm, objectType, value);
    }

    private DvmObject(BaseVM vm, DvmClass objectType, T value) {
        this.vm = vm;
        this.objectType = objectType;
        this.value = value;
    }

    @SuppressWarnings("unchecked")
    final void setValue(Object obj) {
        this.value = (T) obj;
    }

    public T getValue() {
        return value;
    }

    private int refEntry;

    final int getRefEntry() {
        if (refEntry == 0) {
            refEntry = IndirectRef.newEntry();
        }
        return refEntry;
    }

    final void renewRefEntry() {
        refEntry = IndirectRef.newEntry();
    }

    /**
     * @return the local reference to this object, to pass to a native function: the object must have been added to the vm.
     */
    @Override
    public int hashCode() {
        return getRefEntry() | IndirectRef.LOCAL;
    }

    public DvmClass getObjectType() {
        return objectType;
    }

    protected boolean isInstanceOf(DvmClass dvmClass) {
        return objectType != null && objectType.isInstance(dvmClass);
    }

    @SuppressWarnings("unused")
    public void callJniMethod(Emulator<?> emulator, String method, Object...args) {
        callNative(emulator, method, args);
    }

    @SuppressWarnings("unused")
    public boolean callJniMethodBoolean(Emulator<?> emulator, String method, Object...args) {
        return BaseVM.valueOf(callJniMethodInt(emulator, method, args));
    }

    @SuppressWarnings("unused")
    public int callJniMethodInt(Emulator<?> emulator, String method, Object...args) {
        return callNative(emulator, method, args).intValue();
    }

    @SuppressWarnings("unused")
    public long callJniMethodLong(Emulator<?> emulator, String method, Object...args) {
        return callNative(emulator, method, args).longValue();
    }

    private Number callNative(Emulator<?> emulator, String method, Object[] args) {
        checkObjectType();
        return vm.localRefs.call(() -> callJniMethod(emulator, vm, objectType, this, method, args));
    }

    private void checkObjectType() {
        if (objectType == null) {
            throw new IllegalStateException("objectType is null");
        }
    }

    @SuppressWarnings("unused")
    public <V extends DvmObject<?>> V callJniMethodObject(Emulator<?> emulator, String method, Object...args) {
        checkObjectType();
        return vm.localRefs.call(() -> vm.getObject(callJniMethod(emulator, vm, objectType, this, method, args).intValue()));
    }

    protected static Number callJniMethod(Emulator<?> emulator, VM vm, DvmClass objectType, DvmObject<?> thisObj, String method, Object...args) {
        UnidbgPointer fnPtr = objectType.findNativeFunction(emulator, method);
        List<Object> list = new ArrayList<>(10);
        list.add(vm.getJNIEnv());
        list.add(thisObj);
        if (args != null) {
            for (Object arg : args) {
                if (arg instanceof Boolean) {
                    list.add((Boolean) arg ? VM.JNI_TRUE : VM.JNI_FALSE);
                } else if (arg instanceof DvmAwareObject ||
                        arg instanceof String ||
                        arg instanceof byte[] ||
                        arg instanceof char[] ||
                        arg instanceof short[] ||
                        arg instanceof int[] ||
                        arg instanceof long[] ||
                        arg instanceof float[] ||
                        arg instanceof double[] ||
                        arg instanceof Object[] ||
                        arg instanceof Enum) {
                    list.add(ProxyDvmObject.createObject(vm, arg));
                } else {
                    list.add(arg);
                }
            }
        }
        Memory memory = emulator.getMemory();
        long sp = memory.getStackPoint();
        try {
            ((BaseVM) vm).toReferences(list);
            return Module.emulateFunction(emulator, fnPtr.peer, list.toArray());
        } finally {
            memory.setStackPoint(sp);
        }
    }

    @Override
    public String toString() {
        if (value instanceof Enum) {
            return value.toString();
        }

        if (objectType == null) {
            return getClass().getSimpleName() + "{" +
                    "value=" + value +
                    '}';
        }

        return objectType.getName() + "@" + Integer.toHexString(hashCode());
    }

    protected MemoryBlock memoryBlock;

    protected final UnidbgPointer allocateMemoryBlock(Emulator<?> emulator, int length) {
        if (memoryBlock == null) {
            memoryBlock = emulator.getMemory().malloc(length, true);
        }
        return memoryBlock.getPointer();
    }

    protected final void freeMemoryBlock(Pointer pointer) {
        if (this.memoryBlock != null && (pointer == null || this.memoryBlock.isSame(pointer))) {
            this.memoryBlock.free();
            this.memoryBlock = null;
        }
    }

    private List<MemoryBlock> copies;

    /**
     * Allocates what a function like GetByteArrayElements copies the value to. As on a device every call gives memory of
     * its own, which stays until the matching release, and {@link ReleasedCopies a while longer}.
     */
    protected final UnidbgPointer allocateCopy(Emulator<?> emulator, int length) {
        MemoryBlock copy = emulator.getMemory().malloc(length, true);
        if (copies == null) {
            copies = new ArrayList<>(1);
        }
        copies.add(copy);
        return copy.getPointer();
    }

    protected final void freeCopy(Pointer pointer) {
        for (int i = 0; copies != null && i < copies.size(); i++) {
            if (copies.get(i).isSame(pointer)) {
                vm.releasedCopies.add(copies.remove(i));
                return;
            }
        }
    }

    final boolean hasMemoryBlock() {
        return memoryBlock != null || (copies != null && !copies.isEmpty());
    }

    final void onDeleteRef() {
        freeMemoryBlock(null);
        if (copies != null) {
            copies.forEach(vm.releasedCopies::add);
            copies = null;
        }
    }

}
