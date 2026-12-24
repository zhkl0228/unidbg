package com.github.unidbg.linux.android.dvm.api;

import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.pointer.UnidbgPointer;
import unicorn.UnicornConst;

/**
 * A java.nio.ByteBuffer over memory of the emulator. Its value is the pointer to that memory: what native code writes is
 * read there, and the other way round.
 */
public class DirectByteBuffer extends DvmObject<UnidbgPointer> {

    /**
     * As ByteBuffer.allocateDirect: filled with zeros. The memory stays until the emulator is closed. To free it before,
     * allocate it with {@link com.github.unidbg.memory.Memory#malloc(int, boolean)} and pass its pointer to the constructor.
     */
    public static DirectByteBuffer allocate(VM vm, int capacity) {
        UnidbgPointer address = vm.getEmulator().getMemory().mmap(capacity, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
        return new DirectByteBuffer(vm, address, capacity);
    }

    private static DvmClass resolveClass(VM vm) {
        DvmClass buffer = vm.resolveClass("java/nio/Buffer");
        DvmClass byteBuffer = vm.resolveClass("java/nio/ByteBuffer", buffer);
        DvmClass mappedByteBuffer = vm.resolveClass("java/nio/MappedByteBuffer", byteBuffer);
        return vm.resolveClass("java/nio/DirectByteBuffer", mappedByteBuffer);
    }

    private final int capacity;

    public DirectByteBuffer(VM vm, UnidbgPointer address, int capacity) {
        super(resolveClass(vm), address.share(0, capacity));
        this.capacity = capacity;
    }

    public int capacity() {
        return capacity;
    }

}
