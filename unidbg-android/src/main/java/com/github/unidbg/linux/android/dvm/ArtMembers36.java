package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.pointer.UnidbgPointer;

import java.util.List;

/**
 * The structures of ART in Android 16, sdk 36, for 64-bit code. An ArtField is that of {@link ArtMembers}.
 * <pre>
 * class ArtMethod {                                // art/runtime/art_method.h
 *   uint32_t declaring_class_;                     // stands for the class
 *   uint32_t access_flags_;                        // static, native and constructor, not the visibility
 *   uint32_t dex_method_index_;                    // not known
 *   uint16_t method_index_;                        // not known
 *   uint16_t hotness_count_;                       // not known
 *   void* data_;                                   // the native function, else stands for the code item
 *   void* entry_point_from_quick_compiled_code_;   // stands for the code of the method
 * };
 * </pre>
 * There is no HandleScope: the references to the object arguments of a native method are in the frame of its caller. A
 * jobject is the address of one there too.
 */
final class ArtMembers36 extends ArtMembers {

    private static final int METHOD_ACCESS_FLAGS = 0x4;
    private static final int METHOD_DEX_METHOD_INDEX = 0x8;
    private static final int METHOD_METHOD_INDEX = 0xc; // and hotness_count_
    private static final int METHOD_DATA = 0x10;
    private static final int METHOD_ENTRY_POINT_FROM_QUICK_COMPILED_CODE = 0x18;
    private static final int METHOD_SIZE = 0x20;

    ArtMembers36(AndroidEmulator emulator) {
        super(emulator);
    }

    @Override
    long addMethod(DvmMethod method, UnidbgPointer fnPtr) {
        UnidbgPointer pointer = methods.allocate(METHOD_SIZE);
        pointer.setInt(0, declaringClass(method.getDvmClass().getClassName()));
        pointer.setInt(METHOD_ACCESS_FLAGS, (method.isStatic() ? ACC_STATIC : 0) | (method.isConstructor() ? ACC_CONSTRUCTOR : 0));
        pointer.setInt(METHOD_DEX_METHOD_INDEX, UNKNOWN);
        pointer.setInt(METHOD_METHOD_INDEX, UNKNOWN);
        pointer.setPointer(METHOD_DATA, UnidbgPointer.pointer(emulator, missing("code item of " + method.getSignature())));
        pointer.setPointer(METHOD_ENTRY_POINT_FROM_QUICK_COMPILED_CODE, UnidbgPointer.pointer(emulator, missing("compiled code of " + method.getSignature())));
        if (fnPtr != null) {
            registerNative(pointer.peer, method, fnPtr);
        }
        return pointer.peer;
    }

    @Override
    void registerNative(long id, DvmMethod method, UnidbgPointer fnPtr) {
        UnidbgPointer pointer = emulator.getMemory().pointer(id);
        pointer.setInt(METHOD_ACCESS_FLAGS, pointer.getInt(METHOD_ACCESS_FLAGS) | ACC_NATIVE);
        pointer.setPointer(METHOD_DATA, fnPtr);
    }

    @Override
    UnidbgPointer pushHandleScope(List<DvmObject<?>> objects) {
        return push(allocateReferences(0, objects));
    }

}
