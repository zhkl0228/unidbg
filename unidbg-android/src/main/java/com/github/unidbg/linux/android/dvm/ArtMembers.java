package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.pointer.UnidbgPointer;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;

/**
 * The structures of ART in Android 6.0, sdk 23.
 * <pre>
 * class ArtMethod {                                // art/runtime/art_method.h
 *   uint32_t declaring_class_;                     // stands for the class
 *   uint32_t dex_cache_resolved_methods_;          // stands for the array
 *   uint32_t dex_cache_resolved_types_;            // stands for the array
 *   uint32_t access_flags_;                        // static, native and constructor, not the visibility
 *   uint32_t dex_code_item_offset_;                // 0 in a native method, else not known
 *   uint32_t dex_method_index_;                    // not known
 *   uint32_t method_index_;                        // not known
 *   // aligned to the size of a pointer
 *   void* entry_point_from_interpreter_;           // stands for the function of libart.so
 *   void* entry_point_from_jni_;                   // the native function, else 0
 *   void* entry_point_from_quick_compiled_code_;   // stands for the code of the method
 * };
 * class ArtField {                                 // art/runtime/art_field.h
 *   uint32_t declaring_class_;                     // stands for the class
 *   uint32_t access_flags_;                        // static, not the visibility
 *   uint32_t field_dex_idx_;                       // not known
 *   uint32_t offset_;                              // not known
 * };
 * class HandleScope {                              // art/runtime/handle_scope.h, on the stack
 *   HandleScope* link_;                            // 0
 *   uint32_t number_of_references_;
 *   uint32_t references_[];                        // stand for the objects, a jobject is the address of one
 * };
 * </pre>
 */
class ArtMembers extends RuntimeMembers {

    private static final int METHOD_RESOLVED_METHODS = 0x4;
    private static final int METHOD_RESOLVED_TYPES = 0x8;
    private static final int METHOD_ACCESS_FLAGS = 0xc;
    private static final int METHOD_CODE_ITEM_OFFSET = 0x10;
    private static final int METHOD_DEX_METHOD_INDEX = 0x14;
    private static final int METHOD_METHOD_INDEX = 0x18;

    private static final int FIELD_ACCESS_FLAGS = 0x4;
    private static final int FIELD_DEX_FIELD_INDEX = 0x8;
    private static final int FIELD_OFFSET = 0xc;
    private static final int FIELD_SIZE = 0x10;

    private final int entryPointFromInterpreter;
    private final int entryPointFromJni;
    private final int entryPointFromQuickCompiledCode;
    private final int methodSize;

    final Arena methods = new Arena();
    private final Arena fields = new Arena();

    ArtMembers(AndroidEmulator emulator) {
        super(emulator);

        int pointerSize = emulator.getPointerSize();
        this.entryPointFromInterpreter = emulator.is64Bit() ? 0x20 : 0x1c;
        this.entryPointFromJni = entryPointFromInterpreter + pointerSize;
        this.entryPointFromQuickCompiledCode = entryPointFromJni + pointerSize;
        this.methodSize = entryPointFromQuickCompiledCode + pointerSize;
    }

    @Override
    long addMethod(DvmMethod method, UnidbgPointer fnPtr) {
        String className = method.getDvmClass().getClassName();
        UnidbgPointer pointer = methods.allocate(methodSize);
        pointer.setInt(0, declaringClass(className));
        pointer.setInt(METHOD_RESOLVED_METHODS, (int) missing("dex_cache_resolved_methods_ of " + className));
        pointer.setInt(METHOD_RESOLVED_TYPES, (int) missing("dex_cache_resolved_types_ of " + className));
        pointer.setInt(METHOD_ACCESS_FLAGS, (method.isStatic() ? ACC_STATIC : 0) | (method.isConstructor() ? ACC_CONSTRUCTOR : 0));
        pointer.setInt(METHOD_CODE_ITEM_OFFSET, UNKNOWN);
        pointer.setInt(METHOD_DEX_METHOD_INDEX, UNKNOWN);
        pointer.setInt(METHOD_METHOD_INDEX, UNKNOWN);
        pointer.setPointer(entryPointFromInterpreter, UnidbgPointer.pointer(emulator, missing("artInterpreterToCompiledCodeBridge")));
        pointer.setPointer(entryPointFromQuickCompiledCode, UnidbgPointer.pointer(emulator, missing("compiled code of " + method.getSignature())));
        if (fnPtr != null) {
            registerNative(pointer.peer, method, fnPtr);
        }
        return pointer.peer;
    }

    @Override
    void registerNative(long id, DvmMethod method, UnidbgPointer fnPtr) {
        UnidbgPointer pointer = emulator.getMemory().pointer(id);
        pointer.setInt(METHOD_ACCESS_FLAGS, pointer.getInt(METHOD_ACCESS_FLAGS) | ACC_NATIVE);
        pointer.setInt(METHOD_CODE_ITEM_OFFSET, 0);
        pointer.setPointer(entryPointFromJni, fnPtr);
    }

    @Override
    long addField(DvmField field) {
        UnidbgPointer pointer = fields.allocate(FIELD_SIZE);
        pointer.setInt(0, declaringClass(field.getDvmClass().getClassName()));
        pointer.setInt(FIELD_ACCESS_FLAGS, field.isStatic() ? ACC_STATIC : 0);
        pointer.setInt(FIELD_DEX_FIELD_INDEX, UNKNOWN);
        pointer.setInt(FIELD_OFFSET, UNKNOWN);
        return pointer.peer;
    }

    @Override
    UnidbgPointer pushHandleScope(List<DvmObject<?>> objects) {
        int numberOffset = emulator.getPointerSize();
        ByteBuffer scope = allocateReferences(numberOffset + 4, objects);
        scope.putInt(numberOffset, objects.size());
        return push(scope).share(numberOffset + 4, 0);
    }

    /**
     * @return zeros, then the references to the objects
     */
    final ByteBuffer allocateReferences(int offset, List<DvmObject<?>> objects) {
        setArguments(objects);
        ByteBuffer buffer = ByteBuffer.allocate((int) ARM.alignSize(offset + objects.size() * 4L, 16)).order(ByteOrder.LITTLE_ENDIAN);
        buffer.position(offset);
        for (DvmObject<?> object : objects) {
            buffer.putInt(object instanceof DvmClass ? declaringClass(((DvmClass) object).getClassName()) : (int) getArgumentAddress(object));
        }
        return buffer;
    }

    final UnidbgPointer push(ByteBuffer buffer) {
        UnidbgPointer pointer = emulator.getMemory().allocateStack(buffer.capacity());
        pointer.write(buffer.array());
        return pointer;
    }

    final int declaringClass(String className) {
        return (int) missing("mirror::Class of " + className);
    }

}
