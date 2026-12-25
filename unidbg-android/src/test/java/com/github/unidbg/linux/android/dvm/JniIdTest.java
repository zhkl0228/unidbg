package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.After;
import org.junit.Test;
import unicorn.UnicornConst;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/** As on a device, a jmethodID and a jfieldID are the addresses of the runtime's structures, a jobject is an indirect reference. */
public class JniIdTest {

    private static final String CLASS_NAME = "com/test/Ids";

    // The indexes of the functions in JNINativeInterface.
    private static final int FIND_CLASS = 6;
    private static final int NEW_GLOBAL_REF = 21;
    private static final int DELETE_GLOBAL_REF = 22;
    private static final int IS_SAME_OBJECT = 24;
    private static final int NEW_LOCAL_REF = 25;
    private static final int GET_OBJECT_CLASS = 31;
    private static final int IS_INSTANCE_OF = 32;
    private static final int GET_METHOD_ID = 33;
    private static final int CALL_INT_METHOD = 49;
    private static final int GET_FIELD_ID = 94;
    private static final int GET_INT_FIELD = 100;
    private static final int GET_STATIC_METHOD_ID = 113;
    private static final int CALL_STATIC_INT_METHOD = 129;
    private static final int GET_STATIC_FIELD_ID = 144;
    private static final int GET_STATIC_INT_FIELD = 150;
    private static final int REGISTER_NATIVES = 215;
    private static final int NEW_WEAK_GLOBAL_REF = 226;
    private static final int GET_OBJECT_REF_TYPE = 232;

    private AndroidEmulator emulator;
    private BaseVM vm;
    private DvmClass dvmClass;
    private int pointerSize;

    private void create(boolean is64Bit, int sdk) {
        AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
        emulator = builder.addBackendFactory(new Unicorn2Factory(true)).build();
        if (sdk > 0) {
            emulator.getMemory().setLibraryResolver(new AndroidResolver(sdk));
        }
        vm = (BaseVM) emulator.createDalvikVM();
        vm.setJni(new AbstractJni() {
            @Override
            public int callIntMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg) {
                return dvmMethod.getMethodName().charAt(0);
            }
            @Override
            public int callStaticIntMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg) {
                return dvmMethod.getMethodName().charAt(0) + 0x100;
            }
            @Override
            public int getIntField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField) {
                return dvmField.getFieldName().charAt(0) + 0x200;
            }
            @Override
            public int getStaticIntField(BaseVM vm, DvmClass dvmClass, DvmField dvmField) {
                return dvmField.getFieldName().charAt(0) + 0x300;
            }
        });
        dvmClass = vm.resolveClass(CLASS_NAME);
        pointerSize = emulator.getPointerSize();
    }

    @After
    public void tearDown() throws Exception {
        emulator.close();
    }

    private Number jni(int index, Object... args) {
        UnidbgPointer env = (UnidbgPointer) vm.getJNIEnv();
        UnidbgPointer function = env.getPointer(0).getPointer((long) index * pointerSize);
        Object[] all = new Object[args.length + 1];
        all[0] = env;
        System.arraycopy(args, 0, all, 1, args.length);
        return Module.emulateFunction(emulator, function.peer, all);
    }

    private UnidbgPointer id(int index, String name, String type) {
        UnidbgPointer id = UnidbgPointer.pointer(emulator, jni(index, dvmClass.hashCode(), string(name), string(type)));
        assertEquals("the same id again", id, UnidbgPointer.pointer(emulator, jni(index, dvmClass.hashCode(), string(name), string(type))));
        return id;
    }

    private UnidbgPointer string(String value) {
        UnidbgPointer pointer = memory(value.length() + 1, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
        pointer.setString(0, value);
        return pointer;
    }

    private UnidbgPointer memory(int size, int prot) {
        MemoryBlock block = emulator.getMemory().malloc(size, true);
        block.getPointer().setSize(0x1000);
        emulator.getMemory().mprotect(block.getPointer().peer, 0x1000, prot);
        return block.getPointer();
    }

    private void registerNative(String name, String signature, long fnPtr) {
        UnidbgPointer method = memory(3 * pointerSize, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
        method.setPointer(0, string(name));
        method.setPointer(pointerSize, string(signature));
        method.setPointer(2L * pointerSize, UnidbgPointer.pointer(emulator, fnPtr));
        jni(REGISTER_NATIVES, dvmClass.hashCode(), method, 1);
    }

    /** Have native code read 32 bits. */
    private int read(long address) {
        UnidbgPointer code = memory(8, UnicornConst.UC_PROT_ALL);
        code.setInt(0, emulator.is64Bit() ? 0xb9400000 : 0xe5900000); // ldr w0, [x0]
        code.setInt(4, emulator.is64Bit() ? 0xd65f03c0 : 0xe12fff1e); // ret
        return Module.emulateFunction(emulator, code.peer, UnidbgPointer.pointer(emulator, address)).intValue();
    }

    private void checkMissing(String name, long address) {
        assertEquals(name + "+0x8", vm.describeMissing(address + 8));
        assertEquals("the emulation fails", -1, read(address));
    }

    private void checkMembers() {
        DvmObject<?> obj = dvmClass.newObject(null);
        vm.addGlobalObject(obj);
        // The names had the same hash.
        assertEquals('a', jni(CALL_INT_METHOD, obj.hashCode(), id(GET_METHOD_ID, "aa", "()I")).intValue());
        assertEquals('b', jni(CALL_INT_METHOD, obj.hashCode(), id(GET_METHOD_ID, "bB", "()I")).intValue());
        assertEquals('a' + 0x100, jni(CALL_STATIC_INT_METHOD, dvmClass.hashCode(), id(GET_STATIC_METHOD_ID, "aa", "()I")).intValue());
        assertEquals('b' + 0x100, jni(CALL_STATIC_INT_METHOD, dvmClass.hashCode(), id(GET_STATIC_METHOD_ID, "bB", "()I")).intValue());
        assertEquals('a' + 0x200, jni(GET_INT_FIELD, obj.hashCode(), id(GET_FIELD_ID, "aa", "I")).intValue());
        assertEquals('b' + 0x200, jni(GET_INT_FIELD, obj.hashCode(), id(GET_FIELD_ID, "bB", "I")).intValue());
        assertEquals('a' + 0x300, jni(GET_STATIC_INT_FIELD, dvmClass.hashCode(), id(GET_STATIC_FIELD_ID, "aa", "I")).intValue());
        assertEquals('b' + 0x300, jni(GET_STATIC_INT_FIELD, dvmClass.hashCode(), id(GET_STATIC_FIELD_ID, "bB", "I")).intValue());

        assertNotEquals(id(GET_METHOD_ID, "aa", "()I"), id(GET_STATIC_METHOD_ID, "aa", "()I"));
        assertNotEquals(id(GET_FIELD_ID, "aa", "I"), id(GET_STATIC_FIELD_ID, "aa", "I"));
    }

    /** The id tells the member, whatever is known of the class of the object. */
    private void checkUnrelatedObjects(boolean is64Bit) {
        create(is64Bit, 23);
        UnidbgPointer method = id(GET_METHOD_ID, "aa", "()I");
        UnidbgPointer field = id(GET_FIELD_ID, "bB", "I");
        DvmObject<?> other = vm.resolveClass("com/test/Other").newObject(null);
        for (DvmObject<?> obj : new DvmObject<?>[]{dvmClass, other, new ArrayObject(other)}) {
            vm.addLocalObject(obj);
            assertEquals('a', jni(CALL_INT_METHOD, obj.hashCode(), method).intValue());
            assertEquals('b' + 0x200, jni(GET_INT_FIELD, obj.hashCode(), field).intValue());
        }
        UnidbgPointer staticMethod = id(GET_STATIC_METHOD_ID, "aa", "()I");
        assertEquals('a' + 0x100, jni(CALL_STATIC_INT_METHOD, other.getObjectType().hashCode(), staticMethod).intValue());

        assertEquals("the emulation fails", -1, jni(CALL_INT_METHOD, 0, method).intValue());
        checkFailure(CLASS_NAME + "->aa()I on null", () -> vm.getMethod(null, null, method));
        UnidbgPointer deleted = UnidbgPointer.pointer(emulator, 0x7fffffdL);
        checkFailure(CLASS_NAME + "->bB:I on a reference that was deleted or was local to a native method that returned: " + deleted,
                () -> vm.getField(deleted, vm.getObject(deleted), field));
        UnidbgPointer ref = UnidbgPointer.pointer(emulator, other.hashCode() & 0xffffffffL);
        checkFailure("jmethodID=" + staticMethod + " is " + CLASS_NAME + "->aa()I, not from GetMethodID, object=" + other + ", ref=" + ref,
                () -> vm.getMethod(ref, other, staticMethod));
        checkFailure("jfieldID=null is not known, not from GetFieldID, object=" + other + ", ref=" + ref, () -> vm.getField(ref, other, null));
        checkFailure("The object is null", () -> vm.requireObject(null));
        checkFailure("The class is the object " + other, () -> vm.requireDvmClass(ref));
    }

    private static void checkFailure(String message, Runnable call) {
        try {
            call.run();
        } catch (BackendException e) {
            assertEquals(message, e.getMessage());
            return;
        }
        fail(message);
    }

    @Test
    public void unrelatedObjects32() {
        checkUnrelatedObjects(false);
    }

    @Test
    public void unrelatedObjects64() {
        checkUnrelatedObjects(true);
    }

    private void checkIsInstanceOf(boolean is64Bit) {
        create(is64Bit, 23);
        DvmClass object = vm.resolveClass("java/lang/Object");
        DvmClass sequence = vm.resolveClass("java/lang/CharSequence");
        DvmClass editable = vm.resolveClass("android/text/Editable", object, sequence);
        DvmObject<?> obj = vm.resolveClass("com/test/Text", object, editable).newObject(null);
        vm.addLocalObject(obj);
        assertEquals("the interface of its interface", 1, jni(IS_INSTANCE_OF, obj.hashCode(), sequence.hashCode()).intValue());
        assertEquals(1, jni(IS_INSTANCE_OF, obj.hashCode(), object.hashCode()).intValue());
        assertEquals(0, jni(IS_INSTANCE_OF, obj.hashCode(), dvmClass.hashCode()).intValue());
        assertEquals("null is of every class", 1, jni(IS_INSTANCE_OF, 0, dvmClass.hashCode()).intValue());
        DvmObject<?> unknown = dvmClass.newObject(null);
        vm.addLocalObject(unknown);
        assertEquals("without a known super class", 1, jni(IS_INSTANCE_OF, unknown.hashCode(), object.hashCode()).intValue());

        jni(FIND_CLASS, string("com/test/Found")); // which makes the class
        DvmClass found = vm.resolveClass("com/test/Found", dvmClass, sequence);
        assertSame(dvmClass, found.getSuperclass());
        DvmObject<?> late = found.newObject(null);
        vm.addLocalObject(late);
        assertEquals("a super class given later", 1, jni(IS_INSTANCE_OF, late.hashCode(), dvmClass.hashCode()).intValue());
        assertEquals("an interface given later", 1, jni(IS_INSTANCE_OF, late.hashCode(), sequence.hashCode()).intValue());
        assertSame("the first one stays", dvmClass, vm.resolveClass("com/test/Found", object).getSuperclass());
        assertNull("not its own super class", vm.resolveClass(CLASS_NAME, dvmClass).getSuperclass());
        assertNull("nor one below it", vm.resolveClass(CLASS_NAME, found, found).getSuperclass());
        assertEquals(0, dvmClass.getInterfaces().length);
    }

    @Test
    public void isInstanceOf32() {
        checkIsInstanceOf(false);
    }

    @Test
    public void isInstanceOf64() {
        checkIsInstanceOf(true);
    }

    private void checkMapped(UnidbgPointer id) {
        for (MemoryMap map : emulator.getMemory().getMemoryMap()) {
            if (id.peer >= map.base && id.peer < map.base + map.size) {
                assertEquals(UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE, map.prot);
                return;
            }
        }
        fail(id + " is not mapped");
    }

    private void checkArt(boolean is64Bit) {
        create(is64Bit, 23);
        checkMembers();

        int interpreter = is64Bit ? 0x20 : 0x1c;
        UnidbgPointer f1 = id(GET_STATIC_METHOD_ID, "f1", "()V");
        UnidbgPointer f2 = id(GET_STATIC_METHOD_ID, "f2", "()V");
        checkMapped(f1);
        assertEquals("sizeof(ArtMethod)", is64Bit ? 0x38 : 0x28, f2.peer - f1.peer);
        assertEquals(is64Bit, f1.peer >>> 32 != 0);
        assertEquals("access_flags_", 0x8, read(f1.peer + 0xc));
        assertEquals("dex_method_index_", 0x88888888, read(f1.peer + 0x14));
        assertNull("entry_point_from_jni_", f1.getPointer(interpreter + pointerSize));
        assertEquals("the class is the same", read(f1.peer), read(f2.peer));
        checkMissing("mirror::Class of " + CLASS_NAME, read(f1.peer) & 0xffffffffL);
        checkMissing("dex_cache_resolved_methods_ of " + CLASS_NAME, read(f1.peer + 4) & 0xffffffffL);
        checkMissing("artInterpreterToCompiledCodeBridge", f1.getPointer(interpreter).peer);
        checkMissing("compiled code of " + CLASS_NAME + "->f1()V", f1.getPointer(interpreter + 2L * pointerSize).peer);
        assertEquals("constructor", 0x10000, read(id(GET_METHOD_ID, "<init>", "()V").peer + 0xc));

        registerNative("before", "()V", 0x1234);
        UnidbgPointer before = id(GET_METHOD_ID, "before", "()V");
        assertEquals("access_flags_", 0x100, read(before.peer + 0xc));
        assertEquals("entry_point_from_jni_", 0x1234, read(before.peer + interpreter + pointerSize));
        registerNative("f2", "()V", 0x5678);
        assertEquals("access_flags_", 0x108, read(f2.peer + 0xc));
        assertEquals("dex_code_item_offset_", 0, read(f2.peer + 0x10));
        assertEquals("entry_point_from_jni_", 0x5678, read(f2.peer + interpreter + pointerSize));

        UnidbgPointer field = id(GET_FIELD_ID, "f1", "J");
        assertEquals("sizeof(ArtField)", 0x10, id(GET_STATIC_FIELD_ID, "f2", "J").peer - field.peer);
        assertEquals("declaring_class_", read(f1.peer), read(field.peer));
        assertEquals("access_flags_", 0, read(field.peer + 4));
        assertEquals("offset_", 0x88888888, read(field.peer + 0xc));
    }

    @Test
    public void art32() {
        checkArt(false);
    }

    @Test
    public void art64() {
        checkArt(true);
    }

    @Test
    public void android16() {
        create(true, 36);
        checkMembers();

        UnidbgPointer f1 = id(GET_STATIC_METHOD_ID, "f1", "()V");
        UnidbgPointer f2 = id(GET_STATIC_METHOD_ID, "f2", "()V");
        checkMapped(f1);
        assertEquals("sizeof(ArtMethod)", 0x20, f2.peer - f1.peer);
        assertEquals("access_flags_", 0x8, read(f1.peer + 4));
        assertEquals("dex_method_index_", 0x88888888, read(f1.peer + 8));
        assertEquals("the class is the same", read(f1.peer), read(f2.peer));
        checkMissing("mirror::Class of " + CLASS_NAME, read(f1.peer) & 0xffffffffL);
        checkMissing("code item of " + CLASS_NAME + "->f1()V", f1.getPointer(0x10).peer);
        checkMissing("compiled code of " + CLASS_NAME + "->f1()V", f1.getPointer(0x18).peer);
        assertEquals("constructor", 0x10000, read(id(GET_METHOD_ID, "<init>", "()V").peer + 4));

        registerNative("before", "()V", 0x1234);
        UnidbgPointer before = id(GET_METHOD_ID, "before", "()V");
        assertEquals("access_flags_", 0x100, read(before.peer + 4));
        assertEquals("data_", 0x1234, read(before.peer + 0x10));
        registerNative("f2", "()V", 0x5678);
        assertEquals("access_flags_", 0x108, read(f2.peer + 4));
        assertEquals("data_", 0x5678, read(f2.peer + 0x10));

        UnidbgPointer field = id(GET_FIELD_ID, "f1", "J");
        assertEquals("sizeof(ArtField)", 0x10, id(GET_STATIC_FIELD_ID, "f2", "J").peer - field.peer);
        assertEquals("declaring_class_", read(f1.peer), read(field.peer));
    }

    @Test
    public void dalvik() {
        create(false, 19);
        checkMembers();

        UnidbgPointer f1 = id(GET_STATIC_METHOD_ID, "f1", "(JLjava/lang/String;[ID)[B");
        UnidbgPointer f2 = id(GET_STATIC_METHOD_ID, "f2", "(I)V");
        checkMapped(f1);
        assertEquals("sizeof(Method)", 0x38, f2.peer - f1.peer);
        checkMissing("ClassObject of " + CLASS_NAME, read(f1.peer) & 0xffffffffL);
        assertEquals("accessFlags", 0x8, read(f1.peer + 4));
        assertEquals("insSize", 6, f1.getShort(0xe));
        assertEquals("name", "f1", f1.getPointer(0x10).getString(0));
        assertEquals("shorty", "LJLLD", f1.getPointer(0x1c).getString(0));
        checkMissing("Dalvik code of " + CLASS_NAME + "->f1(JLjava/lang/String;[ID)[B", f1.getPointer(0x20).peer);
        assertEquals("nativeFunc", 0, read(f1.peer + 0x28));
        assertEquals("registersSize", (short) 0x8888, f1.getShort(0xa));

        registerNative("f2", "(I)V", 0x5678);
        assertEquals("accessFlags", 0x108, read(f2.peer + 4));
        assertEquals("registersSize", 1, f2.getShort(0xa));
        assertEquals("outsSize", 0, f2.getShort(0xc));
        assertEquals("insns", 0x5678, read(f2.peer + 0x20));
        checkMissing("dvmCallJNIMethod", f2.getPointer(0x28).peer);
        assertEquals("noRef", 1, f2.getByte(0x2d));

        UnidbgPointer field = id(GET_FIELD_ID, "f1", "J");
        assertEquals("sizeof(InstField)", 0x14, id(GET_FIELD_ID, "f3", "J").peer - field.peer);
        assertEquals("name", f1.getPointer(0x10), field.getPointer(4));
        assertEquals("signature", "J", field.getPointer(8).getString(0));
        UnidbgPointer staticField = id(GET_STATIC_FIELD_ID, "f1", "J");
        assertEquals("sizeof(StaticField)", 0x18, id(GET_STATIC_FIELD_ID, "f3", "J").peer - staticField.peer);
        assertEquals("accessFlags", 0x8, read(staticField.peer + 0xc));
        assertEquals("value", 0x8888888888888888L, staticField.getLong(0x10));
    }

    /** Without a known runtime the ids work, and reading at one fails. */
    @Test
    public void unknownRuntime() {
        create(true, 0);
        checkMembers();
        checkMissing("static method " + CLASS_NAME + "->f1()V", id(GET_STATIC_METHOD_ID, "f1", "()V").peer);
        checkMissing("field " + CLASS_NAME + "->f1:J", id(GET_FIELD_ID, "f1", "J").peer);
    }

    private void checkRef(DvmObject<?> obj, int ref, int kind) {
        assertEquals("kind", kind, ref & 3);
        assertEquals(kind, jni(GET_OBJECT_REF_TYPE, ref).intValue());
        assertSame(obj, vm.getObject(ref));
        assertEquals(1, jni(IS_SAME_OBJECT, ref, obj.hashCode()).intValue());
        assertEquals(1, jni(IS_SAME_OBJECT, obj.hashCode(), ref).intValue());
        assertEquals(0, jni(IS_SAME_OBJECT, ref, 0).intValue());
        assertEquals(0, jni(IS_SAME_OBJECT, 0, ref).intValue());
    }

    private void checkReferences(boolean is64Bit) {
        create(is64Bit, 23);
        checkRef(dvmClass, jni(FIND_CLASS, string(CLASS_NAME)).intValue(), VM.JNILocalRefType);
        assertEquals("a jclass to pass", dvmClass.hashCode(), jni(FIND_CLASS, string(CLASS_NAME)).intValue());

        DvmObject<?> obj = dvmClass.newObject(null);
        DvmObject<?> other = dvmClass.newObject(null);
        assertNull(vm.getObject(obj.hashCode()));
        int local = vm.addLocalObject(obj);
        assertEquals("a jobject to pass", local, obj.hashCode());
        checkRef(obj, local, VM.JNILocalRefType);
        assertEquals(0, jni(IS_SAME_OBJECT, local, vm.addLocalObject(other)).intValue());
        assertEquals(dvmClass.hashCode(), jni(GET_OBJECT_CLASS, local).intValue());

        int global = jni(NEW_GLOBAL_REF, local).intValue();
        checkRef(obj, global, VM.JNIGlobalRefType);
        int weak = jni(NEW_WEAK_GLOBAL_REF, global).intValue();
        checkRef(obj, weak, VM.JNIWeakGlobalRefType);

        vm.localRefs.call(() -> null); // the references end with a native method
        assertNull(vm.getObject(other.hashCode()));
        checkRef(obj, global, VM.JNIGlobalRefType);
        checkRef(obj, obj.hashCode(), VM.JNILocalRefType);
        jni(DELETE_GLOBAL_REF, global);
        assertEquals(VM.JNIInvalidRefType, jni(GET_OBJECT_REF_TYPE, global).intValue());
        checkRef(obj, weak, VM.JNIWeakGlobalRefType);
    }

    @Test
    public void references32() {
        checkReferences(false);
    }

    @Test
    public void references64() {
        checkReferences(true);
    }

    /** Register a native method that passes its arguments on to a function of the JNIEnv. */
    private void registerForward(String name, String signature, int index) {
        UnidbgPointer code = memory(12, UnicornConst.UC_PROT_ALL);
        if (emulator.is64Bit()) {
            code.setInt(0, 0xf9400008); // ldr x8, [x0]
            code.setInt(4, 0xf9400108 | index << 10); // ldr x8, [x8, #index * 8]
            code.setInt(8, 0xd61f0100); // br x8
        } else {
            code.setInt(0, 0xe590c000); // ldr ip, [r0]
            code.setInt(4, 0xe59cf000 | index * 4); // ldr pc, [ip, #index * 4]
        }
        registerNative(name, signature, code.peer);
    }

    /** Register a native method that returns the 32 bits at its first argument after the JNIEnv, or that argument. */
    private void registerFirst(String name, String signature, boolean read) {
        UnidbgPointer code = memory(8, UnicornConst.UC_PROT_ALL);
        if (emulator.is64Bit()) {
            code.setInt(0, read ? 0xb9400020 : 0xaa0103e0); // ldr w0, [x1] or mov x0, x1
            code.setInt(4, 0xd65f03c0); // ret
        } else {
            code.setInt(0, read ? 0xe5910000 : 0xe1a00001); // ldr r0, [r1] or mov r0, r1
            code.setInt(4, 0xe12fff1e); // bx lr
        }
        registerNative(name, signature, code.peer);
    }

    private void checkArguments(boolean is64Bit, int sdk) {
        create(is64Bit, sdk);
        registerForward("same", "(Ljava/lang/Object;)Z", IS_SAME_OBJECT);
        registerForward("type", "()I", GET_OBJECT_REF_TYPE);
        registerForward("local", "()Ljava/lang/Object;", NEW_LOCAL_REF);
        registerForward("global", "()Ljava/lang/Object;", NEW_GLOBAL_REF);
        registerForward("cls", "()Ljava/lang/Class;", GET_OBJECT_CLASS);
        registerFirst("self", "()Ljava/lang/Object;", false);
        registerFirst("value", "()I", false);
        registerFirst("read", "()I", true);

        DvmObject<?> obj = dvmClass.newObject(null);
        DvmObject<?> other = dvmClass.newObject(null);
        long sp = emulator.getMemory().getStackPoint();
        assertTrue(obj.callJniMethodBoolean(emulator, "same(Ljava/lang/Object;)Z", obj));
        assertFalse(obj.callJniMethodBoolean(emulator, "same(Ljava/lang/Object;)Z", other));
        assertFalse(obj.callJniMethodBoolean(emulator, "same(Ljava/lang/Object;)Z", (Object) null));
        assertTrue(dvmClass.callStaticJniMethodBoolean(emulator, "same(Ljava/lang/Object;)Z", dvmClass));
        assertEquals(VM.JNILocalRefType, obj.callJniMethodInt(emulator, "type()I"));
        assertSame(obj, obj.callJniMethodObject(emulator, "self()Ljava/lang/Object;"));
        assertSame(obj, obj.callJniMethodObject(emulator, "local()Ljava/lang/Object;"));
        assertSame(dvmClass, obj.callJniMethodObject(emulator, "cls()Ljava/lang/Class;"));
        assertSame(dvmClass, dvmClass.callStaticJniMethodObject(emulator, "self()Ljava/lang/Object;"));
        assertSame(obj, obj.callJniMethodObject(emulator, "global()Ljava/lang/Object;"));
        assertSame("still global", obj, vm.getObject(obj.hashCode()));

        int value = obj.callJniMethodInt(emulator, "value()I");
        if (sdk >= 23) {
            assertEquals("a pointer to the stack", 0, value & 3);
            assertTrue((value & 0xffffffffL) < sp && (value & 0xffffffffL) > sp - 0x100);
            assertNull("only in the call", vm.getObject(value));
            int methodClass = id(GET_METHOD_ID, "aa", "()I").getInt(0);
            assertEquals("declaring_class_", methodClass, dvmClass.callStaticJniMethodInt(emulator, "read()I"));
            assertEquals("mirror::Object of " + obj + "+0x4", vm.describeMissing((obj.callJniMethodInt(emulator, "read()I") & 0xffffffffL) + 4));
        } else {
            assertEquals("an indirect reference", obj.hashCode(), value);
        }
        assertEquals("the stack", sp, emulator.getMemory().getStackPoint());
    }

    @Test
    public void artArguments32() {
        checkArguments(false, 23);
    }

    @Test
    public void artArguments64() {
        checkArguments(true, 23);
    }

    @Test
    public void android16Arguments() {
        checkArguments(true, 36);
    }

    @Test
    public void dalvikArguments() {
        checkArguments(false, 19);
    }

}
