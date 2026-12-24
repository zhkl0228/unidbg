package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Svc;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.ArmSvc;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.ThreadTask;
import keystone.Keystone;
import keystone.KeystoneArchitecture;
import keystone.KeystoneMode;
import org.junit.After;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

/** Guest code made for a test that calls the functions of the JNI, on the main thread or on one of its own. */
abstract class JniGuestCode {

    // The indexes of the functions in JNINativeInterface.
    static final int THROW = 13;
    static final int EXCEPTION_CLEAR = 17;
    static final int PUSH_LOCAL_FRAME = 19;
    static final int POP_LOCAL_FRAME = 20;
    static final int DELETE_LOCAL_REF = 23;
    static final int GET_STATIC_METHOD_ID = 113;
    static final int CALL_STATIC_INT_METHOD = 129;
    static final int GET_OBJECT_ARRAY_ELEMENT = 173;
    static final int GET_BYTE_ARRAY_ELEMENTS = 184;
    static final int REGISTER_NATIVES = 215;
    static final int EXCEPTION_CHECK = 228;
    static final int GET_OBJECT_REF_TYPE = 232;

    // The indexes of the functions in JNIInvokeInterface.
    static final int ATTACH_CURRENT_THREAD = 4;
    static final int DETACH_CURRENT_THREAD = 5;

    AndroidEmulator emulator;
    VM vm;
    DvmClass dvmClass;
    private UnidbgPointer data;
    private int used;

    void create(boolean is64Bit, int sdk) {
        create(is64Bit, sdk, new Unicorn2Factory(false));
    }

    void create(boolean is64Bit, int sdk, BackendFactory factory) {
        AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
        emulator = builder.addBackendFactory(factory).build();
        emulator.getMemory().setLibraryResolver(new AndroidResolver(sdk));
        emulator.getSyscallHandler().setEnableThreadDispatcher(true);
        vm = emulator.createDalvikVM();
        dvmClass = vm.resolveClass("com/test/Refs");
        data = emulator.getMemory().mmap(0x4000, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
        used = 0;
    }

    @After
    public void tearDown() throws Exception {
        if (emulator != null) { // else the test was skipped
            emulator.close();
        }
    }

    /** Memory for a result of the guest's code, which it can pass on. */
    class Slot {
        final UnidbgPointer pointer = UnidbgPointer.pointer(emulator, data.peer + 8L * used++);
        int get() {
            return pointer.getInt(0);
        }
    }

    /** A function that runs Java code. */
    static Svc svc(boolean is64Bit, Runnable runnable) {
        return is64Bit ? new Arm64Svc() {
            @Override
            public long handle(Emulator<?> emulator) {
                runnable.run();
                return 0;
            }
        } : new ArmSvc() {
            @Override
            public long handle(Emulator<?> emulator) {
                runnable.run();
                return 0;
            }
        };
    }

    /** Guest code that calls functions with constants and with what is in slots. */
    class Code {
        final boolean is64Bit = emulator.is64Bit();
        final Slot argument = new Slot();
        final StringBuilder asm = new StringBuilder();
        Code() { // keep the first argument after the JNIEnv and the jclass
            line(is64Bit ? "stp x29, x30, [sp, #-16]!" : "push {r4, r7, r8, lr}");
            set(9, argument);
            line(is64Bit ? "str x2, [x9]" : "str r2, [r8]");
        }
        void line(String line) {
            asm.append(line).append('\n');
        }
        /** In 32-bit code, r8 stands in for x9 and ip for x16. */
        String register(int index) {
            return is64Bit ? "x" + index : index == 9 ? "r8" : index == 16 ? "ip" : "r" + index;
        }
        void set(int index, Object value) {
            String register = register(index);
            boolean slot = value instanceof Slot;
            long constant = slot ? ((Slot) value).pointer.peer : value instanceof UnidbgPointer ? ((UnidbgPointer) value).peer : ((Integer) value) & 0xffffffffL;
            line((is64Bit ? "movz " : "movw ") + register + ", #" + (constant & 0xffff));
            line((is64Bit ? "movk " : "movt ") + register + ", #" + (constant >> 16 & 0xffff) + (is64Bit ? ", lsl #16" : ""));
            if (constant >> 32 != 0) {
                line("movk " + register + ", #" + (constant >> 32 & 0xffff) + ", lsl #32");
            }
            if (slot && index != 9) {
                line("ldr " + register + ", [" + register + "]");
            }
        }
        Slot call(UnidbgPointer function, Object... args) {
            for (int i = 0; i < args.length; i++) {
                set(i, args[i]);
            }
            set(16, function);
            line(is64Bit ? "blr x16" : "blx ip");
            Slot result = new Slot();
            set(9, result);
            line(is64Bit ? "str x0, [x9]" : "str r0, [r8]");
            return result;
        }
        Slot jni(int index, Object... args) {
            return table(vm.getJNIEnv(), index, args);
        }
        void invoke(int index, Object... args) {
            table(vm.getJavaVM(), index, args);
        }
        private Slot table(com.sun.jna.Pointer env, int index, Object... args) {
            Object[] all = new Object[args.length + 1];
            all[0] = env;
            System.arraycopy(args, 0, all, 1, args.length);
            return call((UnidbgPointer) env.getPointer(0).getPointer((long) index * emulator.getPointerSize()), all);
        }
        void java(Runnable runnable) {
            call(emulator.getSvcMemory().registerSvc(svc(is64Bit, runnable)));
        }
        /** Let the other thread run, with sched_yield. */
        void yield() {
            line(is64Bit ? "mov x8, #124" : "mov r7, #158");
            line("svc #0");
        }
        UnidbgPointer end() {
            line(is64Bit ? "ldp x29, x30, [sp], #16" : "pop {r4, r7, r8, pc}");
            if (is64Bit) {
                line("ret");
            }
            UnidbgPointer pointer = emulator.getMemory().mmap(0x4000, UnicornConst.UC_PROT_ALL);
            try (Keystone keystone = new Keystone(is64Bit ? KeystoneArchitecture.Arm64 : KeystoneArchitecture.Arm, is64Bit ? KeystoneMode.LittleEndian : KeystoneMode.Arm)) {
                pointer.write(keystone.assemble(asm.toString()).getMachineCode());
            }
            return pointer;
        }
    }

    class GuestThread extends ThreadTask {
        final UnidbgPointer code;
        GuestThread(UnidbgPointer code) {
            super(0x1234, emulator.getReturnAddress());
            this.code = code;
        }
        @Override
        protected Number runThread(AbstractEmulator<?> emulator) {
            Backend backend = emulator.getBackend();
            backend.reg_write(emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_SP : ArmConst.UC_ARM_REG_SP, allocateStack(emulator).peer);
            backend.reg_write(emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_LR : ArmConst.UC_ARM_REG_LR, until);
            return emulator.emulate(code.peer, until);
        }
        @Override
        public String toThreadString() {
            return "GuestThread";
        }
    }

    UnidbgPointer string(String string) {
        UnidbgPointer pointer = emulator.getMemory().mmap(0x1000, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
        pointer.setString(0, string);
        return pointer;
    }

    void callByAddress(UnidbgPointer function, int argument) {
        Module.emulateFunction(emulator, function.peer, vm.getJNIEnv(), dvmClass.hashCode(), argument);
    }

    /** @return the code of the method. */
    UnidbgPointer registerNative(String name, String signature, Code code) {
        UnidbgPointer function = code.end();
        int pointerSize = emulator.getPointerSize();
        UnidbgPointer method = emulator.getMemory().mmap(0x1000, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
        method.setPointer(0, string(name));
        method.setPointer(pointerSize, string(signature));
        method.setPointer(pointerSize * 2L, function);
        UnidbgPointer env = (UnidbgPointer) vm.getJNIEnv();
        Module.emulateFunction(emulator, env.getPointer(0).getPointer((long) REGISTER_NATIVES * pointerSize).peer, env, dvmClass.hashCode(), method, 1);
        return function;
    }

    DvmObject<?>[] objects(int count) {
        DvmObject<?>[] objects = new DvmObject[count];
        for (int i = 0; i < count; i++) {
            objects[i] = dvmClass.newObject(i);
        }
        return objects;
    }

}
