package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.Module;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.ReplayableCodeHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.WriteHook;
import com.github.unidbg.debugger.Debugger;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import unicorn.UnicornConst;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.function.IntUnaryOperator;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assume.assumeTrue;

/**
 * Java code that native code calls calls native code again, as on a device, on the backends that {@link TestBackends} has.
 */
@RunWith(Parameterized.class)
public class JniNestedCallTest extends JniGuestCode {

    @Parameterized.Parameters(name = "{0}")
    public static List<String> backends() {
        return Stream.of(true, false).flatMap(is64Bit -> TestBackends.of(is64Bit).stream()).map(JniNestedCallTest::getName).distinct().collect(Collectors.toList());
    }

    private static String getName(BackendFactory factory) {
        return factory.getClass().getSimpleName();
    }

    @Parameterized.Parameter
    public String backendName;

    private void create(boolean is64Bit) {
        Optional<BackendFactory> factory = TestBackends.of(is64Bit).stream().filter(backend -> getName(backend).equals(backendName)).findFirst();
        assumeTrue("runs no such code here", factory.isPresent());
        create(is64Bit, 23, factory.get());
    }

    /** What the Java method that native code calls does. */
    private IntUnaryOperator javaMethod;
    private UnidbgPointer javaMethodId;

    private void createWithJavaMethod(boolean is64Bit) {
        create(is64Bit);
        vm.setJni(new AbstractJni() {
            @Override
            public int callStaticIntMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg) {
                return javaMethod.applyAsInt(varArg.getIntArg(0));
            }
        });
        UnidbgPointer env = (UnidbgPointer) vm.getJNIEnv();
        UnidbgPointer function = env.getPointer(0).getPointer((long) GET_STATIC_METHOD_ID * emulator.getPointerSize());
        long id = Module.emulateFunction(emulator, function.peer, env, dvmClass.hashCode(), string("java"), string("(I)I")).longValue();
        javaMethodId = UnidbgPointer.pointer(emulator, is64Bit ? id : id & 0xffffffffL);
    }

    /** sum(n) = n + (n &lt;&lt; 16) + java(n), with n in a callee-saved register and on the stack during the call. */
    private UnidbgPointer registerSum() {
        Code code = new Code();
        code.line(code.is64Bit ? "stp x19, x2, [sp, #-16]!" : "push {r2, r4}");
        code.line(code.is64Bit ? "mov x19, x2" : "mov r4, r2");
        code.line(code.is64Bit ? "mov x3, x2" : "mov r3, r2");
        code.jni(CALL_STATIC_INT_METHOD, dvmClass.hashCode(), javaMethodId);
        code.line(code.is64Bit ? "add x0, x0, x19" : "add r0, r0, r4");
        code.line(code.is64Bit ? "ldp x19, x1, [sp], #16" : "pop {r1, r4}");
        code.line(code.is64Bit ? "add x0, x0, x1, lsl #16" : "add r0, r0, r1, lsl #16");
        return registerNative("sum", "(I)I", code);
    }

    private int sum(int n) {
        return dvmClass.callStaticJniMethodInt(emulator, "sum(I)I", n);
    }

    private void checkRecursion(boolean is64Bit) {
        createWithJavaMethod(is64Bit);
        registerSum();
        javaMethod = n -> n == 0 ? 0 : sum(n - 1);
        for (int i = 0; i < 3; i++) {
            assertEquals(55 + (55 << 16), sum(10));
        }
        assertFalse(emulator.isRunning());

        javaMethod = n -> {
            if (n == 0) {
                throw new IllegalStateException("from Java");
            }
            return sum(n - 1);
        };
        assertEquals("the innermost call fails, with -1", -1 + 3 + (3 << 16), sum(2));
        javaMethod = n -> n == 0 ? 0 : sum(n - 1);
        assertEquals("after a failure", 3 + (3 << 16), sum(2));
    }

    /** A native method that lets the other thread run twice, with a reference in between. */
    private Slot[] registerLeaf(int globalArray) {
        Code leaf = new Code();
        Slot ref = leaf.jni(GET_OBJECT_ARRAY_ELEMENT, globalArray, 1);
        leaf.yield();
        leaf.yield();
        Slot type = leaf.jni(GET_OBJECT_REF_TYPE, ref);
        registerNative("leaf", "()V", leaf);
        return new Slot[]{ref, type};
    }

    /** @param worker whether the thread of native code calls Java, else the main thread. */
    private void checkThreads(boolean is64Bit, boolean worker) {
        createWithJavaMethod(is64Bit);
        int globalArray = vm.addGlobalObject(new ArrayObject(objects(2)));
        Slot[] leaf = registerLeaf(globalArray);

        Code caller = new Code();
        if (worker) {
            caller.invoke(ATTACH_CURRENT_THREAD, new Slot().pointer, 0);
        }
        Slot ref = caller.jni(GET_OBJECT_ARRAY_ELEMENT, globalArray, 0);
        Slot result = caller.jni(CALL_STATIC_INT_METHOD, dvmClass.hashCode(), javaMethodId, 7);
        Slot type = caller.jni(GET_OBJECT_REF_TYPE, ref);
        Slot leafType = caller.jni(GET_OBJECT_REF_TYPE, leaf[0]);

        StringBuilder order = new StringBuilder();
        Code other = new Code();
        other.yield(); // to the caller, whose Java code calls the leaf
        other.java(() -> order.append("other "));

        javaMethod = n -> {
            order.append("call ");
            dvmClass.callStaticJniMethod(emulator, "leaf()V");
            order.append("return ");
            return n * 3;
        };
        registerNative("run", "(I)V", worker ? other : caller);
        emulator.getThreadDispatcher().addThread(new GuestThread((worker ? caller : other).end()));
        dvmClass.callStaticJniMethod(emulator, "run(I)V", 0);
        assertEquals("the other thread ends during the call", "call other return ", order.toString());
        assertEquals(21, result.get());
        assertEquals("a reference of the caller", VM.JNILocalRefType, type.get());
        assertEquals("a reference of the leaf", VM.JNILocalRefType, leaf[1].get());
        assertEquals("a reference of the leaf, after it", VM.JNIInvalidRefType, leafType.get());
    }

    /**
     * Hooks call a function that changes the registers and the flags another one uses.
     *
     * @param traced whether a code hook is on the other one, and not on the function the hooks call
     */
    private void checkHooks(boolean is64Bit, boolean traced) {
        createWithJavaMethod(is64Bit);
        Code clobber = new Code();
        for (int i = 0; i < 4; i++) {
            clobber.set(i, 0x77);
        }
        clobber.line(is64Bit ? "cmp x0, #0" : "cmp r0, #0");
        UnidbgPointer clobberCode = clobber.end();

        Code code = new Code();
        Slot memory = new Slot();
        Slot written = new Slot();
        code.set(3, 0x11);
        code.set(1, written.pointer);
        code.set(2, memory.pointer);
        code.line(is64Bit ? "cmp x3, #0x11" : "cmp r3, #0x11");
        code.line(is64Bit ? "ldr w0, [x2]" : "ldr r0, [r2]");
        code.line(is64Bit ? "str w3, [x1]" : "str r3, [r1]");
        code.line(is64Bit ? "add w0, w0, w3" : "add r0, r0, r3");
        code.line(is64Bit ? "csinc w0, w0, wzr, eq" : "movne r0, #1");
        UnidbgPointer function = code.end();
        memory.pointer.setInt(0, 0x2200);

        int[] hits = new int[3];
        IntUnaryOperator call = index -> {
            hits[index]++;
            return Module.emulateFunction(emulator, clobberCode.peer, 0, 0, 0).intValue();
        };
        Backend backend = emulator.getBackend();
        List<Long> trace = new ArrayList<>();
        if (traced) {
            backend.hook_add_new(new CodeHook() {
                @Override
                public void hook(Backend backend, long address, int size, Object user) {
                    trace.add(address - function.peer);
                }
                @Override
                public void onAttach(UnHook unHook) {
                }
                @Override
                public void detach() {
                }
            }, function.peer, function.peer + 0xfff, null);
        }
        backend.hook_add_new(new ReadHook() {
            @Override
            public void hook(Backend backend, long address, int size, Object user) {
                assertEquals(0x77, call.applyAsInt(0));
            }
            @Override
            public void onAttach(UnHook unHook) {
            }
            @Override
            public void detach() {
            }
        }, memory.pointer.peer, memory.pointer.peer, null);
        backend.hook_add_new(new WriteHook() {
            @Override
            public void hook(Backend backend, long address, int size, long value, Object user) {
                assertEquals(0x77, call.applyAsInt(1));
            }
            @Override
            public void onAttach(UnHook unHook) {
            }
            @Override
            public void detach() {
            }
        }, written.pointer.peer, written.pointer.peer, null);
        for (int offset = 0; offset < 0x100; offset += 4) { // at the instructions between the cmp and the use of its flags
            if (function.getInt(offset) == (is64Bit ? 0xb9400040 : 0xe5920000)) {
                emulator.attach().addBreakPoint(function.peer + offset + 8, (emulator, address) -> {
                    assertEquals(0x77, call.applyAsInt(2));
                    return true;
                });
            }
        }
        for (int i = 1; i <= 3; i++) {
            assertEquals(0x2211, Module.emulateFunction(emulator, function.peer, 0, 0, 0).intValue());
            assertEquals(0x11, written.get());
            for (int hit : hits) {
                assertEquals(i, hit);
            }
            assertEquals(traced, !trace.isEmpty());
            for (int k = 0; k < trace.size(); k++) {
                assertEquals("each instruction once", k * 4L, (long) trace.get(k));
            }
            trace.clear();
        }
    }

    private UnidbgPointer count(Slot counter) {
        Code code = new Code();
        code.set(2, counter.pointer);
        if (code.is64Bit) {
            code.line("retry: ldxr w0, [x2]\nadd w0, w0, #1\nstxr w1, w0, [x2]\ncbnz w1, retry");
        } else {
            code.line("retry: ldrex r0, [r2]\nadd r0, r0, #1\nstrex r1, r0, [r2]\ncmp r1, #0\nbne retry");
        }
        return code.end();
    }

    /** The hooks of a counter that exclusive loads and stores change have another one counted by such code. */
    private void checkExclusive(boolean is64Bit) {
        createWithJavaMethod(is64Bit);
        Slot counter = new Slot(), other = new Slot();
        UnidbgPointer count = count(counter), countOther = count(other);
        int[] calls = new int[1];
        Runnable call = () -> assertEquals(++calls[0], Module.emulateFunction(emulator, countOther.peer, 0, 0, 0).intValue());
        Backend backend = emulator.getBackend();
        backend.hook_add_new(new ReadHook() {
            @Override
            public void hook(Backend backend, long address, int size, Object user) {
                call.run();
            }
            @Override
            public void onAttach(UnHook unHook) {
            }
            @Override
            public void detach() {
            }
        }, counter.pointer.peer, counter.pointer.peer, null);
        backend.hook_add_new(new WriteHook() {
            @Override
            public void hook(Backend backend, long address, int size, long value, Object user) {
                call.run();
            }
            @Override
            public void onAttach(UnHook unHook) {
            }
            @Override
            public void detach() {
            }
        }, counter.pointer.peer, counter.pointer.peer, null);
        for (int i = 1; i <= 3; i++) {
            assertEquals(i, Module.emulateFunction(emulator, count.peer, 0, 0, 0).intValue());
            assertEquals(i, counter.get());
            assertEquals("the exclusive store reads and writes", i * 3, other.get());
        }
    }

    /** The breakpoint of a function whose callback calls that function again, and another with a breakpoint. */
    private void checkBreakPoints(boolean is64Bit) {
        createWithJavaMethod(is64Bit);
        UnidbgPointer[] functions = new UnidbgPointer[2];
        int[] hits = new int[2];
        boolean[] calling = new boolean[1];
        Debugger debugger = emulator.attach();
        for (int i = 0; i < functions.length; i++) {
            int index = i;
            functions[i] = emulator.getMemory().mmap(0x1000, UnicornConst.UC_PROT_ALL);
            functions[i].write(0, is64Bit ? new int[]{0xd2800020, 0x91000800, 0xd65f03c0} : new int[]{0xe3a00001, 0xe2800002, 0xe12fff1e}, 0, 3);
            debugger.addBreakPoint(functions[i].peer + 4, (emulator, address) -> { // mov x0, #1; add x0, x0, #2; ret
                hits[index]++;
                if (!calling[0]) {
                    calling[0] = true;
                    assertEquals(3, Module.emulateFunction(emulator, functions[0].peer).intValue());
                    assertEquals(3, Module.emulateFunction(emulator, functions[1].peer).intValue());
                    calling[0] = false;
                }
                return true;
            });
        }
        for (int i = 1; i <= 3; i++) {
            assertEquals(3, Module.emulateFunction(emulator, functions[0].peer).intValue());
            assertEquals(i * 2, hits[0]);
            assertEquals(i, hits[1]);
        }
    }

    /** The code hooks see each instruction once, before and after the calls in between. */
    private void checkTrace(boolean is64Bit) {
        createWithJavaMethod(is64Bit);
        UnidbgPointer function = registerSum();
        List<String> trace = new ArrayList<>();
        javaMethod = n -> {
            trace.add("java " + n);
            return n == 0 ? 0 : sum(n - 1);
        };
        int call = 0;
        while (function.getInt(call) != (is64Bit ? 0xd63f0200 : 0xe12fff3c)) { // blr x16, blx ip
            call += 4;
        }
        int end = call;
        while (function.getInt(end) != (is64Bit ? 0xd65f03c0 : 0xe8bd8190)) { // ret, pop {r4, r7, r8, pc}
            end += 4;
        }
        class Trace implements ReplayableCodeHook {
            @Override
            public void hook(Backend backend, long address, int size, Object user) {
                trace.add(Long.toHexString(address - function.peer));
            }
            @Override
            public void onAttach(UnHook unHook) {
            }
            @Override
            public void detach() {
            }
        }
        emulator.getBackend().hook_add_new(new Trace(), function.peer, function.peer + end, null);
        assertEquals(6 + (6 << 16), sum(3));
        List<String> expected = new ArrayList<>();
        for (int n = 3; n >= 0; n--) {
            for (int offset = 0; offset <= call; offset += 4) {
                expected.add(Integer.toHexString(offset));
            }
            expected.add("java " + n);
        }
        for (int n = 0; n <= 3; n++) {
            for (int offset = call + 4; offset <= end; offset += 4) {
                expected.add(Integer.toHexString(offset));
            }
        }
        assertEquals(expected, trace);
    }

    /** A code hook that Java code adds sees the instruction after the svc that called it, and those of the calls before. */
    private void checkAddedHook(boolean is64Bit) {
        create(is64Bit);
        List<Long> seen = new ArrayList<>();
        SvcMemory svcMemory = emulator.getSvcMemory();
        Runnable java = () -> emulator.getBackend().hook_add_new(new CodeHook() {
            @Override
            public void hook(Backend backend, long address, int size, Object user) {
                seen.add(address);
            }
            @Override
            public void onAttach(UnHook unHook) {
            }
            @Override
            public void detach() {
            }
        }, 1, 0, null);
        UnidbgPointer inner = svcMemory.registerSvc(svc(is64Bit, java));
        UnidbgPointer outer = svcMemory.registerSvc(svc(is64Bit, () -> Module.emulateFunction(emulator, inner.peer)));
        Module.emulateFunction(emulator, outer.peer);
        assertEquals(Arrays.asList(inner.peer + 4, outer.peer + 4), seen); // svc; ret, or svc; bx lr
    }

    /** A call that is told to stop ends alone, and the call before it still stops when it was told to before. */
    private void checkStop(boolean is64Bit) {
        create(is64Bit);
        UnidbgPointer code = emulator.getMemory().mmap(0x1000, UnicornConst.UC_PROT_ALL);
        int[] function = is64Bit ? new int[]{0xd2800020, 0x91000800, 0xd65f03c0} : new int[]{0xe3a00001, 0xe2800002, 0xe12fff1e};
        code.write(0, function, 0, 3); // mov x0, #1; add x0, x0, #2; ret
        code.write(0x100, function, 0, 3);
        List<Long> trace = new ArrayList<>();
        boolean[] stop = new boolean[1];
        emulator.getBackend().hook_add_new(new CodeHook() {
            @Override
            public void hook(Backend backend, long address, int size, Object user) {
                trace.add(address - code.peer);
                if (address == code.peer) {
                    if (stop[0]) {
                        backend.emu_stop();
                    }
                    Module.emulateFunction(emulator, code.peer + 0x100, 5);
                } else if (address == code.peer + 0x100) {
                    backend.emu_stop();
                }
            }
            @Override
            public void onAttach(UnHook unHook) {
            }
            @Override
            public void detach() {
            }
        }, code.peer, code.peer + 0x1ff, null);
        assertEquals(3, Module.emulateFunction(emulator, code.peer, 7).intValue());
        assertEquals(Arrays.asList(0L, 0x100L, 4L, 8L), trace);

        trace.clear();
        stop[0] = true;
        assertEquals("nothing ran", 7, Module.emulateFunction(emulator, code.peer, 7).intValue());
        assertEquals(Arrays.asList(0L, 0x100L), trace);
    }

    /** Java code called by a call in between changes code that the calls before it go on with. */
    private void checkPatchedCode(boolean is64Bit) {
        createWithJavaMethod(is64Bit);
        Code code = new Code();
        code.line(is64Bit ? "sub x3, x2, #1" : "sub r3, r2, #1");
        code.jni(CALL_STATIC_INT_METHOD, dvmClass.hashCode(), javaMethodId);
        code.line(is64Bit ? "add x0, x0, #1" : "add r0, r0, #1");
        UnidbgPointer function = registerNative("sum", "(I)I", code);
        int add = 0;
        while (function.getInt(add) != (is64Bit ? 0x91000400 : 0xe2800001)) {
            add += 4;
        }
        int offset = add;
        javaMethod = n -> n == 0 ? 0 : sum(n);
        assertEquals(4, sum(4));
        assertEquals(4, sum(4));
        javaMethod = n -> {
            if (n == 0) {
                function.setInt(offset, is64Bit ? 0x91004000 : 0xe2800010); // add x0, x0, #16
                return 0;
            }
            return sum(n);
        };
        assertEquals(4 * 16, sum(4));
        assertEquals(16, sum(1));
    }

    /** A code hook within an IT block calls a function, whose own instructions are in none. */
    @Test
    public void itBlock() {
        create(false);
        UnidbgPointer code = emulator.getMemory().mmap(0x1000, UnicornConst.UC_PROT_ALL);
        // cmp r0, #1; movs r0, #0x77; bx lr
        code.write(0, new short[]{0x2801, 0x2077, 0x4770}, 0, 3);
        // movs r0, #0; cmp r0, #0; ittt eq; addeq r0, #1; addeq r0, #2; addeq r0, #4; bx lr
        code.write(0x100, new short[]{0x2000, 0x2800, (short) 0xbf02, 0x3001, 0x3002, 0x3004, 0x4770}, 0, 7);
        int[] hits = new int[1];
        emulator.getBackend().hook_add_new(new CodeHook() {
            @Override
            public void hook(Backend backend, long address, int size, Object user) {
                hits[0]++;
                assertEquals(0x77, Module.emulateFunction(emulator, code.peer + 1, 0).intValue());
            }
            @Override
            public void onAttach(UnHook unHook) {
            }
            @Override
            public void detach() {
            }
        }, code.peer + 0x106, code.peer + 0x10a, null);
        assertEquals(7, Module.emulateFunction(emulator, code.peer + 0x101).intValue());
        assertEquals(3, hits[0]);
    }

    @Test
    public void breakPoints32() {
        checkBreakPoints(false);
    }

    @Test
    public void breakPoints64() {
        checkBreakPoints(true);
    }

    @Test
    public void trace32() {
        checkTrace(false);
    }

    @Test
    public void trace64() {
        checkTrace(true);
    }

    @Test
    public void addedHook32() {
        checkAddedHook(false);
    }

    @Test
    public void addedHook64() {
        checkAddedHook(true);
    }

    @Test
    public void stop32() {
        checkStop(false);
    }

    @Test
    public void stop64() {
        checkStop(true);
    }

    @Test
    public void patchedCode32() {
        checkPatchedCode(false);
    }

    @Test
    public void patchedCode64() {
        checkPatchedCode(true);
    }

    @Test
    public void recursion32() {
        checkRecursion(false);
    }

    @Test
    public void recursion64() {
        checkRecursion(true);
    }

    @Test
    public void worker32() {
        checkThreads(false, true);
    }

    @Test
    public void worker64() {
        checkThreads(true, true);
    }

    @Test
    public void mainThread32() {
        checkThreads(false, false);
    }

    @Test
    public void mainThread64() {
        checkThreads(true, false);
    }

    @Test
    public void exclusive32() {
        checkExclusive(false);
    }

    @Test
    public void exclusive64() {
        checkExclusive(true);
    }

    @Test
    public void hooks32() {
        checkHooks(false, false);
    }

    @Test
    public void hooks64() {
        checkHooks(true, false);
    }

    @Test
    public void tracedHooks32() {
        checkHooks(false, true);
    }

    @Test
    public void tracedHooks64() {
        checkHooks(true, true);
    }

}
