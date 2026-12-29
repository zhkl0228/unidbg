package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.ReplayableCodeHook;
import com.github.unidbg.arm.backend.ReplayableReadHook;
import com.github.unidbg.arm.backend.ReplayableWriteHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.WriteHook;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * Threads and signal handlers that run although the code of another thread makes no system call. The functions are in
 * src/test/native/android/preemption.c, the numbers are what they return on Linux.
 */
public class PreemptionTest extends NativeLibraryTest {

    public PreemptionTest() {
        super("preemption");
    }

    /** In milliseconds, 0 for the one a dispatcher has unless set. */
    private int timeSlice = 1;
    private BiConsumer<AndroidEmulator, Module> preparation = (emulator, module) -> {
    };

    @Override
    protected void configure(AndroidEmulator emulator) {
        if (timeSlice > 0) {
            emulator.getThreadDispatcher().setTimeSlice(timeSlice, TimeUnit.MILLISECONDS);
        }
    }

    @Override
    protected void prepare(AndroidEmulator emulator, Module module) {
        preparation.accept(emulator, module);
    }

    @Test
    public void defaultTimeSlice() throws IOException {
        timeSlice = 0;
        check(1, "spin_for_thread");
        check(1, "waiting_thread_spins");
    }

    @Test
    public void spinForThread() throws IOException {
        check(1, "spin_for_thread");
    }

    @Test
    public void turns() throws IOException {
        check(60, "turns");
    }

    @Test
    public void waitingThreadSpins() throws IOException {
        check(1, "waiting_thread_spins");
    }

    @Test
    public void alarmWhileSpinning() throws IOException {
        check(11, "alarm_while_spinning");
    }

    @Test
    public void intervalWhileSpinning() throws IOException {
        check(1, "interval_while_spinning");
    }

    @Test
    public void processorTimers() throws IOException {
        check(11, "processor_timers");
    }

    @Test
    public void eventOfSpinningThread() throws IOException {
        check(11, "event_of_spinning_thread");
    }

    @Test
    public void killSpinningThread() throws IOException {
        check(11, "kill_spinning_thread");
    }

    @Test
    public void maskedAlarm() throws IOException {
        check(1, "masked_alarm");
    }

    @Test
    public void handlerSpins() throws IOException {
        check(11, "handler_spins");
    }

    @Test
    public void spinAfterJump() throws IOException {
        check(33, "spin_after_jump");
    }

    @Test
    public void childSpins() throws IOException {
        check(71, "child_spins");
    }

    @Test
    public void exclusiveCounter() throws IOException {
        check(1, "exclusive_counter");
    }

    @Test
    public void registersOfThreads() throws IOException {
        check(11, "registers_of_threads");
    }

    @Test
    public void registersOfHandler() throws IOException {
        check(1, "registers_of_handler");
    }

    @Test
    public void itBlocks() throws IOException {
        check32(11, "it_blocks");
    }

    /**
     * What the hooks see of two threads that run add_to_word on a word each, and take turns in it: every instruction and
     * every access once, in the order of its thread.
     */
    private static class Seen {

        final int rounds;
        final Backend backend;
        final String name;
        final long function;
        final long words;
        final Map<Long, Integer> instructions = new TreeMap<>();
        final int[] read = new int[2];
        final int[] written = new int[2];
        int lastWord = -1;
        int turns; // 2 when one thread runs after the other

        /**
         * @param rounds enough for the code to take longer than its time slice
         */
        Seen(AndroidEmulator emulator, Module module, int rounds) {
            this.rounds = rounds;
            this.backend = emulator.getBackend();
            this.name = backend.getClass().getSimpleName();
            this.function = module.findSymbolByName("add_to_word").getAddress() & ~1L;
            this.words = module.findSymbolByName("hooked_words").getAddress();
            module.findSymbolByName("rounds").createPointer(emulator).setInt(0, rounds);
        }

        void hookCode(CodeHook hook) {
            backend.hook_add_new(hook, function, function + 20, null);
        }

        void hookAccesses(ReadHook readHook, WriteHook writeHook) {
            backend.hook_add_new(readHook, words, words + 7, null);
            backend.hook_add_new(writeHook, words, words + 7, null);
        }

        void checkCode() {
            assertEquals(name, 6, instructions.size());
            int i = 0;
            for (int count : instructions.values()) {
                assertEquals(name + " at instruction " + i, i++ < 5 ? 2 * rounds : 2, count);
            }
        }

        void checkAccesses() {
            for (int word = 0; word < 2; word++) {
                assertEquals(name, rounds, read[word]);
                assertEquals(name, rounds, written[word]);
            }
            assertTrue(name + " took " + turns + " turns", turns > 2);
        }

        class Code implements CodeHook {
            @Override
            public void hook(Backend backend, long address, int size, Object user) {
                instructions.merge(address - function, 1, Integer::sum);
            }
            @Override
            public void onAttach(UnHook unHook) {
            }
            @Override
            public void detach() {
            }
        }

        class Reads implements ReadHook {
            @Override
            public void hook(Backend backend, long address, int size, Object user) {
                int word = (int) (address - words) / 4;
                if (read[word] < rounds) { // the function that started the threads reads them too, at the end
                    assertEquals(name, read[word]++, backend.mem_read_value(address, 4));
                }
            }
            @Override
            public void onAttach(UnHook unHook) {
            }
            @Override
            public void detach() {
            }
        }

        class Writes implements WriteHook {
            @Override
            public void hook(Backend backend, long address, int size, long value, Object user) {
                if (value == 0) { // before the threads start
                    return;
                }
                int word = (int) (address - words) / 4;
                assertEquals(name, ++written[word], value);
                if (word != lastWord) {
                    lastWord = word;
                    turns++;
                }
            }
            @Override
            public void onAttach(UnHook unHook) {
            }
            @Override
            public void detach() {
            }
        }

        final class ReplayableCode extends Code implements ReplayableCodeHook {
        }

        final class ReplayableReads extends Reads implements ReplayableReadHook {
        }

        final class ReplayableWrites extends Writes implements ReplayableWriteHook {
        }
    }

    private void checkHooks(int rounds, Consumer<Seen> hook, Consumer<Seen> check) throws IOException {
        List<Seen> all = new ArrayList<>();
        preparation = (emulator, module) -> {
            Seen seen = new Seen(emulator, module, rounds);
            hook.accept(seen);
            all.add(seen);
        };
        check(11, "hooked_threads");
        all.forEach(check);
    }

    @Test
    public void codeHook() throws IOException {
        checkHooks(20000, seen -> seen.hookCode(seen.new Code()), Seen::checkCode);
    }

    @Test
    public void replayableCodeHook() throws IOException {
        checkHooks(100000, seen -> seen.hookCode(seen.new ReplayableCode()), Seen::checkCode);
    }

    @Test
    public void accessHooks() throws IOException {
        checkHooks(100000, seen -> seen.hookAccesses(seen.new Reads(), seen.new Writes()), Seen::checkAccesses);
    }

    @Test
    public void replayableAccessHooks() throws IOException {
        checkHooks(100000, seen -> seen.hookAccesses(seen.new ReplayableReads(), seen.new ReplayableWrites()), Seen::checkAccesses);
    }

    @Test
    public void allHooks() throws IOException {
        checkHooks(20000, seen -> {
            seen.hookCode(seen.new Code());
            seen.hookAccesses(seen.new Reads(), seen.new Writes());
        }, seen -> {
            seen.checkCode();
            seen.checkAccesses();
        });
    }

    @Test
    public void allReplayableHooks() throws IOException {
        checkHooks(100000, seen -> {
            seen.hookCode(seen.new ReplayableCode());
            seen.hookAccesses(seen.new ReplayableReads(), seen.new ReplayableWrites());
        }, seen -> {
            seen.checkCode();
            seen.checkAccesses();
        });
    }

    /**
     * Hooks everything that runs, and the counter that the threads share: the exclusive loads and stores of a thread
     * that is interrupted between them must fail.
     */
    @Test
    public void hookedExclusiveCounter() throws IOException {
        timeSlice = 5; // enough for an exclusive load and store with a hook called at each instruction between them
        for (boolean replayable : new boolean[]{false, true}) {
            preparation = (emulator, module) -> {
                Seen seen = new Seen(emulator, module, 2000);
                module.findSymbolByName("delay").createPointer(emulator).setInt(0, 10);
                long function = module.findSymbolByName("count_exclusive").getAddress() & ~1L;
                emulator.getBackend().hook_add_new(replayable ? seen.new ReplayableCode() : seen.new Code(), function, function + 40, null);
            };
            check(1, "exclusive_counter");
        }
    }

    @Test
    public void watchedExclusiveCounter() throws IOException {
        for (int hooks = 1; hooks <= 3; hooks++) {
            boolean reads = (hooks & 1) != 0;
            boolean writes = (hooks & 2) != 0;
            preparation = (emulator, module) -> {
                Seen seen = new Seen(emulator, module, 5000);
                module.findSymbolByName("delay").createPointer(emulator).setInt(0, 10); // hypervisor and KVM step through
                long counter = module.findSymbolByName("counter").getAddress();
                if (reads) {
                    emulator.getBackend().hook_add_new(new ReadHook() {
                        @Override
                        public void hook(Backend backend, long address, int size, Object user) {
                        }
                        @Override
                        public void onAttach(UnHook unHook) {
                        }
                        @Override
                        public void detach() {
                        }
                    }, counter, counter + 7, null);
                }
                if (writes) {
                    emulator.getBackend().hook_add_new(new WriteHook() {
                        private long last;
                        @Override
                        public void hook(Backend backend, long address, int size, long value, Object user) {
                            if (value != 0) {
                                assertEquals(seen.name, ++last, value);
                            }
                        }
                        @Override
                        public void onAttach(UnHook unHook) {
                        }
                        @Override
                        public void detach() {
                        }
                    }, counter, counter + 7, null);
                }
            };
            check(1, "exclusive_counter");
        }
    }

    /**
     * The calls of Java are in one time slice together, although each ends long before that does.
     */
    @Test
    public void shortCalls() throws IOException {
        for (String abi : new String[]{"armeabi-v7a", "arm64-v8a"}) {
            for (BackendFactory factory : TestBackends.of(abi.equals("arm64-v8a"))) {
                try (AndroidApp app = builder("preemption", abi, factory).open()) {
                    app.load();
                    String name = factory.getClass().getSimpleName() + ", " + abi;
                    app.getEmulator().getThreadDispatcher().setTimeSlice(0, TimeUnit.MILLISECONDS);
                    assertEquals(name, 1, app.call("start_counting").intValue());
                    for (int i = 0; i < 200; i++) {
                        assertEquals(name, i + 7, app.call("add_slowly", i, 7).intValue());
                    }
                    assertEquals(name, 0, app.call("has_counted").intValue()); // none of them has a turn

                    app.getEmulator().getThreadDispatcher().setTimeSlice(20, TimeUnit.MILLISECONDS);
                    callUntil(name, app, "has_counted");
                    assertEquals(name, 1, app.call("stop_counting").intValue());

                    assertEquals(name, 1, app.call("start_child").intValue());
                    callUntil(name, app, "child_has_counted");
                    assertEquals(name, 5, app.call("stop_child").intValue());

                    assertEquals(name, 1, app.call("start_exiting").intValue());
                    String message = assertThrows(IllegalStateException.class, () -> {
                        for (int i = 0; i < 100000; i++) {
                            app.call("add_slowly", i, 7);
                        }
                    }).getMessage();
                    assertEquals(name, "add_slowly ended the process with status 9", message); // as when that happens while a call runs
                    assertEquals(name, 17, app.call("add_slowly", 10, 7).intValue());
                }
            }
        }
    }

    private static void callUntil(String name, AndroidApp app, String function) throws IOException {
        int calls = 0;
        while (app.call(function).intValue() == 0) {
            assertEquals(name, calls + 7, app.call("add_slowly", calls, 7).intValue());
            calls++;
        }
    }

    /**
     * Java code that a function calls has the guest run threads that take turns, before the function goes on.
     */
    @Test
    public void nestedCall() throws IOException {
        for (BackendFactory factory : TestBackends.of(true)) {
            try (AndroidApp app = builder("preemption", "arm64-v8a", factory).open()) {
                AndroidEmulator emulator = app.getEmulator();
                if (!emulator.getBackend().isReentrant()) {
                    continue;
                }
                configure(emulator);
                app.load();
                UnidbgPointer function = emulator.getSvcMemory().registerSvc(new Arm64Svc() {
                    @Override
                    public long handle(Emulator<?> emulator) {
                        return app.call("turns").intValue();
                    }
                });
                String name = factory.getClass().getSimpleName();
                assertEquals(name, 61, app.call("call", function).intValue());
                assertEquals(name, 1, app.call("spin_for_thread").intValue());
            }
        }
    }

}
