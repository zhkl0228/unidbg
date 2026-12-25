package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.memory.Memory;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertEquals;

/**
 * Timers that send signals: those of setitimer, alarm and timer_create, and calls that such a signal ends. The functions
 * are in src/test/native/android/timers.c, the numbers are what they return on Linux.
 */
public class TimersTest extends NativeLibraryTest {

    public TimersTest() {
        super("timers");
    }

    @Test
    public void realTimer() throws IOException {
        check(1111101, "real_timer");
    }

    @Test
    public void realTimerInfo() throws IOException {
        check(111281, "real_timer_info");
    }

    @Test
    public void realInterval() throws IOException {
        check(11110, "real_interval");
    }

    @Test
    public void alarms() throws IOException {
        check(1000500, "alarms");
    }

    @Test
    public void badIntervalTimers() throws IOException {
        check(22222222, "bad_interval_timers");
    }

    @Test
    public void stopWithNull() throws IOException {
        check(101, "stop_with_null");
    }

    @Test
    public void virtualTimer() throws IOException {
        check(1011, "virtual_timer");
    }

    @Test
    public void profileTimer() throws IOException {
        check(1011, "profile_timer");
    }

    @Test
    public void processorClocks() throws IOException {
        check(111, "processor_clocks");
    }

    @Test
    public void threadClocks() throws IOException {
        check(11111, "thread_clocks");
    }

    @Test
    public void processorEvent() throws IOException {
        check(1101, "processor_event");
    }

    @Test
    public void defaultEvent() throws IOException {
        check(110, "default_event");
    }

    @Test
    public void signalEvent() throws IOException {
        check(11811, "signal_event");
    }

    @Test
    public void overrun() throws IOException {
        check(101111, "overrun");
    }

    @Test
    public void twoTimers() throws IOException {
        check(1211, "two_timers");
    }

    @Test
    public void noEvent() throws IOException {
        check(11111, "no_event");
    }

    @Test
    public void absoluteTime() throws IOException {
        check(1111, "absolute_time");
    }

    @Test
    public void oldTime() throws IOException {
        check(1110, "old_time");
    }

    @Test
    public void badTimers() throws IOException {
        check(1111110, "bad_timers");
    }

    @Test
    public void ignoredEvent() throws IOException {
        check(11, "ignored_event");
    }

    @Test
    public void ignoredAlarm() throws IOException {
        check(110, "ignored_alarm");
    }

    @Test
    public void threadEvent() throws IOException {
        check(3022, "thread_event");
    }

    @Test
    public void callEvent() throws IOException {
        check(1911, "call_event");
    }

    @Test
    public void fromAThread() throws IOException {
        check(11, "from_a_thread");
    }

    @Test
    public void interruptedRead() throws IOException {
        check(104, "interrupted_read");
    }

    @Test
    public void restartedRead() throws IOException {
        check(202, "restarted_read");
    }

    @Test
    public void pauses() throws IOException {
        check(111, "pauses");
    }

    @Test
    public void suspends() throws IOException {
        check(1011, "suspends");
    }

    @Test
    public void fileInfo() throws IOException {
        check(25611, "file_info");
    }

    @Test
    public void clockSleeps() throws IOException {
        check(11411, "clock_sleeps");
    }

    @Test
    public void shortSleeps() throws IOException {
        check(1, "short_sleeps");
    }

    @Test
    public void waitForCondition() throws IOException {
        check(1110, "wait_for_condition");
    }

    @Test
    public void jumpFromAlarm() throws IOException {
        check(3310, "jump_from_alarm");
    }

    @Test
    public void slowHandler() throws IOException {
        check(11, "slow_handler");
    }

    /**
     * The signals come without the thread dispatcher too, whose threads never run.
     */
    @Test
    public void withoutThreadDispatcher() throws IOException {
        for (BackendFactory factory : TestBackends.of(true)) {
            try (AndroidEmulator emulator = load(factory)) {
                Module module = load(emulator);
                assertEquals(1111101, module.callFunction(emulator, "real_timer").intValue());
                assertEquals(11110, module.callFunction(emulator, "real_interval").intValue());
                assertEquals(111, module.callFunction(emulator, "pauses").intValue());
            }
        }
    }

    /**
     * A timer goes on after the function that sets it has returned: its signal comes in the next one.
     */
    @Test
    public void betweenCalls() throws IOException, InterruptedException {
        for (BackendFactory factory : TestBackends.of(true)) {
            try (AndroidEmulator emulator = load(factory)) {
                emulator.getThreadDispatcher().setTimeSlice(0, TimeUnit.MILLISECONDS); // for no signal to interrupt the code
                Module module = load(emulator);
                module.callFunction(emulator, "set_alarm", 20);
                assertEquals(0, module.callFunction(emulator, "count_handled").intValue());
                TimeUnit.MILLISECONDS.sleep(30);
                assertEquals("without a system call", 0, module.callFunction(emulator, "count_handled").intValue());
                assertEquals(1, module.callFunction(emulator, "count_handled_after_call").intValue());
            }
        }
    }

    private static AndroidEmulator load(BackendFactory factory) {
        return AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build();
    }

    private static Module load(AndroidEmulator emulator) {
        Memory memory = emulator.getMemory();
        memory.setLibraryResolver(new AndroidResolver(23));
        return memory.load(new File("src/test/native/android/libs/arm64-v8a/libtimers.so"));
    }

}
