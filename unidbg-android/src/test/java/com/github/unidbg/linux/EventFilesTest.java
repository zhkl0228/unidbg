package com.github.unidbg.linux;

import org.junit.Test;

import java.io.IOException;

/** Timers, signals and counters that are read as files. In src/test/native/android/event_files.c. */
public class EventFilesTest extends NativeLibraryTest {

    public EventFilesTest() {
        super("event_files");
    }

    @Test
    public void timerOnce() throws IOException {
        check(0, "timer_once");
    }

    @Test
    public void timerInterval() throws IOException {
        check(0, "timer_interval");
    }

    @Test
    public void timerAbsolute() throws IOException {
        check(0, "timer_absolute");
    }

    @Test
    public void timerErrors() throws IOException {
        check(0, "timer_errors");
    }

    @Test
    public void timerEpoll() throws IOException {
        check(0, "timer_epoll");
    }

    @Test
    public void timerThread() throws IOException {
        check(0, "timer_thread");
    }

    @Test
    public void counter() throws IOException {
        check(0, "counter");
    }

    @Test
    public void signalInfo() throws IOException {
        check(0, "signal_info");
    }

    @Test
    public void signalOrder() throws IOException {
        check(0, "signal_order");
    }

    @Test
    public void signalSet() throws IOException {
        check(0, "signal_set");
    }

    @Test
    public void signalEpoll() throws IOException {
        check(0, "signal_epoll");
    }

    @Test
    public void signalThread() throws IOException {
        check(0, "signal_thread");
    }

}
