package com.github.unidbg.linux;

import org.junit.Test;

import java.io.IOException;

/**
 * Signals a process sends to itself. The functions are in src/test/native/android/signals.c, the numbers are what they
 * return on Linux.
 */
public class SignalsTest extends NativeLibraryTest {

    public SignalsTest() {
        super("signals");
    }

    @Test
    public void queryAction() throws IOException {
        check(1010, "query_action");
    }

    @Test
    public void oldAction() throws IOException {
        check(1111, "old_action");
    }

    @Test
    public void realTimeAction() throws IOException {
        check(1111111, "real_time_action");
    }

    @Test
    public void ignored() throws IOException {
        check(1000, "ignored");
    }

    @Test
    public void backToDefault() throws IOException {
        check(1000, "back_to_default");
    }

    @Test
    public void noProcess() throws IOException {
        check(30303, "no_process");
    }

    @Test
    public void processGroup() throws IOException {
        check(1000, "process_group");
    }

    @Test
    public void badSignals() throws IOException {
        check(2222001, "bad_signals");
    }

    @Test
    public void blocked() throws IOException {
        check(10010, "blocked");
    }

    @Test
    public void blockedRaise() throws IOException {
        check(10010, "blocked_raise");
    }

    @Test
    public void blockedWithAnother() throws IOException {
        check(101, "blocked_with_another");
    }

    @Test
    public void blockedWithoutHandler() throws IOException {
        check(12010, "blocked_without_handler");
    }

    @Test
    public void ignoredWhileBlocked() throws IOException {
        check(1100, "ignored_while_blocked");
    }

    @Test
    public void unblockedTogether() throws IOException {
        check(12101012, "unblocked_together");
    }

    @Test
    public void killEndedThread() throws IOException {
        check(33, "kill_ended_thread");
    }

    @Test
    public void killInfo() throws IOException {
        check(10111, "kill_info");
    }

    @Test
    public void raiseInfo() throws IOException {
        check(10111, "raise_info");
    }

    @Test
    public void nested() throws IOException {
        check(21, "nested");
    }

    @Test
    public void resetHandler() throws IOException {
        check(171, "reset_handler");
    }

    @Test
    public void maskAfterHandler() throws IOException {
        check(1000, "mask_after_handler");
    }

    @Test
    public void handlerInHandler() throws IOException {
        check(123, "handler_in_handler");
    }

    @Test
    public void queuedValue() throws IOException {
        check(10157, "queued_value");
    }

    @Test
    public void realTime() throws IOException {
        check(4511, "real_time");
    }

    @Test
    public void waitTimesOut() throws IOException {
        check(1111, "wait_times_out");
    }

    @Test
    public void waitInThread() throws IOException {
        check(12210, "wait_in_thread");
    }

    @Test
    public void waitInLaterThread() throws IOException {
        check(122210, "wait_in_later_thread");
    }

    @Test
    public void waitInterrupted() throws IOException {
        check(410, "wait_interrupted");
    }

    @Test
    public void killFromThread() throws IOException {
        check(11, "kill_from_thread");
    }

    @Test
    public void pollUnblocks() throws IOException {
        check(101111, "poll_unblocks");
    }

    @Test
    public void selectUnblocks() throws IOException {
        check(101111, "select_unblocks");
    }

    @Test
    public void epollUnblocks() throws IOException {
        check(101111, "epoll_unblocks");
    }

    @Test
    public void pollBlocks() throws IOException {
        check(1010, "poll_blocks");
    }

    @Test
    public void selectBlocks() throws IOException {
        check(1010, "select_blocks");
    }

    @Test
    public void epollBlocks() throws IOException {
        check(1010, "epoll_blocks");
    }

    @Test
    public void jumpFromHandler() throws IOException {
        check(3300, "jump_from_handler");
    }

    @Test
    public void jumpInThread() throws IOException {
        check(11, "jump_in_thread");
    }

    @Test
    public void jumpToHandler() throws IOException {
        check(200, "jump_to_handler");
    }

}
