package com.github.unidbg.ios;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;

import java.io.IOException;

/**
 * What newer systems added to Foundation and Security, and the literals that the compiler makes for an older or a newer iOS. The functions are
 * in src/test/native/newer_foundation.m.
 */
@RunWith(Parameterized.class)
public class NewerFoundationTest extends AbstractNativeTest {

    @Parameterized.Parameters(name = "iOS {0}")
    public static Object[] versions() {
        return new Object[]{12, 17};
    }

    public NewerFoundationTest(int version) {
        super("libnewer_foundation_" + version + ".dylib");
    }

    @Test
    public void literals() throws IOException {
        check("foundation_literals", "foundation_lists");
    }

    @Test
    public void symbols() throws IOException {
        check("foundation_symbols");
    }

    @Test
    public void timersAndBlocks() throws IOException {
        check("foundation_timers", "foundation_blocks");
    }

    @Test
    public void archives() throws IOException {
        check("foundation_archives");
    }

    @Test
    public void values() throws IOException {
        check("foundation_dates", "foundation_urls", "foundation_texts", "foundation_dictionaries", "foundation_more");
    }

    @Test
    public void dates() throws IOException {
        check("foundation_intervals", "foundation_iso8601", "foundation_calendars");
    }

    @Test
    public void files() throws IOException {
        check("foundation_files", "foundation_handles", "foundation_more_urls");
    }

    @Test
    public void json() throws IOException {
        check("foundation_json");
    }

    @Test
    public void sessionsAndKeys() throws IOException {
        check("foundation_sessions", "foundation_keys");
    }

    @Test
    public void version() throws IOException {
        check("foundation_version", "foundation_available");
    }

    @Test
    public void newerVersion() throws IOException {
        systemVersion = "18.2";
        check("foundation_version", "foundation_available", "foundation_version_of_18_2", "foundation_json");
    }

}
