package com.github.unidbg.ios;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;

import java.io.IOException;

/**
 * What newer systems added to Foundation and Security, and the literals that the compiler makes for an older or a newer iOS. The functions are
 * in src/test/native/newer_foundation*.m.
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
        check("foundation_archives", "foundation_coder_errors");
    }

    @Test
    public void numbers() throws IOException {
        check("foundation_unsigned_numbers", "foundation_zeros", "foundation_conversions");
    }

    @Test
    public void bundles() throws IOException {
        check("foundation_bundles");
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
    public void calendarsAndLocales() throws IOException {
        check("foundation_calendar_search", "foundation_locales");
    }

    @Test
    public void collectionsAndData() throws IOException {
        check("foundation_collections", "foundation_data");
    }

    @Test
    public void operations() throws IOException {
        check("foundation_operations", "foundation_progress");
    }

    @Test
    public void requests() throws IOException {
        check("foundation_requests");
    }

    @Test
    public void singleMethods() throws IOException {
        check("foundation_single_methods");
    }

    @Test
    public void units() throws IOException {
        check("foundation_units", "foundation_measurement_formats");
    }

    @Test
    public void formatters() throws IOException {
        check("foundation_lists_and_durations", "foundation_person_names");
    }

    @Test
    public void providersAndActivities() throws IOException {
        check("foundation_item_providers", "foundation_activities");
    }

    @Test
    public void taskMetrics() throws IOException {
        check("foundation_task_metrics");
    }

    @Test
    public void files() throws IOException {
        check("foundation_files", "foundation_handles", "foundation_more_urls");
    }

    @Test
    public void json() throws IOException {
        check("foundation_json", "foundation_json_reading");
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
        check("foundation_version", "foundation_available", "foundation_version_of_18_2", "foundation_json", "foundation_json_reading", "foundation_errors", "foundation_descriptions");
    }

}
