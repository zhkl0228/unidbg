package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * The dynamic store of configd and the notifications of notifyd. The functions are in src/test/native/configuration.m.
 */
public class ConfigurationTest extends AbstractNativeTest {

    public ConfigurationTest() {
        super("libconfiguration.dylib");
    }

    @Test
    public void dynamicStore() throws IOException {
        check("configuration_values", "configuration_changes");
    }

    @Test
    public void notifications() throws IOException {
        check("configuration_notifications");
    }

}
