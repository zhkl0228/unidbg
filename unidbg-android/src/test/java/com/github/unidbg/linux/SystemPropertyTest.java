package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.linux.android.SystemPropertyHook;
import com.github.unidbg.virtualmodule.android.SystemProperties;
import org.junit.Test;

import java.io.IOException;
import java.util.Arrays;

/**
 * The properties that a {@link com.github.unidbg.linux.android.SystemPropertyProvider} has, by all the ways that libc.so has
 * to read them. In src/test/native/android/system_properties.c.
 */
public class SystemPropertyTest extends NativeLibraryTest {

    public SystemPropertyTest() {
        super("system_properties");
    }

    @Override
    protected void configure(AndroidEmulator emulator) {
        SystemPropertyHook hook = new SystemPropertyHook(emulator);
        hook.setPropertyProvider(SystemPropertyTest::getProperty);
        emulator.getMemory().addHookListener(hook);
        if (((AndroidSyscallHandler) emulator.getSyscallHandler()).getSdk() < 26) {
            new SystemProperties(emulator, null).register(emulator.getMemory());
        }
    }

    private static String getProperty(String key) {
        switch (key) {
            case "ro.product.model": // which the system has too
                return "Pixel";
            case "test.added":
                return "here";
            case "ro.test.long":
                char[] value = new char[150];
                Arrays.fill(value, 'x');
                return new String(value);
            default:
                return null;
        }
    }

    @Test
    public void getValue() throws IOException {
        check(1111, "get_value");
    }

    @Test
    public void findValue() throws IOException {
        check(11111, "find_value");
    }

    @Test
    public void readCallback() throws IOException {
        check(111, "read_callback");
    }

    @Test
    public void longValue() throws IOException {
        checkAndroid16(111, "long_value");
    }

}
