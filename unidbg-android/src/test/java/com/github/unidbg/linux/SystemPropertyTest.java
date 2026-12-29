package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.linux.android.SystemPropertyHook;
import com.github.unidbg.virtualmodule.android.SystemProperties;
import com.sun.jna.Pointer;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.util.Arrays;

import static org.junit.Assert.assertEquals;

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

    /** The function of libcutils.so, which programs of the system use. */
    @Test
    public void cutils() {
        for (BackendFactory factory : TestBackends.of(true)) {
            checkCutils(factory, 23, "lib64");
            checkCutils(factory, 36, "lib64");
        }
        for (BackendFactory factory : TestBackends.of(false)) {
            checkCutils(factory, 19, "lib");
            checkCutils(factory, 23, "lib");
        }
    }

    private static void checkCutils(BackendFactory factory, int sdk, String lib) {
        File file = new File("src/main/resources/android/sdk" + sdk + "/" + lib + "/libcutils.so");
        try (AndroidApp app = AndroidApp.builder(file).setSdk(sdk).addBackendFactory(factory).open()) {
            app.load();
            Pointer value = app.getEmulator().getMemory().malloc(92, true).getPointer(); // PROP_VALUE_MAX
            app.call("property_get", "ro.build.version.sdk", value, null);
            assertEquals(factory.getClass().getSimpleName() + ", " + file, String.valueOf(sdk), value.getString(0));
        }
    }

}
