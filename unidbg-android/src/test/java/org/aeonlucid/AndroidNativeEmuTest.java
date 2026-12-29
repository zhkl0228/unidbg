package org.aeonlucid;

import com.github.unidbg.linux.android.AndroidApp;
import junit.framework.TestCase;

public class AndroidNativeEmuTest extends TestCase {

    private AndroidApp app;

    @Override
    protected void setUp() throws Exception {
        super.setUp();

        app = AndroidApp.open("src/test/resources/example_binaries/libnative-lib.so");
        app.setVerbose(true);
        app.load();
    }

    @Override
    protected void tearDown() throws Exception {
        super.tearDown();

        app.close();
    }

    public void testExample() {
        app.getEmulator().traceCode();
        Number number = app.call(0x7e0 + 1);
        System.out.println("eFunc length is: " + number.intValue());

        app.getEmulator().traceCode();
        number = app.call(0x7e0 + 1);
        System.out.println("eFunc length is: " + number.intValue() + ", backend=" + app.getEmulator().getBackend());
    }

    public void testCallTest() {
        Number number = app.call("_Z4testv");
        System.out.println("String length is: " + number.intValue());
    }

}
