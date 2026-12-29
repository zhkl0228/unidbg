package com.github.unidbg.android;

import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.linux.android.dvm.AbstractJni;

import java.io.File;
import java.util.concurrent.TimeUnit;

public class ThreadTest extends AbstractJni {

    private final AndroidApp app;

    private ThreadTest() {
        app = AndroidApp.builder(new File("unidbg-android/src/test/resources/example_binaries/armeabi-v7a/libthread-lib.so"))
                .addBackendFactory(new Unicorn2Factory(false))
                .open();
        app.getEmulator().getThreadDispatcher().setTimeSlice(1, TimeUnit.MILLISECONDS); // for the threads to take many turns
        app.setJni(this);
        app.setVerbose(true);
        app.load();

        String ret = app.callJni("com/mpt/jnithread/MainActivity", "stringFromJNI()Ljava/lang/String;");
        System.err.println("ret=" + ret);
    }

    private void destroy() {
        app.close();
        System.out.println("destroy");
    }

    public static void main(String[] args) {
        ThreadTest test = new ThreadTest();
        test.destroy();
    }

}
