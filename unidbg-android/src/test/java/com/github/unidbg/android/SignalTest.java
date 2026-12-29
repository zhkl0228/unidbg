package com.github.unidbg.android;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.debugger.Debugger;
import com.github.unidbg.debugger.FunctionCallListener;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.pointer.UnidbgPointer;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;

import java.io.File;

public class SignalTest {

    public static void main(String[] args) {
        Logger.getLogger("com.github.unidbg.thread").setLevel(Level.INFO);

        SignalTest test = new SignalTest();
        test.test();
        test.destroy();
    }

    private void destroy() {
        app.close();
    }

    private final AndroidApp app;
    private final AndroidEmulator emulator;

    private SignalTest() {
        app = AndroidApp.builder(new File("unidbg-android/src/test/native/android/libs/armeabi-v7a/signal"))
                .setSdk(19)
                .addBackendFactory(new Unicorn2Factory(true))
                .open();
        emulator = app.getEmulator();

        Debugger debugger = emulator.attach();
        Module module = app.load();
        debugger.traceFunctionCall(module, new FunctionCallListener() {
            @Override
            public void onCall(Emulator<?> emulator, long callerAddress, long functionAddress) {
            }
            @Override
            public void postCall(Emulator<?> emulator, long callerAddress, long functionAddress, Number[] args) {
                System.out.println("onCallFinish caller=" + UnidbgPointer.pointer(emulator, callerAddress) + ", function=" + UnidbgPointer.pointer(emulator, functionAddress));
            }
        });
        emulator.traceCode(module.base, module.base + module.size);
    }

    private void test() {
        long start = System.currentTimeMillis();
        boolean ret = emulator.emulateSignal(17);
        int code = app.run();
        System.out.println("exit code: " + code + ", ret=" + ret + ", backend=" + emulator.getBackend() + ", offset=" + (System.currentTimeMillis() - start) + "ms");
    }

}
