package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.debugger.DebugRunnable;
import com.github.unidbg.ios.classdump.ClassDumper;
import com.github.unidbg.ios.classdump.IClassDumper;

import java.io.File;

/**
 * Loads an app of macOS for a debugger, without running its main function.
 */
public class MacAppTest {

    /**
     * @param args the directory of the app, or the disk image that it comes in
     */
    public static void main(String[] args) throws Exception {
        long start = System.currentTimeMillis();
        File file = new File(args.length == 0 ? "/System/Applications/Calculator.app" : args[0]);
        try (DarwinApp app = DarwinApp.builder(file).addBackendFactory(new HypervisorFactory(true)).addBackendFactory(new DynarmicFactory(true)).open()) {
            Emulator<?> emulator = app.getEmulator();
            app.load();
            System.err.println("load backend=" + emulator.getBackend() + ", offset=" + (System.currentTimeMillis() - start) + "ms");
            emulator.attach().run((DebugRunnable<Void>) _args -> {
                IClassDumper classDumper = ClassDumper.getInstance(emulator);
                System.out.println(classDumper.dumpClass("NSApplication"));
                Thread thread = new Thread(() -> System.out.println("[" + Thread.currentThread().getName() + "]\n" + classDumper.dumpClass("NSDate")));
                thread.start();
                thread.join();
                return null;
            });
        }
    }

}
