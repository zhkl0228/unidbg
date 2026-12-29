package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.ipa.SymbolResolver;

import java.io.File;

public class SwiftTest {

    public static void main(String[] args) {
        DarwinApp app = DarwinApp.builder(new File("unidbg-ios/src/test/resources/example_binaries/swift_test"))
                .addBackendFactory(new HypervisorFactory(true))
                .addBackendFactory(new DynarmicFactory(true))
                .open();
        Emulator<DarwinFileIO> emulator = app.getEmulator();
        emulator.getMemory().addHookListener(new SymbolResolver(emulator));

        app.load();
        long start = System.currentTimeMillis();
        int ret = app.run();
        System.err.println("testSwift backend=" + emulator.getBackend() + ", ret=0x" + Integer.toHexString(ret) + ", offset=" + (System.currentTimeMillis() - start) + "ms");
        app.close();
    }

}
