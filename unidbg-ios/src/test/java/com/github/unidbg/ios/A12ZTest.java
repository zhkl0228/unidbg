package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.hook.HookLoader;
import com.github.unidbg.ios.ipa.SymbolResolver;

import java.io.File;

public class A12ZTest {

    public static void main(String[] args) {
        DarwinApp app = DarwinApp.builder(new File("unidbg-ios/src/test/resources/example_binaries/a12z_osx"))
                .addBackendFactory(new HypervisorFactory(true))
                .open();
        Emulator<DarwinFileIO> emulator = app.getEmulator();
        emulator.getMemory().addHookListener(new SymbolResolver(emulator));

        app.load();
        long start = System.currentTimeMillis();
        emulator.traceRead(0x100004000L, 0x100004000L + 0x8);
        emulator.traceWrite(0x100008194L, 0x100008194L + 8);
        emulator.traceCode(0x100000c80L, 0x100000c80L + 0x100);
        emulator.attach().addBreakPoint(0x10000392cL, (emu, address) -> {
            System.out.println("Hit breakpoint: 0x" + Long.toHexString(address));
            return true;
        });
        HookLoader.load(emulator).hookObjcMsgSend((emulator1, systemClass, className, cmd, lr) -> {
            System.out.printf("onMsgSend [%s %s]%n", className, cmd);
            return false;
        });
        int ret = app.run();
        System.err.println("testA12Z backend=" + emulator.getBackend() + ", ret=0x" + Integer.toHexString(ret) + ", offset=" + (System.currentTimeMillis() - start) + "ms");
        app.close();
    }

}
