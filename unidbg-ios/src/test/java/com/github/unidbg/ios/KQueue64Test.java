package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;

import java.io.File;

public class KQueue64Test {

    private final DarwinApp app;

    public KQueue64Test() {
        app = DarwinApp.builder(new File("unidbg-ios/src/test/resources/example_binaries/kqueue"))
                .addBackendFactory(new HypervisorFactory(true))
                .addBackendFactory(new DynarmicFactory(true))
                .addBackendFactory(new Unicorn2Factory(true))
                .open();
        app.load();
    }

    private void test() {
        long start = System.currentTimeMillis();
        app.run("1");
        System.out.println("offset=" + (System.currentTimeMillis() - start) + "ms, backend=" + app.getEmulator().getBackend());
    }

    private void destroy() {
        app.close();
    }

    public static void main(String[] args) {
        Logger.getLogger("com.github.unidbg.thread").setLevel(Level.INFO);
        Logger.getLogger("com.github.unidbg.ios.kevent").setLevel(Level.INFO);
        KQueue64Test test = new KQueue64Test();
        test.test();
        test.destroy();
    }

}
