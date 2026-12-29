package com.github.unidbg.ios;

public class MountTest {

    public static void main(String[] args) {
        try (DarwinApp app = DarwinApp.open("unidbg-ios/src/test/resources/example_binaries/mount")) {
            app.setVerbose(true);

            long start = System.currentTimeMillis();
            int ret = app.run();
            System.err.println("processMount ret=0x" + Integer.toHexString(ret) + ", offset=" + (System.currentTimeMillis() - start) + "ms");
        }
    }

}
