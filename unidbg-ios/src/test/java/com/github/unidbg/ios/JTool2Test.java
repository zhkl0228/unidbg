package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.ios.file.SimpleFileIO;

import java.io.File;

public class JTool2Test {

    public static void main(String[] args) {
        File jtool2 = new File("unidbg-ios/src/test/resources/example_binaries/jtool2_arm64");
        DarwinApp app = DarwinApp.builder(jtool2)
                .addBackendFactory(new HypervisorFactory(true))
                .open();
        app.setVerbose(true);
        app.addIOResolver((emulator, pathname, oflags) -> "test_executable".equals(pathname) ?
                FileResult.success(new SimpleFileIO(oflags, jtool2, pathname)) : null);

        long start = System.currentTimeMillis();
        int ret = app.run("-v", "-l", "-L", "-h", "--sig", "test_executable");
        System.err.println("jtool backend=" + app.getEmulator().getBackend() + ", ret=0x" + Integer.toHexString(ret) + ", offset=" + (System.currentTimeMillis() - start) + "ms");
        app.close();
    }

}
