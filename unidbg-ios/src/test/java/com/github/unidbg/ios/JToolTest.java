package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.ios.file.SimpleFileIO;

import java.io.File;

public class JToolTest {

    public static void main(String[] args) {
        File jtool = new File("unidbg-ios/src/test/resources/example_binaries/jtool_osx");
        DarwinApp app = DarwinApp.builder(jtool)
                .addBackendFactory(new HypervisorFactory(true))
                .open();
        app.addIOResolver((emulator, pathname, oflags) -> "test_executable".equals(pathname) ?
                FileResult.success(new SimpleFileIO(oflags, jtool, pathname)) : null);

        long start = System.currentTimeMillis();
        int ret = app.run("-v", "-l", "--sig", "test_executable");
        System.err.println("jtool backend=" + app.getEmulator().getBackend() + ", ret=0x" + Integer.toHexString(ret) + ", offset=" + (System.currentTimeMillis() - start) + "ms");
        app.close();
    }

}
