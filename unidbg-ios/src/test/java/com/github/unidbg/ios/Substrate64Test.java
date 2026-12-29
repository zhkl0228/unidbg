package com.github.unidbg.ios;

import com.github.unidbg.CallResult;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.hook.HookLoader;
import com.github.unidbg.hook.MsgSendCallback;
import com.github.unidbg.ios.ipa.SymbolResolver;
import com.github.unidbg.ios.struct.kernel.ThreadBasicInfo;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.apache.commons.codec.DecoderException;
import org.apache.commons.codec.binary.Hex;
import org.apache.commons.io.FileUtils;

import java.io.File;
import java.io.IOException;

public class Substrate64Test implements MsgSendCallback {

    private final DarwinApp app;
    private final Emulator<DarwinFileIO> emulator;

    private Substrate64Test() throws IOException {
        app = DarwinApp.builder(new File("unidbg-ios/src/test/resources/example_binaries/libsubstrate.dylib"))
                .addBackendFactory(new DynarmicFactory(true))
                .addBackendFactory(new HypervisorFactory(true))
                .addBackendFactory(new Unicorn2Factory(true))
                .open();
        emulator = app.getEmulator();
        FileUtils.forceMkdir(new File(emulator.getFileSystem().getRootDir(), "var/mobile/Documents/WechatPrivate"));
        emulator.getMemory().addHookListener(new SymbolResolver(emulator));
    }

    private void testMS() {
        String path = app.load().getPath();

        long start = System.currentTimeMillis();
        CallResult image = app.call("MSGetImageByName", path);
        System.err.println("_MSGetImageByName ret=" + image + ", offset=" + (System.currentTimeMillis() - start) + "ms");

        start = System.currentTimeMillis();
        // emulator.traceCode();
        CallResult symbol = app.call("MSFindSymbol", image, "_MSGetImageByName");
        System.err.println("_MSFindSymbol ret=" + symbol + ", offset=" + (System.currentTimeMillis() - start) + "ms");

        HookLoader.load(emulator).hookObjcMsgSend(this);

        start = System.currentTimeMillis();

        try {
            byte[] thread_basic_info = Hex.decodeHex("000000008ab502000000000000000000570100000100000001000000000000000000000000000000".toCharArray());
            ThreadBasicInfo basicInfo = new ThreadBasicInfo(thread_basic_info);
            basicInfo.unpack();
            Inspector.inspect(thread_basic_info, basicInfo.toString());
        } catch (DecoderException e) {
            throw new IllegalStateException(e);
        }

        ((MachOLoader) emulator.getMemory()).getExecutableModule().callEntry(emulator);
        System.err.println("callExecutableEntry offset=" + (System.currentTimeMillis() - start) + "ms");
    }

    public static void main(String[] args) throws IOException {
        Substrate64Test test = new Substrate64Test();
        test.testMS();
        test.app.close();
    }

    @Override
    public boolean onMsgSend(Emulator<?> emulator, boolean systemClass, String className, String cmd, Pointer lr) {
//        System.out.printf("onMsgSend [%s %s] from %s\n", className, cmd, lr);
        return false;
    }
}
