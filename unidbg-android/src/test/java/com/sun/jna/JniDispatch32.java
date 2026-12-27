package com.sun.jna;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.HookStatus;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.hook.HookContext;
import com.github.unidbg.hook.ReplaceCallback;
import com.github.unidbg.hook.hookzz.HookEntryInfo;
import com.github.unidbg.hook.hookzz.HookZz;
import com.github.unidbg.hook.hookzz.IHookZz;
import com.github.unidbg.hook.hookzz.InstrumentCallback;
import com.github.unidbg.hook.whale.IWhale;
import com.github.unidbg.hook.whale.Whale;
import com.github.unidbg.hook.xhook.IxHook;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.linux.android.XHookImpl;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.utils.Inspector;

import java.io.File;

public class JniDispatch32 {

    private static final String NATIVE = "com/sun/jna/Native";

    private final AndroidApp app;
    private final AndroidEmulator emulator;
    private final Module module;

    private JniDispatch32() {
        app = AndroidApp.builder(new File("unidbg-android/src/test/resources/example_binaries/armeabi-v7a/libjnidispatch.so"))
                .addBackendFactory(new DynarmicFactory(true))
                .open();
        app.setVerbose(true);
        emulator = app.getEmulator();
        module = app.load();

        byte[] value = new byte[0x10];
        int length = app.call("__system_property_get", "ro.build.version.sdk", value).intValue();
        System.out.println("sdk=" + new String(value, 0, length) + ", libc=" + emulator.getMemory().findModule("libc.so"));
    }

    private void destroy() {
        app.close();
        System.out.println("destroy");
    }

    public static void main(String[] args) {
        JniDispatch32 test = new JniDispatch32();

        test.test();

        test.destroy();
    }

    private void test() {
        IxHook xHook = XHookImpl.getInstance(emulator);
        xHook.register("libjnidispatch.so", "malloc", new ReplaceCallback() {
            @Override
            public HookStatus onCall(Emulator<?> emulator, HookContext context, long originFunction) {
                int size = context.getIntArg(0);
                context.push(size);
                System.out.println("malloc=" + size);
                return HookStatus.RET(emulator, originFunction);
            }
            @Override
            public void postCall(Emulator<?> emulator, HookContext context) {
                int size = context.pop();
                System.out.println("malloc=" + size + ", ret=" + context.getPointerArg(0));
            }
        }, true);
        xHook.refresh();

        IWhale whale = Whale.getInstance(emulator);
        Symbol free = emulator.getMemory().findModule("libc.so").findSymbolByName("free");
        whale.inlineHookFunction(free, new ReplaceCallback() {
            @Override
            public HookStatus onCall(Emulator<?> emulator, long originFunction) {
                System.out.println("WInlineHookFunction free=" + emulator.getContext().getPointerArg(0));
                return HookStatus.RET(emulator, originFunction);
            }
        });

        long start = System.currentTimeMillis();
        final int size = 0x20;
        long ret = app.callJni(NATIVE, "malloc(J)J", size);
        Pointer pointer = UnidbgPointer.pointer(emulator, ret);
        assert pointer != null;
        pointer.setString(0, getClass().getName());
        Inspector.inspect(pointer.getByteArray(0, size), "malloc ret=" + ret + ", offset=" + (System.currentTimeMillis() - start) + "ms");

        IHookZz hookZz = HookZz.getInstance(emulator);
        Symbol newJavaString = module.findSymbolByName("newJavaString");
        hookZz.instrument(newJavaString, new InstrumentCallback<RegisterContext>() {
            @Override
            public void dbiCall(Emulator<?> emulator, RegisterContext ctx, HookEntryInfo info) {
                Pointer value = ctx.getPointerArg(1);
                Pointer encoding = ctx.getPointerArg(2);
                System.out.println("newJavaString value=" + value.getString(0) + ", encoding=" + encoding.getString(0));
            }
        });

        String version = app.callJni(NATIVE, "getNativeVersion()Ljava/lang/String;");
        System.out.println("getNativeVersion version=" + version + ", offset=" + (System.currentTimeMillis() - start) + "ms");

        String checksum = app.callJni(NATIVE, "getAPIChecksum()Ljava/lang/String;");
        System.out.println("getAPIChecksum checksum=" + checksum + ", offset=" + (System.currentTimeMillis() - start) + "ms");

        int pointerSize = app.callJni(NATIVE, "sizeof(I)I", 0);
        System.out.println("sizeof POINTER_SIZE=" + pointerSize + ", offset=" + (System.currentTimeMillis() - start) + "ms");
    }

}
