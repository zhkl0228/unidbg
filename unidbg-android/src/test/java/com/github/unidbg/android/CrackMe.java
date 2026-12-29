package com.github.unidbg.android;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.HookStatus;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.hook.ReplaceCallback;
import com.github.unidbg.hook.xhook.IxHook;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.linux.android.XHookImpl;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import unicorn.ArmConst;

import java.io.File;

public class CrackMe {

    public static void main(String[] args) {
        CrackMe crackMe = new CrackMe();
        crackMe.crack();
        crackMe.app.close();
    }

    private final AndroidApp app;

    public CrackMe() {
        app = AndroidApp.builder(new File("unidbg-android/src/test/resources/example_binaries/crackme1"))
                .setSdk(19)
                .addBackendFactory(new DynarmicFactory(true))
                .open();
    }

    private void crack() {
        Module module = app.load();
        IxHook ixHook = XHookImpl.getInstance(app.getEmulator());
        ixHook.register(module.name, "strlen", new ReplaceCallback() {
            @Override
            public HookStatus onCall(Emulator<?> emulator, long originFunction) {
                String str = emulator.getContext().getPointerArg(0).getString(0);
                System.err.printf("strlen[\"%s\"] called from %s%n", str, UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_LR));
                return HookStatus.RET(emulator, originFunction);
            }
        });
        ixHook.register(module.name, "puts", new ReplaceCallback() {
            @Override
            public HookStatus onCall(Emulator<?> emulator, long originFunction) {
                String str = emulator.getContext().getPointerArg(0).getString(0);
                System.err.printf("puts[\"%s\"] called from %s%n", str, UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_LR));
                return HookStatus.RET(emulator, originFunction);
            }
        });
        ixHook.register(module.name, "memcpy", new ReplaceCallback() {
            @Override
            public HookStatus onCall(Emulator<?> emulator, long originFunction) {
                RegisterContext context = emulator.getContext();
                Pointer dest = context.getPointerArg(0);
                Pointer src = context.getPointerArg(1);
                int size = context.getIntArg(2);
                Inspector.inspect(src.getByteArray(0, size), "memcpy dest=" + dest + ", src=" + src + ", LR=" + UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_LR));
                return HookStatus.RET(emulator, originFunction);
            }
        });
        ixHook.refresh();

        long start = System.currentTimeMillis();
        String pwd = "password";
        System.err.println("exit code: " + app.run(pwd) + ", offset=" + (System.currentTimeMillis() - start) + "ms" + ", pwd=" + pwd);
    }

}
