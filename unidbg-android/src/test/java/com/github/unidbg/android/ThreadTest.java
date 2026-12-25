package com.github.unidbg.android;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.AbstractJni;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.memory.Memory;

import java.io.File;
import java.io.IOException;
import java.util.concurrent.TimeUnit;

public class ThreadTest extends AbstractJni {

    private final AndroidEmulator emulator;

    private ThreadTest() {
        emulator = AndroidEmulatorBuilder.for32Bit()
                .addBackendFactory(new Unicorn2Factory(false))
                .setProcessName("test").build();
        emulator.getThreadDispatcher().setTimeSlice(1, TimeUnit.MILLISECONDS); // for the threads to take many turns
        final Memory memory = emulator.getMemory();
        memory.setLibraryResolver(new AndroidResolver(23));

        VM vm = emulator.createDalvikVM();
        vm.setJni(this);
        vm.setVerbose(true);

        emulator.getSyscallHandler().setVerbose(true);
        emulator.getSyscallHandler().setEnableThreadDispatcher(true);

        DalvikModule dm = vm.loadLibrary(new File("unidbg-android/src/test/resources/example_binaries/armeabi-v7a/libthread-lib.so"), false);

        dm.callJNI_OnLoad(emulator);
        DvmClass cMainActivity = vm.resolveClass("com/mpt/jnithread/MainActivity");
        DvmObject<?> ret = cMainActivity.callStaticJniMethodObject(emulator, "stringFromJNI()Ljava/lang/String;");
        System.err.println("ret=" + ret);
    }

    private void destroy() throws IOException {
        emulator.close();
        System.out.println("destroy");
    }

    public static void main(String[] args) throws Exception {
        ThreadTest test = new ThreadTest();
        test.destroy();
    }

}
