package com.github.unidbg.linux.android;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.AppBuilder;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.unix.UnixSyscallHandler;

import java.io.File;

/**
 * What the emulators for the files of Android have in common.
 *
 * @param <B> the builder itself, which each method returns
 */
public abstract class AndroidAppBuilder<B extends AndroidAppBuilder<B>> extends AppBuilder<AndroidFileIO, B> {

    /**
     * The apps that come after those of the system get numbers like this one: it is u0_a100.
     */
    private static final int APP_UID = 10100;

    private Integer uid;

    protected AndroidAppBuilder(File file) {
        super(file);
    }

    /**
     * The user that the process is: by default an app for an APK, and root for another file. From 10000 on it is an app, see
     * {@link AndroidSyscallHandler#setUser}.
     */
    public B setUid(int uid) {
        this.uid = uid;
        return self();
    }

    /**
     * @param name  that the process and the root directory have, unless others were set: the package name of an app
     * @param isApp whether it is one that the system has installed
     */
    protected final AndroidEmulator createEmulator(String name, boolean isApp, boolean is64Bit, AndroidResolver resolver) {
        if (processName == null) {
            processName = name;
        }
        if (rootDir == null) {
            rootDir = AbstractEmulator.getRootDir(name);
        }
        AndroidEmulator emulator = is64Bit ? createEmulator64() : createEmulator32();
        emulator.getMemory().setLibraryResolver(resolver);
        if (uid == null) {
            uid = isApp ? APP_UID : 0;
        }
        ((AndroidSyscallHandler) emulator.getSyscallHandler()).setUser(emulator, uid);
        if (isApp) { // what the system does before the app starts
            emulator.getFileSystem().mkdir("/data/user/0/" + name, resolver.getSdk() < 28 ? 0751 : 0700);
        }
        return emulator;
    }

    private AndroidEmulator createEmulator64() {
        return new AndroidARM64Emulator(processName, rootDir, backendFactories) {
            @Override
            protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
                return syscallHandlerFactory == null ? super.createSyscallHandler(svcMemory) : syscallHandlerFactory.apply(svcMemory);
            }
        };
    }

    private AndroidEmulator createEmulator32() {
        return new AndroidARMEmulator(processName, rootDir, backendFactories) {
            @Override
            protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
                return syscallHandlerFactory == null ? super.createSyscallHandler(svcMemory) : syscallHandlerFactory.apply(svcMemory);
            }
        };
    }

}
