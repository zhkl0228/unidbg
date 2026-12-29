package com.github.unidbg.ios;

import com.github.unidbg.Family;
import com.github.unidbg.arm.AbstractARM64Emulator;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.FileSystem;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.DarwinFileSystem;
import com.github.unidbg.ios.classdump.ClassDumper;
import com.github.unidbg.ios.gpb.GPBDescriptor;
import com.github.unidbg.ios.objc.ObjC;
import com.github.unidbg.ios.struct.objc.ObjcObject;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.spi.Dlfcn;
import com.github.unidbg.spi.LibraryFile;
import com.github.unidbg.unix.UnixSyscallHandler;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URL;
import java.util.Arrays;
import java.util.Collection;

public class DarwinARM64Emulator extends AbstractARM64Emulator<DarwinFileIO> {

    /** Tells the constructor, which makes the memory, of the directory. The guest does not get it. */
    static final String FIRMWARE_ENV = "unidbg_firmware=";

    protected DarwinARM64Emulator(String processName, File rootDir, Collection<BackendFactory> backendFactories, String... envs) {
        super(processName, rootDir, Family.iOS, backendFactories, envs);
    }

    @Override
    protected FileSystem<DarwinFileIO> createFileSystem(File rootDir) {
        return new DarwinFileSystem(this, rootDir);
    }

    @Override
    protected void setupTraps() {
        super.setupTraps();

        ((MachOLoader) memory).mapCommPage();
    }

    @Override
    protected Memory createMemory(UnixSyscallHandler<DarwinFileIO> syscallHandler, String[] envs) {
        for (String env : envs) {
            if (env.startsWith(FIRMWARE_ENV)) {
                String[] others = Arrays.stream(envs).filter(e -> !e.equals(env)).toArray(String[]::new);
                try {
                    return new SharedCacheLoader(this, syscallHandler, others, new File(env.substring(FIRMWARE_ENV.length())));
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            }
        }
        return new MachOLoader(this, syscallHandler, envs);
    }

    @Override
    protected Dlfcn createDyld(SvcMemory svcMemory) {
        return memory instanceof SharedCacheLoader ? ((SharedCacheLoader) memory).createDyld(svcMemory) : new Dyld64((MachOLoader) memory, svcMemory);
    }

    @Override
    protected UnixSyscallHandler<DarwinFileIO> createSyscallHandler(SvcMemory svcMemory) {
        return new ARM64SyscallHandler(svcMemory);
    }

    @Override
    public LibraryFile createURLibraryFile(URL url, String libName) {
        return new URLibraryFile(url, "/vendor/lib/" + libName, null);
    }

    @Override
    public int getPageSize() {
        return 0x4000;
    }

    @Override
    protected void closeInternal() {
        super.closeInternal();
        ((MachOLoader) memory).close();
    }

    @Override
    protected boolean isPaddingArgument() {
        return false;
    }

    @Override
    protected void dumpClass(String className) {
        System.out.println("dumpClass\n" + dumpObjcClass(className));
    }

    @Override
    public String getObjcClassName(long address) {
        return ObjcObject.getClassName(this, address);
    }

    @Override
    public String dumpObjcClass(String className) {
        return ClassDumper.getInstance(this).dumpClass(className);
    }

    @Override
    protected void searchClass(String keywords) {
        ClassDumper.getInstance(this).searchClass(keywords);
    }

    @Override
    protected void dumpGPBProtobufMsg(String className) {
        System.out.println(GPBDescriptor.toProtobufDef(this, ObjC.getInstance(this), className));
    }

    @Override
    public String dumpGPBProtobufDef(String className) {
        return GPBDescriptor.toProtobufDef(this, ObjC.getInstance(this), className);
    }
}
