package com.github.unidbg;

import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.unix.UnixSyscallHandler;

import java.io.DataInputStream;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

/**
 * How a file is opened that is to be run. What is not set is found out from the file, or has a default.
 *
 * @param <T> the files of the platform
 * @param <B> the builder itself, which each method returns
 */
public abstract class AppBuilder<T extends NewFileIO, B extends AppBuilder<T, B>> {

    protected final File file;
    protected File rootDir;
    protected String processName;
    protected final List<BackendFactory> backendFactories = new ArrayList<>();
    protected Function<SvcMemory, ? extends UnixSyscallHandler<T>> syscallHandlerFactory;

    protected AppBuilder(File file) {
        this.file = file;
    }

    @SuppressWarnings("unchecked")
    protected final B self() {
        return (B) this;
    }

    /**
     * The directory with the file system of the guest, by default one of its own for each app.
     */
    public B setRootDir(File rootDir) {
        this.rootDir = rootDir;
        return self();
    }

    public B setProcessName(String processName) {
        this.processName = processName;
        return self();
    }

    /**
     * The backend to run on, the first of several that this host has. By default it is Unicorn2.
     */
    public B addBackendFactory(BackendFactory backendFactory) {
        backendFactories.add(backendFactory);
        return self();
    }

    /**
     * For system calls that a subclass of the one of unidbg answers: <code>setSyscallHandler(FooSyscallHandler::new)</code>
     */
    public B setSyscallHandler(Function<SvcMemory, ? extends UnixSyscallHandler<T>> factory) {
        this.syscallHandlerFactory = factory;
        return self();
    }

    /**
     * The first bytes of the file, which tell its format.
     */
    protected final ByteBuffer readHeader(int size) {
        byte[] header = new byte[size];
        try (DataInputStream in = new DataInputStream(Files.newInputStream(file.toPath()))) {
            in.readFully(header);
        } catch (IOException e) {
            throw new IllegalStateException("read " + file, e);
        }
        return ByteBuffer.wrap(header);
    }

}
