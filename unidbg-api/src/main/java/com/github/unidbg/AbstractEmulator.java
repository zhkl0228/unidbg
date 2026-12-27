package com.github.unidbg;

import capstone.api.Instruction;
import com.github.unidbg.arm.ARMSvcMemory;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.GuestFaultException;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.WriteHook;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.debugger.Debugger;
import com.github.unidbg.debugger.DebuggerType;
import com.github.unidbg.debugger.gdb.GdbStub;
import com.github.unidbg.debugger.gdb.LldbServer;
import com.github.unidbg.debugger.ida.AndroidServer;
import com.github.unidbg.file.FileSystem;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.ktr.KtrTracer;
import com.github.unidbg.listener.TraceCodeListener;
import com.github.unidbg.listener.TraceReadListener;
import com.github.unidbg.listener.TraceSystemMemoryWriteListener;
import com.github.unidbg.listener.TraceWriteListener;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.MemoryWriteListener;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.Dlfcn;
import com.github.unidbg.thread.*;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.github.unidbg.utils.Inspector;
import com.github.unidbg.utils.LeftoverLibraries;
import com.sun.jna.Pointer;
import org.apache.commons.io.FileUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.io.*;
import java.lang.management.ManagementFactory;
import java.text.DateFormat;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.Map;
import java.util.Stack;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

/**
 * abstract emulator
 * Created by zhkl0228 on 2017/5/2.
 */

public abstract class AbstractEmulator<T extends NewFileIO> implements Emulator<T>, MemoryWriteListener {

    private static final Logger log = LoggerFactory.getLogger(AbstractEmulator.class);

    static {
        LeftoverLibraries.delete();
    }

    public static final long DEFAULT_TIMEOUT = 0;

    protected final Backend backend;

    private static final int INIT_PID = 1; // of init or launchd, which the guest is not

    private final int pid;

    protected long timeout = DEFAULT_TIMEOUT;

    private final RegisterContext registerContext;

    private final FileSystem<T> fileSystem;
    protected final SvcMemory svcMemory;

    private final Family family;

    protected final DateFormat dateFormat = new SimpleDateFormat("[HH:mm:ss SSS]");

    public AbstractEmulator(boolean is64Bit, String processName, long svcBase, int svcSize, File rootDir, Family family, Collection<BackendFactory> backendFactories) {
        super();
        this.family = family;

        if (rootDir == null) {
            rootDir = new File(getTargetDir(), FileSystem.DEFAULT_ROOT_FS);
        }
        if (rootDir.isFile()) {
            throw new IllegalArgumentException("rootDir must be directory: " + rootDir);
        }
        if (!rootDir.exists() && !rootDir.mkdirs()) {
            throw new IllegalStateException("mkdirs failed: " + rootDir);
        }
        this.fileSystem = createFileSystem(rootDir);
        this.backend = BackendFactory.createBackend(this, is64Bit, backendFactories);
        this.processName = processName == null ? "unidbg" : processName;
        this.registerContext = createRegisterContext(backend);

        String name = ManagementFactory.getRuntimeMXBean().getName();
        int pid = Integer.parseInt(name.split("@")[0]) & 0x7fff;
        this.pid = pid > INIT_PID ? pid : pid + 1000; // Java itself often is the first process of a container

        this.svcMemory = new ARMSvcMemory(svcBase, svcSize, this);
        this.threadDispatcher = createThreadDispatcher();

        this.backend.onInitialize();
    }

    private static File getTargetDir() {
        File targetDir = new File("target");
        return targetDir.exists() ? targetDir : FileUtils.getTempDirectory();
    }

    /**
     * A root directory of its own for the app of that name, next to the default one.
     */
    public static File getRootDir(String name) {
        return new File(getTargetDir(), "rootfs/" + name);
    }

    protected ThreadDispatcher createThreadDispatcher() {
        return new UniThreadDispatcher(this);
    }

    @Override
    public Family getFamily() {
        return family;
    }

    public final SvcMemory getSvcMemory() {
        return svcMemory;
    }

    @Override
    public final FileSystem<T> getFileSystem() {
        return fileSystem;
    }

    protected abstract FileSystem<T> createFileSystem(File rootDir);

    @Override
    public boolean is64Bit() {
        return getPointerSize() == 8;
    }

    @Override
    public boolean is32Bit() {
        return getPointerSize() == 4;
    }

    protected abstract RegisterContext createRegisterContext(Backend backend);

    @SuppressWarnings("unchecked")
    @Override
    public <V extends RegisterContext> V getContext() {
        return (V) registerContext;
    }

    protected  abstract Memory createMemory(UnixSyscallHandler<T> syscallHandler, String[] envs);

    protected abstract Dlfcn createDyld(SvcMemory svcMemory);

    protected abstract UnixSyscallHandler<T> createSyscallHandler(SvcMemory svcMemory);

    protected abstract byte[] assemble(Iterable<String> assembly);

    private Debugger debugger;

    @Override
    public Debugger attach() {
        return attach(DebuggerType.CONSOLE);
    }

    @Override
    public Debugger attach(DebuggerType type) {
        if (debugger != null) {
            return debugger;
        }

        switch (type) {
            case GDB_SERVER:
                debugger = new GdbStub(this);
                break;
            case LLDB_SERVER:
                debugger = new LldbServer(this);
                break;
            case ANDROID_SERVER_V9_5:
                debugger = new AndroidServer(this, AndroidServer.IDA_PROTOCOL_VERSION_V9_5);
                break;
            case ANDROID_SERVER_V9_1:
                debugger = new AndroidServer(this, AndroidServer.IDA_PROTOCOL_VERSION_V9_1);
                break;
            case CONSOLE:
            default:
                debugger = createConsoleDebugger();
                break;
        }
        if (debugger == null) {
            throw new UnsupportedOperationException();
        }

        this.backend.debugger_add(debugger, 1, 0, this);
        this.timeout = 0;
        return debugger;
    }

    protected abstract Debugger createConsoleDebugger();

    @Override
    public int getPid() {
        return pid;
    }

    @Override
    public final TraceHook traceRead(long begin, long end) {
        return traceRead(begin, end, null);
    }

    @Override
    public TraceHook traceRead(long begin, long end, TraceReadListener listener) {
        TraceMemoryHook hook;
        if (listener == null) {
            hook = new TraceMemoryHook.Replayable(true);
        } else { // A listener may do what a replayed access cannot
            hook = new TraceMemoryHook(true);
            hook.traceReadListener = listener;
        }
        backend.hook_add_new((ReadHook) hook, begin, end, this);
        return hook;
    }

    @Override
    public final TraceHook traceWrite(long begin, long end) {
        return traceWrite(begin, end, null);
    }

    private long traceSystemMemoryWriteBegin;
    private long traceSystemMemoryWriteEnd;
    private boolean traceSystemMemoryWrite;
    private TraceSystemMemoryWriteListener traceSystemMemoryWriteListener;
    private final boolean customSystemWriteObserver = hasCustomSystemWriteObserver();

    private boolean hasCustomSystemWriteObserver() {
        try {
            return getClass().getMethod("onSystemWrite", long.class, byte[].class).getDeclaringClass() != AbstractEmulator.class;
        } catch (ReflectiveOperationException | SecurityException e) {
            return true; // Conservatively preserve callbacks when detection is restricted.
        }
    }

    @Override
    public void onSystemWriteValue(long addr, long value, int size) {
        if (traceSystemMemoryWrite || customSystemWriteObserver) {
            MemoryWriteListener.super.onSystemWriteValue(addr, value, size);
        }
    }

    @Override
    public void setTraceSystemMemoryWrite(long begin, long end, TraceSystemMemoryWriteListener listener) {
        traceSystemMemoryWrite = true;
        traceSystemMemoryWriteBegin = begin;
        traceSystemMemoryWriteEnd = end;
        traceSystemMemoryWriteListener = listener;
    }

    @Override
    public void onSystemWrite(long addr, byte[] data) {
        if (!traceSystemMemoryWrite) {
            return;
        }
        long max = Math.max(addr, traceSystemMemoryWriteBegin);
        long min = Math.min(addr + data.length, traceSystemMemoryWriteEnd);
        if (max < min) {
            byte[] buf = new byte[(int) (min - max)];
            System.arraycopy(data, (int) (max - addr), buf, 0, buf.length);
            if (traceSystemMemoryWriteListener != null) {
                traceSystemMemoryWriteListener.onWrite(this, addr, buf);
            } else {
                StringWriter writer = new StringWriter();
                writer.write("### System Memory WRITE at 0x" + Long.toHexString(max) + "\n");
                new Exception().printStackTrace(new PrintWriter(writer));
                Inspector.inspect(buf, writer.toString());
            }
        }
    }

    @Override
    public TraceHook traceWrite(long begin, long end, TraceWriteListener listener) {
        TraceMemoryHook hook;
        if (listener == null) {
            hook = new TraceMemoryHook.Replayable(false);
        } else { // A listener may do what a replayed access cannot
            hook = new TraceMemoryHook(false);
            hook.traceWriteListener = listener;
        }
        backend.hook_add_new((WriteHook) hook, begin, end, this);
        return hook;
    }

    @Override
    public final TraceHook traceRead() {
        return traceRead(1, 0);
    }

    @Override
    public final TraceHook traceWrite() {
        return traceWrite(1, 0);
    }

    @Override
    public final TraceHook traceCode() {
        return traceCode(1, 0);
    }

    @Override
    public final TraceHook traceCode(long begin, long end) {
        return traceCode(begin, end, null);
    }

    @Override
    public TraceHook traceCode(long begin, long end, TraceCodeListener listener) {
        AssemblyCodeDumper hook = new AssemblyCodeDumper(this, begin, end, listener);
        backend.hook_add_new(hook, begin, end, this);
        return hook;
    }

    @Override
    public TraceHook traceKtr(Module module, File ktrFile) {
        return KtrTracer.trace(this, module, ktrFile);
    }

    @Override
    public void setTimeout(long timeout) {
        this.timeout = timeout;
    }

    /**
     * Any thread may ask.
     *
     * @return whether the debugger waits for its user
     */
    public final boolean isDebugging() {
        Debugger debugger = this.debugger;
        return debugger != null && debugger.isDebugging();
    }

    private boolean running;

    @Override
    public boolean isRunning() {
        return running;
    }

    private final ThreadDispatcher threadDispatcher;

    @Override
    public ThreadDispatcher getThreadDispatcher() {
        return threadDispatcher;
    }

    @Override
    public boolean emulateSignal(int sig) {
        MainTask main = getSyscallHandler().createSignalHandlerTask(this, sig);
        if (main == null) {
            return false;
        } else {
            callGuest(() -> runKeepingStackPoint(main));
            return true;
        }
    }

    private final Map<Long, Instruction[]> disassembleCache = new HashMap<>();

    /**
     * @return the instructions at an address, disassembled again only when the code is not that of the last time.
     */
    protected final Instruction[] disassembleCached(long address, int size, boolean thumb) {
        byte[] code = backend.mem_read(address, size);
        Instruction[] insns = disassembleCache.get(address);
        if (insns == null || !Arrays.equals(code, getCode(insns))) {
            insns = disassemble(address, code, thumb, 0);
            disassembleCache.put(address, insns);
        }
        return insns;
    }

    private static byte[] getCode(Instruction[] insns) {
        ByteArrayOutputStream code = new ByteArrayOutputStream();
        for (Instruction insn : insns) {
            byte[] bytes = insn.getBytes();
            code.write(bytes, 0, bytes.length);
        }
        return code.toByteArray();
    }

    /**
     * @return what an address stands for that nothing is mapped at, to name it when an access fails, or null.
     */
    protected String describeUnmapped(long address) {
        return null;
    }

    /**
     * What a function may keep below its stack pointer: 128 bytes on iOS, nothing on Android.
     */
    private static final int RED_ZONE = 128;

    /**
     * The thread whose call into the guest has not returned yet.
     */
    private final AtomicReference<Thread> caller = new AtomicReference<>();

    private RuntimeException failure;

    @Override
    public final RuntimeException getFailure() {
        return failure;
    }

    @Override
    public final <V> V callGuest(Supplier<V> call) {
        Thread thread = Thread.currentThread();
        if (caller.compareAndSet(null, thread)) {
            failure = null;
            try {
                return call.get();
            } finally {
                caller.set(null);
            }
        }
        Thread caller = this.caller.get();
        if (caller != thread) {
            throw new IllegalStateException(thread + " calls the emulator while " + caller + " does. An emulator takes one call at a time: synchronize the calls, or give each thread an emulator, as with WorkerPoolFactory");
        }
        if (!running || !backend.isReentrant()) { // emulate names the reason when the backend cannot
            return call.get();
        }

        Memory memory = getMemory();
        long spBackup = memory.getStackPoint();
        long sp = getContext().getStackPointer().peer;
        threadDispatcher.endRun();
        Runnable resume = backend.suspendRun();
        running = false;
        try {
            memory.setStackPoint((sp - RED_ZONE) & -16L);
            return threadDispatcher.callGuest(call);
        } finally {
            memory.setStackPoint(spBackup);
            resume.run(); // after the stack point, which is the register too
            running = true;
            threadDispatcher.beginRun();
        }
    }

    protected final Number runMainForResult(MainTask task) {
        return callGuest(() -> {
            notifyMcpExecutionStarted(task.getAddress());
            return runKeepingStackPoint(task);
        });
    }

    private Number runKeepingStackPoint(MainTask task) {
        Memory memory = getMemory();
        long spBackup = memory.getStackPoint();
        try {
            return threadDispatcher.runMainForResult(task);
        } finally {
            memory.setStackPoint(spBackup);
        }
    }

    private void notifyMcpExecutionStarted(long address) {
        if (debugger instanceof com.github.unidbg.arm.AbstractARMDebugger) {
            ((com.github.unidbg.arm.AbstractARMDebugger) debugger).notifyExecutionStarted(address);
        }
    }

    /**
     * @return null when the code is not at its end: it waits, or others have their turn
     */
    public final Number emulate(long begin, long until) throws PopContextException {
        if (running) {
            backend.emu_stop();
            throw new UnsupportedOperationException("The guest called Java, which cannot call the guest again on this backend: " + backend.getClass().getSimpleName());
        }
        if (is32Bit()) {
            begin &= 0xffffffffL;
        }

        final Pointer pointer = UnidbgPointer.pointer(this, begin);
        long start = 0;
        Thread exitHook = null;
        try {
            if (log.isDebugEnabled()) {
                log.debug("emulate {} started sp={}", pointer, getStackPointer());
            }
            start = System.currentTimeMillis();
            running = true;
            if (log.isDebugEnabled()) {
                exitHook = new Thread(() -> {
                    backend.emu_stop();
                    Debugger debugger = attach();
                    if (!debugger.isDebugging()) {
                        debugger.debug("Shutdown hook triggered");
                    }
                });
                Runtime.getRuntime().addShutdownHook(exitHook);
            }
            threadDispatcher.beginRun();
            try {
                backend.emu_start(begin, until, 0, 0);
            } finally {
                threadDispatcher.endRun();
            }
            if (backend.isInterrupted()) {
                return null;
            }
            if (is64Bit()) {
                return backend.reg_read(Arm64Const.UC_ARM64_REG_X0);
            } else {
                Number r0 = backend.reg_read(ArmConst.UC_ARM_REG_R0);
                Number r1 = backend.reg_read(ArmConst.UC_ARM_REG_R1);
                return (r0.intValue() & 0xffffffffL) | ((r1.intValue() & 0xffffffffL) << 32);
            }
        } catch (ThreadContextSwitchException e) {
            e.syncReturnValue(this);
            if (log.isTraceEnabled()) {
                e.printStackTrace(System.out);
            }
            return null;
        } catch (PopContextException e) {
            throw e;
        } catch (GuestFaultException e) {
            return getSyscallHandler().raiseFault(this, e) ? null : handleEmuException(e, pointer, start);
        } catch (RuntimeException e) {
            return handleEmuException(e, pointer, start);
        } finally {
            if (exitHook != null) {
                Runtime.getRuntime().removeShutdownHook(exitHook);
            }
            running = false;

            log.debug("emulate {} finished sp={}, offset={}ms", pointer, getStackPointer(), System.currentTimeMillis() - start);
        }
    }

    /**
     * Ends the code that runs as an exception does that comes out of {@link #emulate(long, long)}.
     *
     * @return the result of the call
     */
    public final Number fail(RuntimeException e) {
        return handleEmuException(e, getContext().getPCPointer(), System.currentTimeMillis());
    }

    private Number handleEmuException(RuntimeException e, Pointer pointer, long start) {
        if (failure == null) {
            failure = e;
        }
        if (debugger instanceof com.github.unidbg.arm.AbstractARMDebugger) {
            ((com.github.unidbg.arm.AbstractARMDebugger) debugger).notifyEmulateFailed(e);
        }
        boolean enterDebug = log.isDebugEnabled();
        if (enterDebug || !log.isWarnEnabled()) {
            e.printStackTrace(System.out);
            attach().debug("Emulation exception: " + (e.getMessage() != null ? e.getMessage() : e.getClass().getName()));
        } else {
            String msg = e.getMessage();
            if (msg == null) {
                msg = e.getClass().getName();
            }
            RunnableTask runningTask = threadDispatcher.getRunningTask();
            log.warn("emulate {} exception sp={}, msg={}, offset={}ms{}", pointer, getStackPointer(), msg, System.currentTimeMillis() - start,
                    runningTask == null ? "" : (" @ " + runningTask));
        }
        return EndedCall.failed(e);
    }

    public abstract Pointer getStackPointer();

    private boolean closed;

    @Override
    public synchronized final void close() throws IOException {
        if (closed) {
            throw new IOException("Already closed.");
        }

        try {
            if (debugger != null) {
                debugger.close();
                debugger = null;
            }

            closeInternal();
            disassembleCache.clear();

            backend.destroy();
        } finally {
            closed = true;
        }
    }

    protected abstract void closeInternal();

    @Override
    public Backend getBackend() {
        return backend;
    }

    private final String processName;

    @Override
    public String getProcessName() {
        return processName == null ? "unidbg" : processName;
    }

    private final Map<String, Object> context = new HashMap<>();

    @Override
    public void set(String key, Object value) {
        context.put(key, value);
    }

    @SuppressWarnings("unchecked")
    @Override
    public <V> V get(String key) {
        return (V) context.get(key);
    }

    protected abstract boolean isPaddingArgument();

    protected void dumpClass(String className) {
        throw new UnsupportedOperationException("dumpClass className=" + className);
    }

    protected void searchClass(String keywords) {
        throw new UnsupportedOperationException("searchClass keywords=" + keywords);
    }

    protected void dumpGPBProtobufMsg(String className) {
        throw new UnsupportedOperationException("dumpGPBProtobufMsg className=" + className);
    }

    @Override
    public final void serialize(DataOutput out) throws IOException {
        out.writeUTF(getClass().getName());
        getMemory().serialize(out);
        getSvcMemory().serialize(out);
        getSyscallHandler().serialize(out);
        getDlfcn().serialize(out);
    }

    private static class Context {
        private final long ctx;
        private final int off;
        Context(long ctx, int off) {
            this.ctx = ctx;
            this.off = off;
        }
        void restoreAndFree(Backend backend) {
            backend.context_restore(ctx);
            backend.context_free(ctx);
        }
    }

    private final Stack<Context> contextStack = new Stack<>();

    @Override
    public void pushContext(int off) {
        long context = backend.context_alloc();
        backend.context_save(context);
        contextStack.push(new Context(context, off));
    }

    @Override
    public int popContext() {
        Context ctx = contextStack.pop();
        ctx.restoreAndFree(backend);
        return ctx.off;
    }

}
