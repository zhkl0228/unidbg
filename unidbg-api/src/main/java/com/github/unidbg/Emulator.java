package com.github.unidbg;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.debugger.Debugger;
import com.github.unidbg.debugger.DebuggerType;
import com.github.unidbg.file.FileSystem;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.listener.TraceCodeListener;
import com.github.unidbg.listener.TraceReadListener;
import com.github.unidbg.listener.TraceSystemMemoryWriteListener;
import com.github.unidbg.listener.TraceWriteListener;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryTracker;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.serialize.Serializable;
import com.github.unidbg.spi.ArmDisassembler;
import com.github.unidbg.spi.Dlfcn;
import com.github.unidbg.spi.LibraryFile;
import com.github.unidbg.spi.SyscallHandler;
import com.github.unidbg.thread.ThreadDispatcher;
import com.github.unidbg.unwind.Unwinder;

import java.io.Closeable;
import java.io.File;
import java.net.URL;
import java.util.function.Supplier;

/**
 * cpu emulator
 * Created by zhkl0228 on 2017/5/2.
 */

public interface Emulator<T extends NewFileIO> extends Closeable, ArmDisassembler, Serializable {

    int getPointerSize();

    boolean is64Bit();
    boolean is32Bit();

    /**
     * The size of a page as on a device: memory is mapped, protected and unmapped by whole pages of it on every backend. 4 KB,
     * and 16 KB for 64-bit iOS.
     */
    int getPageSize();

    /**
     * trace memory read
     * <p>
     * On unicorn2, started inside a hook or breakpoint callback, it misses the reads of the rest of the running
     * basic block; start it before calling the function to record every read. On hypervisor each range takes one
     * of the few hardware watchpoints and must lie in one aligned block of at most 2 GB, so {@link #traceRead()}
     * is not supported there. Without a listener, while every read / write hook only looks, the guest records the
     * reads and the trace prints them a batch at a time; a listener may do what a recorded read cannot, so with one
     * each read takes two VM exits.
     * dynarmic and kvm have no memory hooks.
     */
    TraceHook traceRead();
    TraceHook traceRead(long begin, long end);
    TraceHook traceRead(long begin, long end, TraceReadListener listener);

    /**
     * trace memory write
     * <p>
     * On hypervisor each range takes one of the few hardware watchpoints and must lie in one aligned block of at
     * most 2 GB, so {@link #traceWrite()} is not supported there. Without a listener, while every read / write hook
     * only looks, the guest records the writes and the trace prints them a batch at a time; a listener may do what a
     * recorded write cannot, so with one each write takes two VM exits. dynarmic and kvm have no memory hooks.
     */
    TraceHook traceWrite();
    TraceHook traceWrite(long begin, long end);
    TraceHook traceWrite(long begin, long end, TraceWriteListener listener);

    void setTraceSystemMemoryWrite(long begin, long end, TraceSystemMemoryWriteListener listener);

    /**
     * trace instruction
     * note: low performance
     * <p>
     * What it misses depends on the backend:
     * <ul>
     * <li>unicorn2, the default: started inside a hook or breakpoint callback, it misses the rest of the running
     * basic block; start it before calling the function to record every instruction.</li>
     * <li>hypervisor: it single-steps the traced range, a VM exit per instruction that costs some 13 times a
     * unicorn2 hook, and takes one instruction trace or code hook at a time. A
     * {@link com.github.unidbg.arm.backend.ReplayableCodeHook}, like the one {@link #traceKtr(Module, File)} adds,
     * takes no VM exit per instruction: the guest records the steps and the hook is called afterwards.
     * While code outside the range runs, a callback into the first or last page of the range is missed when
     * the range covers that page only partly.</li>
     * <li>dynarmic: it steps the traced range an instruction at a time, the code outside at full speed, and misses
     * nothing. A {@link com.github.unidbg.arm.backend.ReplayableCodeHook} on ARM64 is called afterwards, for a batch
     * of steps the native code recorded, which spares a call into Java per instruction.</li>
     * <li>kvm has no instruction hooks.</li>
     * </ul>
     */
    TraceHook traceCode();
    TraceHook traceCode(long begin, long end);
    TraceHook traceCode(long begin, long end, TraceCodeListener listener);

    /**
     * Record the instructions executed in the module's executable segments to a KernelTrace .ktr file,
     * which Cortex opens; see {@link com.github.unidbg.ktr.KtrTracer}. ARM64 only.
     * {@link TraceHook#stopTrace()} writes the trailer and closes the file.
     * It misses what {@link #traceCode()} misses on each backend.
     */
    TraceHook traceKtr(Module module, File ktrFile);

    Number eFunc(long begin, Number... arguments);

    Number eEntry(long begin, long sp);

    /**
     * emulate signal handler
     * @param sig signal number
     * @return <code>true</code> means called handler function.
     */
    boolean emulateSignal(int sig);

    /**
     * @return whether guest code is running.
     */
    boolean isRunning();

    /**
     * Run Java code that calls the guest, also when the guest called that Java code: the function that called keeps its
     * registers and its stack, and goes on when the Java code returns.
     */
    <V> V callGuest(Supplier<V> call);

    /**
     * Why the last call into the guest failed, which a call only tells by returning -1 or null: the first exception of the
     * guest code that ran, that of another thread of the guest included.
     *
     * @return null when nothing failed
     */
    RuntimeException getFailure();

    /**
     * show all registers
     */
    void showRegs();

    /**
     * show registers
     */
    void showRegs(int... regs);

    Module loadLibrary(File libraryFile);
    Module loadLibrary(File libraryFile, boolean forceCallInit);

    Memory getMemory();

    Backend getBackend();

    int getPid();

    String getProcessName();

    Debugger attach();

    Debugger attach(DebuggerType type);

    FileSystem<T> getFileSystem();

    SvcMemory getSvcMemory();

    SyscallHandler<T> getSyscallHandler();

    Family getFamily();
    LibraryFile createURLibraryFile(URL url, String libName);

    Dlfcn getDlfcn();

    /**
     * @param timeout  Duration to emulate the code (in microseconds). When this value is 0, we will emulate the code in infinite time, until the code is finished.
     */
    void setTimeout(long timeout);

    <V extends RegisterContext> V getContext();

    Unwinder getUnwinder();

    /**
     * Start tracking memory allocations (mmap/munmap/brk) for leak detection.
     * Use with try-with-resources: close() restores previous listener and prints the leak report.
     */
    default MemoryTracker traceMemoryLeaks() {
        return new MemoryTracker(this);
    }

    void pushContext(int off);
    int popContext();

    ThreadDispatcher getThreadDispatcher();

    long getReturnAddress();

    void set(String key, Object value);
    <V> V get(String key);

    /**
     * Get Objective-C class name for the object at the given address.
     * Reads isa pointer, applies ISA_MASK, and parses class_ro_t to get the name.
     * Only available on iOS emulators.
     */
    default String getObjcClassName(long address) {
        throw new UnsupportedOperationException("ObjC introspection only available on iOS emulators");
    }

    /**
     * Dump Objective-C class definition (properties, methods, protocols, ivars).
     * Only available on iOS emulators with ObjC runtime loaded.
     */
    default String dumpObjcClass(String className) {
        throw new UnsupportedOperationException("ObjC class dump only available on iOS emulators");
    }

    /**
     * Dump GPB (Google Protobuf for Objective-C) message definition as .proto format.
     * Only available on iOS 64-bit emulators with GPB protobuf library loaded.
     */
    default String dumpGPBProtobufDef(String className) {
        throw new UnsupportedOperationException("GPB protobuf dump only available on iOS 64-bit emulators");
    }

}
