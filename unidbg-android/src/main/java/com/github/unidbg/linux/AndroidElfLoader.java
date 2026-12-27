package com.github.unidbg.linux;

import com.github.unidbg.Module;

import com.github.unidbg.*;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.ArmSvc;
import com.github.unidbg.file.AbstractFileIO;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.hook.HookListener;
import com.github.unidbg.linux.android.ElfLibraryFile;
import com.github.unidbg.linux.thread.PThreadInternal;
import com.github.unidbg.linux.thread.PThreadInternal19;
import com.github.unidbg.memory.MemRegion;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryAllocBlock;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.memory.MemoryBlockImpl;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.*;
import com.github.unidbg.thread.Task;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.github.unidbg.virtualmodule.VirtualSymbol;
import com.sun.jna.Pointer;
import net.fornwall.jelf.ArmExIdx;
import net.fornwall.jelf.ElfDynamicStructure;
import net.fornwall.jelf.ElfException;
import net.fornwall.jelf.ElfFile;
import net.fornwall.jelf.ElfRelativeRelocations;
import net.fornwall.jelf.ElfRelocation;
import net.fornwall.jelf.ElfSection;
import net.fornwall.jelf.ElfSegment;
import net.fornwall.jelf.ElfSymbol;
import net.fornwall.jelf.GnuEhFrameHeader;
import net.fornwall.jelf.MemoizedObject;
import net.fornwall.jelf.PtLoadData;
import net.fornwall.jelf.SymbolLocator;
import org.apache.commons.io.FilenameUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class AndroidElfLoader extends AbstractLoader<AndroidFileIO> implements Memory, Loader {

    private static final Logger log = LoggerFactory.getLogger(AndroidElfLoader.class);

    private Symbol malloc, free;

    private final ThreadLocals threadLocals;

    /**
     * The thread pointer of the main thread.
     */
    private UnidbgPointer threadPointer;

    /**
     * What the C library knows of the main thread, its pthread_internal_t.
     */
    private Pointer mainThread;

    public AndroidElfLoader(Emulator<AndroidFileIO> emulator, UnixSyscallHandler<AndroidFileIO> syscallHandler) {
        super(emulator, syscallHandler);
        this.threadLocals = new ThreadLocals(emulator);

        // init stack
        stackSize = STACK_SIZE_OF_PAGE * emulator.getPageSize();
        backend.mem_map(STACK_BASE - stackSize, stackSize, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);

        setStackPoint(STACK_BASE);
        this.environ = initializeTLS(new String[] {
                "ANDROID_DATA=/data",
                "ANDROID_ROOT=/system",
                "PATH=/sbin:/vendor/bin:/system/sbin:/system/bin:/system/xbin",
                "NO_ADDR_COMPAT_LAYOUT_FIXUP=1"
        });
        this.setErrno(0);
    }

    @Override
    public void setLibraryResolver(LibraryResolver libraryResolver) {
        super.setLibraryResolver(libraryResolver);

        // In this order they get the descriptors 0, 1 and 2
        syscallHandler.open(emulator, IO.STDIN, IOConstants.O_RDONLY);
        syscallHandler.open(emulator, IO.STDOUT, IOConstants.O_WRONLY);
        syscallHandler.open(emulator, IO.STDERR, IOConstants.O_WRONLY);

        int sdk = ((AndroidSyscallHandler) syscallHandler).getSdk();
        if (sdk == 19) {
            new PThreadInternal19(mainThread, emulator.getPid(), STACK_BASE, emulator.getPageSize()).pack();
        }
        if (sdk == BionicLinker.SDK) {
            linker = new BionicLinker(emulator);
            linker.register(this);
            new NetdClient(emulator).register(this);
        }
    }

    @Override
    protected LibraryFile createLibraryFile(File file) {
        return new ElfLibraryFile(file, emulator.is64Bit());
    }

    private UnidbgPointer initializeTLS(String[] envs) {
        mainThread = allocateStack(0x400); // reserve space for pthread_internal_t
        PThreadInternal pThread = PThreadInternal.create(emulator, mainThread);
        pThread.tid = emulator.getPid();
        pThread.pack();

        final UnidbgPointer __stack_chk_guard = allocateStack(emulator.getPointerSize());

        final Pointer programName = writeStackString(emulator.getProcessName());

        this.argv = allocateStack(emulator.getPointerSize() * 2);
        this.argv.setPointer(0, programName);
        this.argv.setPointer(emulator.getPointerSize(), null);

        this.auxv = createAuxv(__stack_chk_guard);
        final Pointer auxvPointer = allocateStack(0x100);
        assert auxvPointer != null;
        auxvPointer.write(0, auxv, 0, auxv.length);

        List<String> envList = new ArrayList<>();
        for (String env : envs) {
            int index = env.indexOf('=');
            if (index != -1) {
                envList.add(env);
            }
        }
        final Pointer environ = allocateStack(emulator.getPointerSize() * (envList.size() + 1));
        assert environ != null;
        Pointer pointer = environ;
        for (String env : envList) {
            Pointer envPointer = writeStackString(env);
            pointer.setPointer(0, envPointer);
            pointer = pointer.share(emulator.getPointerSize());
        }
        pointer.setPointer(0, null);

        final UnidbgPointer arguments = allocateStack(0x100); // KernelArgumentBlock
        assert arguments != null;
        arguments.setInt(0, 1);
        arguments.setPointer(emulator.getPointerSize(), argv);
        arguments.setPointer(2L * emulator.getPointerSize(), environ);
        arguments.setPointer(3L * emulator.getPointerSize(), auxvPointer);

        final UnidbgPointer tls = allocateStack(0x80 * 4); // tls size
        assert tls != null;
        tls.setPointer(emulator.getPointerSize(), mainThread);
        tls.setPointer(emulator.getPointerSize() * 3L, arguments);
        setThreadPointer(tls, getErrnoSlot(tls));

        long sp = getStackPoint();
        sp &= (~(emulator.is64Bit() ? 15 : 7));
        setStackPoint(sp);

        if (log.isDebugEnabled()) {
            log.debug("initializeTLS tls={}, arguments={}, auxv={}, thread={}, environ={}, sp=0x{}", tls, arguments, auxvPointer, mainThread, environ, Long.toHexString(getStackPoint()));
        }
        return arguments.share(2L * emulator.getPointerSize(), 0);
    }

    private UnidbgPointer argv;

    private static final int ANDROID_8 = 26;

    /**
     * @return what the linker gives an init function: argc, argv and envp since Android 8
     */
    public Number[] getInitArguments() {
        return ((AndroidSyscallHandler) syscallHandler).getSdk() < ANDROID_8 ? new Number[0] : new Number[] {1, argv.peer, environ.getPointer(0).peer};
    }

    private static final int AT_NULL = 0;
    private static final int AT_PAGESZ = 6;
    private static final int AT_HWCAP = 16;
    private static final int AT_RANDOM = 25; // a pointer to 16 bytes of randomness on the stack
    private static final int AT_HWCAP2 = 26;

    private byte[] createAuxv(UnidbgPointer random) {
        AndroidSyscallHandler handler = (AndroidSyscallHandler) syscallHandler;
        this.hwcap = handler.getHwcap(backend);
        this.hwcap2 = handler.getHwcap2();
        long[] values = {AT_HWCAP, hwcap, AT_PAGESZ, emulator.getPageSize(), AT_RANDOM, random.peer, AT_HWCAP2, hwcap2, AT_NULL, 0};
        ByteBuffer buffer = ByteBuffer.allocate(values.length * emulator.getPointerSize()).order(ByteOrder.LITTLE_ENDIAN);
        for (long value : values) {
            if (emulator.is64Bit()) {
                buffer.putLong(value);
            } else {
                buffer.putInt((int) value);
            }
        }
        return buffer.array();
    }

    private byte[] auxv;
    private long hwcap;
    private long hwcap2;

    /**
     * @return the auxiliary vector, with which the kernel tells a program of the CPU and of itself: /proc/self/auxv
     */
    public byte[] getAuxv() {
        return auxv;
    }

    /**
     * @return where the stack of a program starts, which the kernel puts the arguments and the environment above
     */
    public long getStackStart() {
        return environ.peer - 2L * emulator.getPointerSize();
    }

    private void setThreadPointer(UnidbgPointer threadPointer, Pointer errno) {
        this.threadPointer = threadPointer;
        this.errno = errno;
        backend.reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_C13_C0_3 : Arm64Const.UC_ARM64_REG_TPIDR_EL0, threadPointer.peer);
    }

    private Pointer getErrnoSlot(UnidbgPointer threadPointer) {
        return threadPointer.share(emulator.getPointerSize() * 2L);
    }

    /**
     * That of Android 16, null for the versions before.
     */
    private BionicLinker linker;

    private void startMainThread() {
        if (linker == null) {
            UnidbgPointer pointer = threadLocals.start(threadPointer);
            setThreadPointer(pointer, getErrnoSlot(pointer));
        } else {
            UnidbgPointer pointer = threadLocals.start(linker, UnidbgPointer.pointer(emulator, getStackStart()));
            setThreadPointer(pointer, BionicLinker.getErrno(pointer));
        }
    }

    public ThreadLocals getThreadLocals() {
        return threadLocals;
    }

    private final Map<String, LinuxModule> modules = new LinkedHashMap<>();

    protected final LinuxModule loadInternal(LibraryFile libraryFile, boolean forceCallInit) {
        try {
            LinuxModule module = loadInternal(libraryFile, LoadOptions.NONE);
            callInitFunctions(module, forceCallInit);
            module.addReferenceCount();
            return module;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private void callInitFunctions(LinuxModule module, boolean forceCallInit) throws IOException {
        resolveSymbols(!forceCallInit);
        if (callInitFunction || forceCallInit) {
            for (LinuxModule m : modules.values().toArray(new LinuxModule[0])) {
                boolean forceCall = (forceCallInit && m == module) || m.isForceCallInit();
                if (callInitFunction) {
                    m.callInitFunction(emulator, forceCall);
                } else if (forceCall) {
                    m.callInitFunction(emulator, true);
                }
                m.initFunctionList.clear();
            }
        }
    }

    /**
     * Loads a library for dlopen.
     *
     * @param callInit whether to call the init functions, which the caller does otherwise
     */
    LinuxModule loadLibrary(LibraryFile libraryFile, LoadOptions options, boolean callInit) throws LinkerException {
        try {
            LinuxModule module = loadInternal(libraryFile, options);
            if (callInit) {
                callInitFunctions(module, false);
            } else {
                resolveSymbols(false);
                if (!callInitFunction) { // No need call init array
                    for (LinuxModule m : modules.values()) {
                        m.initFunctionList.clear();
                    }
                }
            }
            module.addReferenceCount();
            return module;
        } catch (LinkerException e) {
            throw e;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private final DynamicLinker dynamicLinker = new DynamicLinker(emulator, this, (AndroidSyscallHandler) syscallHandler);

    public DynamicLinker getDynamicLinker() {
        return dynamicLinker;
    }

    /**
     * @return the library with the name, null when none is loaded
     */
    LinuxModule getModule(String name) {
        return modules.get(name);
    }

    List<LinuxModule> getModules() {
        return new ArrayList<>(modules.values());
    }

    LibraryResolver getLibraryResolver() {
        return libraryResolver;
    }

    private void resolveSymbols(boolean showWarning) throws IOException {
        Collection<LinuxModule> linuxModules = modules.values();
        for (LinuxModule m : linuxModules) {
            for (Iterator<ModuleSymbol> iterator = m.getUnresolvedSymbol().iterator(); iterator.hasNext(); ) {
                ModuleSymbol moduleSymbol = iterator.next();
                ModuleSymbol resolved = moduleSymbol.resolve(new HashSet<>(linuxModules), true, hookListeners, emulator.getSvcMemory());
                if (resolved != null) {
                    log.debug("resolveSymbols[{}]{} symbol resolved to {}", moduleSymbol.soName, moduleSymbol.symbol.getName(), resolved.toSoName);
                    resolved.relocation(emulator, m);
                    iterator.remove();
                } else if(showWarning) {
                    log.info("[{}]symbol {} is missing relocationAddr={}, offset=0x{}", moduleSymbol.soName, moduleSymbol.symbol, moduleSymbol.relocationAddr, Long.toHexString(moduleSymbol.offset));
                }
            }
        }
        if (threadLocals.isStarting()) { // only then it is the main thread that runs
            startMainThread();
        }
    }

    @Override
    public Module dlopen(String filename, boolean calInit) {
        try {
            return dynamicLinker.open(filename, 0, LoadOptions.NONE, calInit);
        } catch (LinkerException e) {
            log.debug("dlopen failed: {}", e.getMessage());
            return null;
        }
    }

    @Override
    public Module dlopen(String filename) {
        return dlopen(filename, true);
    }

    private final UnidbgPointer environ;

    private static final int RTLD_DEFAULT = -1;

    @Override
    public Symbol dlsym(long handle, String symbolName) {
        if ("environ".equals(symbolName)) {
            return new VirtualSymbol(symbolName, null, environ.toUIntPeer());
        }
        Symbol ret = null;
        for (LinuxModule module : modules.values()) {
            if (module.base == handle) { // virtual module may have same base address
                ret = dynamicLinker.findInLibrary(module, symbolName);
                if (ret != null) {
                    break;
                }
            }
        }
        if (ret == null && ((int) handle == RTLD_DEFAULT || handle == 0L)) {
            for (Module module : modules.values()) {
                ret = module.findSymbolByName(symbolName, false);
                if (ret != null) {
                    break;
                }
            }
        }
        return callHooks(ret, symbolName);
    }

    /**
     * @param symbol null when no library has it, which a listener may do without
     */
    Symbol callHooks(Symbol symbol, String symbolName) {
        for (HookListener listener : hookListeners) {
            long hook = listener.hook(emulator.getSvcMemory(), symbol == null ? null : symbol.getModuleName(), symbolName, symbol == null ? 0L : symbol.getAddress());
            if (hook != 0) {
                return new VirtualSymbol(symbolName, null, hook);
            }
        }
        return symbol;
    }

    @Override
    public boolean dlclose(long handle) {
        List<LinuxModule> unused = dynamicLinker.release(handle);
        if (unused == null) {
            return false;
        }
        for (LinuxModule module : unused) {
            for (long address : module.takeFiniAddresses(emulator)) {
                emulator.eFunc(address);
            }
        }
        unused.forEach(this::unload);
        return true;
    }

    private int loads, unloads;

    /**
     * @return how many libraries were loaded so far, also those that are gone
     */
    public int getLoads() {
        return loads;
    }

    /**
     * @return how many libraries are gone
     */
    public int getUnloads() {
        return unloads;
    }

    /**
     * Takes a library away, whose destructors have run.
     */
    void unload(LinuxModule module) {
        List<MemRegion> regions = module.getRegions();
        long begin = regions.get(0).begin;
        munmap(begin, regions.get(regions.size() - 1).end - begin); // with the holes between them
        if (module.threadLocalSegment != null) {
            threadLocals.removeSegment(module.threadLocalSegment);
        }
        modules.values().remove(module);
        unloads++;
    }

    /**
     * @return where a library goes that takes the size
     */
    private long findLoadBase(LibraryFile libraryFile, long size, long align, LoadOptions options) throws LinkerException {
        if (options.fitsReserved(libraryFile.getPath(), size)) {
            munmap(options.reservedAddress, size);
            return options.reservedAddress;
        }
        long base = ((mmapBaseAddress - 1) / align + 1) * align;
        setMMapBaseAddress(base + size);
        return base;
    }

    private LinuxModule loadInternal(LibraryFile libraryFile, LoadOptions options) throws IOException {
        final ElfFile elfFile = ElfFile.fromBuffer(libraryFile.mapBuffer());
        checkFile(elfFile);

        long start = System.currentTimeMillis();
        long bound_high = 0;
        long align = 0;
        for (int i = 0; i < elfFile.num_ph; i++) {
            ElfSegment ph = elfFile.getProgramHeader(i);
            if (ph.type == ElfSegment.PT_LOAD && ph.mem_size > 0) {
                long high = ph.virtual_address + ph.mem_size;

                if (bound_high < high) {
                    bound_high = high;
                }
                if (ph.alignment > align) {
                    align = ph.alignment;
                }
            }
        }

        ElfDynamicStructure dynamicStructure = null;

        final long baseAlign = Math.max(emulator.getPageSize(), align);
        long size = ARM.align(0, bound_high, baseAlign).size;
        final long load_base = findLoadBase(libraryFile, size, baseAlign, options);
        long load_virtual_address = 0;

        final List<MemRegion> regions = new ArrayList<>(5);
        MemoizedObject<ArmExIdx> armExIdx = null;
        MemoizedObject<GnuEhFrameHeader> ehFrameHeader = null;
        Alignment lastAlignment = null;
        ElfSegment threadLocalHeader = null;
        for (int i = 0; i < elfFile.num_ph; i++) {
            ElfSegment ph = elfFile.getProgramHeader(i);
            switch (ph.type) {
                case ElfSegment.PT_LOAD:
                    if (load_virtual_address == 0) {
                        load_virtual_address = load_base + ph.virtual_address;
                    }
                    lastAlignment = mapSegment(ph, load_base, libraryFile, regions, lastAlignment);
                    break;
                case ElfSegment.PT_DYNAMIC:
                    dynamicStructure = ph.getDynamicStructure();
                    break;
                case ElfSegment.PT_TLS:
                    threadLocalHeader = ph;
                    break;
                case ElfSegment.PT_INTERP:
                    if (log.isDebugEnabled()) {
                        log.debug("[{}]interp={}", libraryFile.getName(), ph.getInterpreter());
                    }
                    break;
                case ElfSegment.PT_GNU_EH_FRAME:
                    ehFrameHeader = ph.getEhFrameHeader();
                    break;
                case ElfSegment.PT_ARM_EXIDX:
                    armExIdx = ph.getARMExIdxData();
                    break;
                default:
                    if (log.isDebugEnabled()) {
                        log.debug("[{}]segment type=0x{}, offset=0x{}", libraryFile.getName(), Integer.toHexString(ph.type), Long.toHexString(ph.offset));
                    }
                    break;
            }
        }

        if (dynamicStructure == null) {
            throw new IllegalStateException("dynamicStructure is empty.");
        }
        final String soName = dynamicStructure.getSOName(libraryFile.getName());

        boolean executable = elfFile.file_type == ElfFile.FT_EXEC || dynamicStructure.getPreInitArraySize() > 0;
        ThreadLocals.Segment threadLocalSegment = threadLocalHeader == null ? null : threadLocals.addSegment(executable, pointer(load_base + threadLocalHeader.virtual_address),
                (int) threadLocalHeader.file_size, (int) threadLocalHeader.mem_size, threadLocalHeader.alignment);
        if (executable) {
            threadLocals.loadProgram(threadLocalSegment);
        }

        Map<String, Module> neededLibraries = loadNeededLibraries(dynamicStructure, libraryFile, soName);
        resolveSymbolsOfNeededLibraries();

        ElfRelativeRelocations relativeRelocations = dynamicStructure.getRelativeRelocations();
        if (relativeRelocations != null) {
            relocate(load_base, relativeRelocations);
        }
        Relocations relocations = new Relocations(load_base, soName, neededLibraries.values(), threadLocalSegment);
        for (MemoizedObject<ElfRelocation> relocation : dynamicStructure.getRelocations()) {
            relocations.add(relocation.getValue());
        }

        List<InitFunction> initFunctionList = new ArrayList<>();
        if (executable) {
            addInitFunctions(initFunctionList, load_base, soName, dynamicStructure.getPreInitArrayOffset(), dynamicStructure.getPreInitArraySize());
        }
        if (elfFile.file_type == ElfFile.FT_DYN) { // not executable
            int init = dynamicStructure.getInit();
            if (init != 0) {
                initFunctionList.add(new LinuxInitFunction(load_base, soName, init));
            }
            addInitFunctions(initFunctionList, load_base, soName, dynamicStructure.getInitArrayOffset(), dynamicStructure.getInitArraySize());
        }

        SymbolLocator dynsym = dynamicStructure.getSymbolStructure();
        if (dynsym == null) {
            log.warn("dynsym is null for {}, SO may be packed", libraryFile.getName());
            dynsym = new EmptySymbolLocator();
        }
        ElfSection symbolTableSection = null;
        try {
            symbolTableSection = elfFile.getSymbolTableSection();
        } catch(Throwable ignored) {}
        if (load_virtual_address == 0) {
            throw new IllegalStateException("load_virtual_address");
        }
        InitFunctionFilter initFunctionFilter = null;
        if(libraryResolver instanceof InitFunctionFilter) {
            initFunctionFilter = (InitFunctionFilter) libraryResolver;
        }
        LinuxModule module = new LinuxModule(load_virtual_address, load_base, size, soName, dynsym, relocations.unresolvedSymbols, initFunctionList, neededLibraries, regions,
                armExIdx, ehFrameHeader, symbolTableSection, elfFile, dynamicStructure, libraryFile, initFunctionFilter, threadLocalSegment, this);
        if (dynamicStructure.isPermanent() && !getDynamicLinker().goesByName()) {
            module.setPermanent();
        }
        relocations.apply(module);
        if (executable) {
            interposeSymbols(module);
        }
        if ("libc.so".equals(soName)) { // libc
            malloc = module.findSymbolByName("malloc", false);
            free = module.findSymbolByName("free", false);
        }

        modules.put(getKey(soName, libraryFile), module);
        loads++;
        if (maxSoName == null || soName.length() > maxSoName.length()) {
            maxSoName = soName;
        }
        if (bound_high > maxSizeOfSo) {
            maxSizeOfSo = bound_high;
        }
        module.setEntryPoint(elfFile.entry_point);
        log.debug("Load library {} offset={}ms, entry_point=0x{}", soName, System.currentTimeMillis() - start, Long.toHexString(elfFile.entry_point));
        notifyModuleLoaded(module);
        return module;
    }

    /**
     * Native code may load several files of its own with one name. What needs a library by it gets the first of them.
     */
    private String getKey(String soName, LibraryFile libraryFile) {
        String key = soName;
        while (libraryFile instanceof GuestLibraryFile && modules.containsKey(key)) {
            key += '\'';
        }
        return key;
    }

    private void checkFile(ElfFile elfFile) throws ElfException {
        if (emulator.is32Bit() && elfFile.objectSize != ElfFile.CLASS_32) {
            throw new ElfException("Must be 32-bit");
        }
        if (emulator.is64Bit() && elfFile.objectSize != ElfFile.CLASS_64) {
            throw new ElfException("Must be 64-bit");
        }

        if (elfFile.encoding != ElfFile.DATA_LSB) {
            throw new ElfException("Must be LSB");
        }

        if (emulator.is32Bit() && elfFile.arch != ElfFile.ARCH_ARM) {
            throw new ElfException("Must be ARM arch.");
        }

        if (emulator.is64Bit() && elfFile.arch != ElfFile.ARCH_AARCH64) {
            throw new ElfException("Must be ARM64 arch.");
        }
    }

    /**
     * @param lastAlignment what the segment before was mapped to, null for the first one
     * @return what this one was mapped to, or the one before when it had all of it
     */
    private Alignment mapSegment(ElfSegment ph, long load_base, LibraryFile libraryFile, List<MemRegion> regions, Alignment lastAlignment) throws IOException {
        int prot = get_segment_protection(ph.flags);
        if (prot == UnicornConst.UC_PROT_NONE) {
            prot = UnicornConst.UC_PROT_ALL;
        }

        final long begin = load_base + ph.virtual_address;
        final long end = begin + ph.mem_size;

        Alignment check = ARM.align(begin, ph.mem_size, Math.max(emulator.getPageSize(), ph.alignment));
        final int regionSize = regions.size();
        MemRegion last = regionSize == 0 ? null : regions.get(regionSize - 1);
        MemRegion overall = null;
        if (last != null && check.address >= last.begin && check.address < last.end) {
            overall = last;
        }
        if (overall != null) {
            long overallSize = overall.end - check.address;
            int perms = overall.perms | prot;
            if (mMapListener != null) {
                perms = mMapListener.onProtect(check.address, overallSize, perms);
            }
            backend.mem_protect(check.address, overallSize, perms);
            if (end > overall.end) {
                Alignment alignment = this.mem_map(overall.end, end - overall.end, prot, libraryFile.getName(), Math.max(emulator.getPageSize(), ph.alignment));
                regions.add(new MemRegion(begin, alignment.address, alignment.address + alignment.size, prot, libraryFile, ph.virtual_address));
                lastAlignment = alignment;
            }
        } else {
            Alignment alignment = this.mem_map(begin, ph.mem_size, prot, libraryFile.getName(), Math.max(emulator.getPageSize(), ph.alignment));
            regions.add(new MemRegion(begin, alignment.address, alignment.address + alignment.size, prot, libraryFile, ph.virtual_address));
            if (lastAlignment != null) {
                long base = lastAlignment.address + lastAlignment.size;
                long off = alignment.address - base;
                if (off < 0) {
                    throw new IllegalStateException();
                }
                if (off > 0) {
                    backend.mem_map(base, off, UnicornConst.UC_PROT_NONE);
                    if (mMapListener != null) {
                        mMapListener.onMap(base, off, UnicornConst.UC_PROT_NONE);
                    }
                    if (memoryMap.put(base, new MemoryMap(base, off, UnicornConst.UC_PROT_NONE)) != null) {
                        log.warn("mem_map replace exists memory map base={}", Long.toHexString(base));
                    }
                }
            }
            lastAlignment = alignment;
        }

        PtLoadData loadData = ph.getPtLoadData();
        loadData.writeTo(pointer(begin));
        if (overall != null && (prot & UnicornConst.UC_PROT_WRITE) != 0) {
            // as the linker does: what the segment before left behind the data here reads as zero
            long dataEnd = begin + loadData.getDataSize();
            int left = (int) (Math.min(ARM.alignSize(end, emulator.getPageSize()), overall.end) - dataEnd);
            if (left > 0) {
                pointer(dataEnd).write(0, new byte[left], 0, left);
            }
        }
        return lastAlignment;
    }

    private Map<String, Module> loadNeededLibraries(ElfDynamicStructure dynamicStructure, LibraryFile libraryFile, String soName) throws IOException {
        Map<String, Module> neededLibraries = new LinkedHashMap<>(); // the init functions run in this order
        for (String neededLibrary : dynamicStructure.getNeededLibraries()) {
            if (log.isDebugEnabled()) {
                log.debug("{} need dependency {}", soName, neededLibrary);
            }

            LinuxModule loaded = modules.get(neededLibrary);
            if (loaded != null) {
                loaded.addReferenceCount();
                neededLibraries.put(FilenameUtils.getBaseName(loaded.name), loaded);
                continue;
            }
            LibraryFile neededLibraryFile = libraryFile.resolveLibrary(emulator, neededLibrary);
            if (libraryResolver != null && neededLibraryFile == null) {
                neededLibraryFile = libraryResolver.resolveLibrary(emulator, neededLibrary);
            }
            if (neededLibraryFile != null) {
                LinuxModule needed = loadInternal(neededLibraryFile, LoadOptions.NONE);
                needed.addReferenceCount();
                neededLibraries.put(FilenameUtils.getBaseName(needed.name), needed);
            } else {
                log.info("{} load dependency {} failed", soName, neededLibrary);
            }
        }
        return neededLibraries;
    }

    private void resolveSymbolsOfNeededLibraries() throws IOException {
        for (LinuxModule module : modules.values()) {
            for (Iterator<ModuleSymbol> iterator = module.getUnresolvedSymbol().iterator(); iterator.hasNext(); ) {
                ModuleSymbol moduleSymbol = iterator.next();
                ModuleSymbol resolved = moduleSymbol.resolve(module.getNeededLibraries(), false, hookListeners, emulator.getSvcMemory());
                if (resolved != null) {
                    if (log.isDebugEnabled()) {
                        log.debug("[{}]{} symbol resolved to {}", moduleSymbol.soName, moduleSymbol.symbol.getName(), resolved.toSoName);
                    }
                    resolved.relocation(emulator, module);
                    iterator.remove();
                }
            }
        }
    }

    /**
     * @param offset of an array with the addresses of functions, DT_PREINIT_ARRAY or DT_INIT_ARRAY
     */
    private void addInitFunctions(List<InitFunction> initFunctionList, long load_base, String soName, long offset, int size) {
        for (int i = 0; i < size; i += emulator.getPointerSize()) {
            initFunctionList.add(new AbsoluteInitFunction(load_base, soName, UnidbgPointer.pointer(emulator, load_base + offset + i)));
        }
    }

    /**
     * The symbols of a program go before those of the libraries that were loaded for it.
     */
    private void interposeSymbols(LinuxModule program) throws IOException {
        for (LinuxModule linuxModule : modules.values()) {
            for (Map.Entry<String, ModuleSymbol> entry : linuxModule.resolvedSymbols.entrySet()) {
                ElfSymbol symbol = program.getELFSymbolByName(entry.getKey());
                if (symbol != null && !symbol.isUndef()) {
                    long value = entry.getValue().relocation(emulator, program, symbol);
                    linuxModule.registerImportedSymbol(UnidbgPointer.nativeValue(entry.getValue().getRelocationAddr()),
                            program.name, symbol.getName(), value);
                }
            }
            linuxModule.resolvedSymbols.clear();
        }
    }

    private void relocate(long load_base, ElfRelativeRelocations relocations) {
        for (long offset : relocations.offsets) {
            UnidbgPointer pointer = pointer(load_base + offset);
            if (emulator.is64Bit()) {
                pointer.setLong(0, load_base + pointer.getLong(0));
            } else {
                pointer.setInt(0, (int) load_base + pointer.getInt(0));
            }
        }
    }

    /**
     * The relocations of a library while it is loaded.
     */
    private class Relocations {

        private final Logger relocationLog;
        private final long load_base;
        private final String soName;
        private final Collection<Module> neededLibraries;
        private final ThreadLocals.Segment threadLocalSegment;

        private final List<ModuleSymbol> unresolvedSymbols = new ArrayList<>();
        private final List<ModuleSymbol> resolvedSymbols = new ArrayList<>();

        /**
         * The functions of this library that a resolver picks, which needs the other relocations.
         */
        private final List<ModuleSymbol> pickedFunctions = new ArrayList<>();
        private final Map<Pointer, Long> resolvers = new LinkedHashMap<>();

        Relocations(long load_base, String soName, Collection<Module> neededLibraries, ThreadLocals.Segment threadLocalSegment) {
            this.relocationLog = LoggerFactory.getLogger("com.github.unidbg.linux." + soName);
            this.load_base = load_base;
            this.soName = soName;
            this.neededLibraries = neededLibraries;
            this.threadLocalSegment = threadLocalSegment;
        }

        void add(ElfRelocation relocation) throws IOException {
            final int type = relocation.type();
            if (type == 0) { // R_ARM_NONE and R_AARCH64_NONE: nothing to relocate
                return;
            }
            ElfSymbol symbol = relocation.sym() == 0 ? null : relocation.symbol();
            long sym_value = symbol != null ? symbol.value : 0;
            Pointer relocationAddr = UnidbgPointer.pointer(emulator, load_base + relocation.offset());
            assert relocationAddr != null;

            if (relocationLog.isDebugEnabled()) {
                relocationLog.debug("symbol={}, type={}, relocationAddr={}, offset=0x{}, addend={}, sym={}, android={}", symbol, type, relocationAddr, Long.toHexString(relocation.offset()), relocation.addend(), relocation.sym(), relocation.isAndroid());
            }

            final long offset; // what a relocation with the address of the symbol adds to it
            switch (type) {
                case ARMEmulator.R_ARM_ABS32:
                    offset = relocationAddr.getInt(0);
                    break;
                case ARMEmulator.R_AARCH64_ABS64:
                    offset = relocationAddr.getLong(0) + relocation.addend();
                    break;
                case ARMEmulator.R_ARM_GLOB_DAT:
                case ARMEmulator.R_ARM_JUMP_SLOT:
                case ARMEmulator.R_AARCH64_GLOB_DAT:
                case ARMEmulator.R_AARCH64_JUMP_SLOT:
                    offset = relocation.addend();
                    break;
                case ARMEmulator.R_ARM_RELATIVE:
                    if (sym_value == 0) {
                        relocationAddr.setInt(0, (int) load_base + relocationAddr.getInt(0));
                    } else {
                        throw new IllegalStateException("sym_value=0x" + Long.toHexString(sym_value));
                    }
                    return;
                case ARMEmulator.R_AARCH64_RELATIVE:
                    if (sym_value == 0) {
                        relocationAddr.setLong(0, load_base + relocation.addend());
                    } else {
                        throw new IllegalStateException("sym_value=0x" + Long.toHexString(sym_value));
                    }
                    return;
                case ARMEmulator.R_ARM_IRELATIVE:
                    resolvers.put(relocationAddr, (long) relocationAddr.getInt(0));
                    return;
                case ARMEmulator.R_AARCH64_IRELATIVE:
                    resolvers.put(relocationAddr, relocation.addend());
                    return;
                case ARMEmulator.R_ARM_TLS_DTPMOD32:
                case ARMEmulator.R_ARM_TLS_DTPOFF32:
                case ARMEmulator.R_ARM_TLS_TPOFF32:
                case ARMEmulator.R_AARCH64_TLSDESC:
                case ARMEmulator.R_AARCH64_TLS_TPREL64: {
                    long addend = type == ARMEmulator.R_ARM_TLS_DTPOFF32 || type == ARMEmulator.R_ARM_TLS_TPOFF32 ? relocationAddr.getInt(0) : relocation.addend();
                    if (symbol == null || !symbol.isUndef()) {
                        resolvedSymbols.add(new ThreadLocalSymbol(threadLocals, type, threadLocalSegment, soName, symbol, relocationAddr, soName, sym_value + addend));
                        return;
                    }
                    ThreadLocalSymbol variable = new ThreadLocalSymbol(threadLocals, type, null, soName, symbol, relocationAddr, null, addend);
                    ModuleSymbol resolved = variable.resolve(neededLibraries, false, hookListeners, emulator.getSvcMemory());
                    if (resolved == null) {
                        unresolvedSymbols.add(variable);
                        threadLocals.relocateMissing(type, relocationAddr);
                    } else {
                        resolvedSymbols.add(resolved);
                    }
                    return;
                }
                case ARMEmulator.R_ARM_COPY:
                    throw new IllegalStateException("R_ARM_COPY relocations are not supported");
                case ARMEmulator.R_AARCH64_COPY:
                    throw new IllegalStateException("R_AARCH64_COPY relocations are not supported");
                case ARMEmulator.R_AARCH64_ABS32:
                case ARMEmulator.R_AARCH64_ABS16:
                case ARMEmulator.R_AARCH64_PREL64:
                case ARMEmulator.R_AARCH64_PREL32:
                case ARMEmulator.R_AARCH64_PREL16:
                case ARMEmulator.R_ARM_REL32:
                default:
                    relocationLog.warn("[{}]Unhandled relocation type {}, symbol={}, relocationAddr={}, offset=0x{}, addend={}, android={}", soName, type, symbol, relocationAddr, Long.toHexString(relocation.offset()), relocation.addend(), relocation.isAndroid());
                    return;
            }

            if (symbol != null && !symbol.isUndef() && symbol.getType() == ElfSymbol.STT_GNU_IFUNC) {
                pickedFunctions.add(new ModuleSymbol(soName, symbol, relocationAddr, offset));
                return;
            }
            ModuleSymbol moduleSymbol = resolveSymbol(symbol, relocationAddr, offset);
            if (moduleSymbol == null) {
                unresolvedSymbols.add(new ModuleSymbol(soName, symbol, relocationAddr, offset));
                if (type == ARMEmulator.R_ARM_JUMP_SLOT || type == ARMEmulator.R_AARCH64_JUMP_SLOT) {
                    relocationAddr.setPointer(0, getMissingFunction());
                }
            } else {
                resolvedSymbols.add(moduleSymbol);
            }
        }

        private ModuleSymbol resolveSymbol(ElfSymbol symbol, Pointer relocationAddr, long offset) throws IOException {
            if (symbol == null) {
                return new ModuleSymbol(soName, null, relocationAddr, soName, load_base, offset, false);
            }

            if (!symbol.isUndef()) {
                for (HookListener listener : hookListeners) {
                    long hook = listener.hook(emulator.getSvcMemory(), soName, symbol.getName(), load_base + symbol.value);
                    if (hook > 0) {
                        return new ModuleSymbol(soName, symbol, relocationAddr, soName, hook, offset, true);
                    }
                }
                return new ModuleSymbol(soName, symbol, relocationAddr, soName, load_base + symbol.value, offset, false);
            }

            return new ModuleSymbol(soName, symbol, relocationAddr, offset).resolve(neededLibraries, false, hookListeners, emulator.getSvcMemory());
        }

        void apply(LinuxModule module) throws IOException {
            for (ModuleSymbol symbol : resolvedSymbols) {
                symbol.relocation(emulator, module);
            }
            for (ModuleSymbol symbol : pickedFunctions) {
                symbol.resolve(module, symbol.symbol, hookListeners, emulator.getSvcMemory()).relocation(emulator, module);
            }
            for (Map.Entry<Pointer, Long> entry : resolvers.entrySet()) {
                entry.getKey().setPointer(0, UnidbgPointer.pointer(emulator, module.getPickedFunction(entry.getValue())));
            }
        }

    }

    private Pointer missingFunction;

    /**
     * What the PLT of a library jumps to as long as no library has the function. The slot would else hold the offset of
     * the PLT in the file, and a call end at that address, which tells nothing.
     */
    private Pointer getMissingFunction() {
        if (missingFunction == null) {
            missingFunction = emulator.getSvcMemory().registerSvc(emulator.is64Bit() ? new Arm64Svc("MissingFunction") {
                @Override
                public long handle(Emulator<?> emulator) {
                    throw createMissingSymbolException(UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_X16));
                }
            } : new ArmSvc("MissingFunction") {
                @Override
                public long handle(Emulator<?> emulator) {
                    throw createMissingSymbolException(UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R12));
                }
            });
        }
        return missingFunction;
    }

    /**
     * @param slot what the relocation is for. The PLT leaves its address in a register, as a linker that binds lazily needs
     * it, and code that uses a thread local variable gives it to the function that finds the variable.
     */
    final RuntimeException createMissingSymbolException(Pointer slot) {
        for (LinuxModule module : modules.values()) {
            for (ModuleSymbol symbol : module.getUnresolvedSymbol()) {
                if (symbol.relocationAddr.equals(slot)) {
                    return new UnsupportedOperationException(module.name + (symbol instanceof ThreadLocalSymbol ? " uses " : " calls ") + symbol.getSymbolName() + ", which no loaded library has, LR=" + emulator.getContext().getLRPointer());
                }
            }
        }
        return new IllegalStateException("Use of a missing symbol without its slot: " + slot + ", LR=" + emulator.getContext().getLRPointer());
    }

    private static final long IFUNC_ARG_HWCAP = 1L << 62; // 64-bit code gets a second argument

    /**
     * Calls the resolver of a function as the linker does, with the features of the CPU.
     */
    final long callResolver(LinuxModule module, long resolver) {
        Number function;
        if (emulator.is64Bit()) {
            if (resolverArgument == null) {
                int size = 3 * 8; // its size, AT_HWCAP and AT_HWCAP2
                resolverArgument = emulator.getSvcMemory().allocate(size, "__ifunc_arg_t");
                resolverArgument.setLong(0, size);
                resolverArgument.setLong(8, hwcap);
                resolverArgument.setLong(16, hwcap2);
            }
            function = module.callFunction(emulator, resolver, hwcap | IFUNC_ARG_HWCAP, resolverArgument);
        } else {
            function = module.callFunction(emulator, resolver, (int) hwcap);
        }
        if (emulator.getFailure() != null) {
            throw new IllegalStateException("The resolver of a function failed: " + module.name + " 0x" + Long.toHexString(resolver), emulator.getFailure());
        }
        return emulator.is64Bit() ? function.longValue() : function.intValue() & 0xffffffffL;
    }

    private UnidbgPointer resolverArgument;

    @Override
    public Module loadVirtualModule(String name, Map<String, UnidbgPointer> symbols) {
        LinuxModule module = LinuxModule.createVirtualModule(name, symbols, emulator);
        modules.put(name, module);
        if (maxSoName == null || name.length() > maxSoName.length()) {
            maxSoName = name;
        }
        return module;
    }

    private String maxSoName;
    private long maxSizeOfSo;

    private int get_segment_protection(int flags) {
        int prot = UnicornConst.UC_PROT_NONE;
        if ((flags & ElfSegment.PF_R) != 0) prot |= UnicornConst.UC_PROT_READ;
        if ((flags & ElfSegment.PF_W) != 0) prot |= UnicornConst.UC_PROT_WRITE;
        if ((flags & ElfSegment.PF_X) != 0) prot |= UnicornConst.UC_PROT_EXEC;
        return prot;
    }

    @Override
    public MemoryBlock malloc(int length, boolean runtime) {
        if (runtime) {
            return MemoryBlockImpl.alloc(this, length);
        } else {
            return MemoryAllocBlock.malloc(emulator, malloc, free, length);
        }
    }

    private static final long HEAP_BASE = 0x8048000;
    private long brk;

    @Override
    public int brk(long address) {
        if (address == 0) {
            this.brk = HEAP_BASE;
            return (int) this.brk;
        }

        if (address % emulator.getPageSize() != 0) {
            throw new UnsupportedOperationException();
        }

        if (address > brk) {
            backend.mem_map(brk, address - brk, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
            if (mMapListener != null) {
                mMapListener.onMap(brk, address - brk, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
            }
            this.brk = address;
        } else if(address < brk) {
            backend.mem_unmap(address, brk - address);
            if (mMapListener != null) {
                mMapListener.onUnmap(address, brk - address);
            }
            this.brk = address;
        }

        return (int) this.brk;
    }

    private static final int MAP_SHARED = 0x1;
    public static final int MAP_FIXED = 0x10;
    public static final int MAP_ANONYMOUS = 0x20;

    @Override
    public long mmap2(long start, long length, int prot, int flags, int fd, long offset) {
        long aligned = ARM.alignSize(length, emulator.getPageSize());
        if (log.isDebugEnabled()) {
            log.debug("mmap2: start=0x{}, length=0x{}, prot=0x{}, fd={}, offset=0x{}", Long.toHexString(start), Long.toHexString(length), Integer.toHexString(prot), fd, Long.toHexString(offset));
        }

        boolean isAnonymous = ((flags & MAP_ANONYMOUS) != 0) || (start == 0 && fd <= 0 && offset == 0);
        FileIO file = isAnonymous || fd <= 0 ? null : syscallHandler.getFileIO(fd);
        if (!isAnonymous && file == null) {
            String msg = "start=0x" + Long.toHexString(start) + ", length=" + length + ", prot=0x" + Integer.toHexString(prot) + ", flags=0x" + Integer.toHexString(flags) + ", fd=" + fd + ", offset=" + offset;
            emulator.attach().debug("mmap2 failed: " + msg);
            throw new AbstractMethodError("mmap2 " + msg);
        }

        boolean isAligned = start % emulator.getPageSize() == 0;
        final long addr;
        if ((flags & MAP_FIXED) != 0) {
            if (!isAligned) {
                return -UnixEmulator.EINVAL;
            }
            if (isMapped(start, aligned)) {
                munmap(start, length);
            }
            addr = start;
        } else if (file != null && start != 0 && isAligned && !isMapped(start, aligned)) {
            addr = start; // the wanted address is free
        } else {
            addr = allocateMapAddress(0, aligned);
            if (!hasAddresses(addr, aligned)) {
                return -UnixEmulator.ENOMEM;
            }
        }

        boolean reserved = isAnonymous && (flags & MAP_SHARED) == 0 && prot == UnicornConst.UC_PROT_NONE;
        if (file != null) {
            SharedMappings sharedMappings = ((AndroidSyscallHandler) syscallHandler).sharedMappings;
            sharedMappings.writeToFile(emulator, file);
            try {
                file.mmap2(emulator, addr, Math.toIntExact(aligned), prot, offset, (int) length);
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
            if ((flags & MAP_SHARED) != 0) {
                boolean writable = (file.fcntl(emulator, AbstractFileIO.F_GETFL, 0) & IOConstants.O_ACCMODE) == IOConstants.O_RDWR;
                sharedMappings.add(emulator, file, writable, offset, addr, (int) aligned);
            }
        } else if (!reserved) {
            backend.mem_map(addr, aligned, prot);
        }
        if (mMapListener != null) {
            mMapListener.onMap(addr, aligned, prot);
        }
        MemoryMap map = reserved ? MemoryMap.reserve(addr, aligned) : new MemoryMap(addr, aligned, prot, file == null && (flags & MAP_SHARED) == 0);
        if (memoryMap.put(addr, map) != null) {
            log.warn("mmap2 replace exists memory map addr=0x{}", Long.toHexString(addr));
        }
        if (log.isDebugEnabled()) {
            log.debug("mmap2 addr=0x{}, mmapBaseAddress=0x{}, start=0x{}, flags=0x{}, fd={}, offset={}, aligned={}, LR={}", Long.toHexString(addr), Long.toHexString(mmapBaseAddress), Long.toHexString(start), Integer.toHexString(flags), fd, offset, aligned, emulator.getContext().getLRPointer());
        }
        return addr;
    }

    @Override
    protected void beforeUnmap(long begin, long end) {
        ((AndroidSyscallHandler) syscallHandler).sharedMappings.unmap(begin, end);
    }

    private Pointer errno;

    private int lastErrno;
    private int syscallErrno;

    @Override
    public int getLastErrno() {
        return lastErrno;
    }

    /**
     * @return the errno set since the last time this was asked, 0 for none
     */
    final int takeSyscallErrno() {
        int errno = syscallErrno;
        syscallErrno = 0;
        return errno;
    }

    @Override
    public void setErrno(int errno) {
        this.lastErrno = errno;
        this.syscallErrno = errno;
        Task task = emulator.get(Task.TASK_KEY);
        if (task != null && task.setErrno(emulator, errno)) {
            return;
        }
        this.errno.setInt(0, errno);
    }

    @Override
    public String getMaxLengthLibraryName() {
        return maxSoName;
    }

    @Override
    public long getMaxSizeOfLibrary() {
        return maxSizeOfSo;
    }

    @Override
    public Collection<Module> getLoadedModules() {
        return new ArrayList<>(modules.values());
    }
}
