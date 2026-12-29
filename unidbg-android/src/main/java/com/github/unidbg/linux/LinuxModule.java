package com.github.unidbg.linux;

import com.github.unidbg.Alignment;
import com.github.unidbg.Emulator;
import com.github.unidbg.InitCalls;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.memory.MemRegion;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.InitFunction;
import com.github.unidbg.spi.InitFunctionFilter;
import com.github.unidbg.spi.LibraryFile;
import com.github.unidbg.utils.Inspector;
import com.github.unidbg.virtualmodule.VirtualSymbol;
import com.sun.jna.Pointer;
import net.fornwall.jelf.ArmExIdx;
import net.fornwall.jelf.ElfDynamicStructure;
import net.fornwall.jelf.ElfException;
import net.fornwall.jelf.ElfFile;
import net.fornwall.jelf.ElfSection;
import net.fornwall.jelf.ElfSymbol;
import net.fornwall.jelf.GnuEhFrameHeader;
import net.fornwall.jelf.MemoizedObject;
import net.fornwall.jelf.SymbolLocator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

public class LinuxModule extends Module {

    private static final Logger log = LoggerFactory.getLogger(LinuxModule.class);

    static LinuxModule createVirtualModule(String name, final Map<String, UnidbgPointer> symbols, Emulator<?> emulator) {
        if (symbols.isEmpty()) {
            throw new IllegalArgumentException("symbols is empty");
        }

        List<UnidbgPointer> list = new ArrayList<>(symbols.values());
        list.sort((o1, o2) -> (int) (o1.peer - o2.peer));
        UnidbgPointer first = list.get(0);
        UnidbgPointer last = list.get(list.size() - 1);
        Alignment alignment = ARM.align(first.peer, last.peer - first.peer, emulator.getPageSize());
        final long base = alignment.address;
        final long size = alignment.size;

        if (log.isDebugEnabled()) {
            log.debug("createVirtualModule first=0x{}, last=0x{}, base=0x{}, size=0x{}", Long.toHexString(first.peer), Long.toHexString(last.peer), Long.toHexString(base), Long.toHexString(size));
        }

        LinuxModule module = new LinuxModule(0, base, base, size, name, null,
                Collections.emptyList(), Collections.emptyList(),
                Collections.emptyMap(), Collections.emptyList(),
                null, null, null, null, null, null,
                null, null, null) {
            @Override
            public Symbol findSymbolByName(String name, boolean withDependencies) {
                return findRegisteredSymbol(name);
            }
            @Override
            public ElfSymbol getELFSymbolByName(String name) {
                return null;
            }
            @Override
            public boolean isVirtual() {
                return true;
            }
        };
        for (Map.Entry<String, UnidbgPointer> entry : symbols.entrySet()) {
            module.registerSymbol(entry.getKey(), entry.getValue().peer);
        }
        return module;
    }

    private final SymbolLocator dynsym;
    private final List<ModuleSymbol> unresolvedSymbol;
    public final List<InitFunction> initFunctionList;
    public final MemoizedObject<ArmExIdx> armExIdx;
    public final MemoizedObject<GnuEhFrameHeader> ehFrameHeader;
    private final ElfSection symbolTableSection;
    public final ElfFile elfFile;
    public final ElfDynamicStructure dynamicStructure;
    private final long headersAddress;
    private final long virtualBase;
    private final InitFunctionFilter initFunctionFilter;
    final ThreadLocals.Segment threadLocalSegment;
    private final AndroidElfLoader loader;

    /**
     * @param headersAddress of the program headers
     * @param virtualBase    where its first segment starts
     */
    LinuxModule(long headersAddress, long virtualBase, long base, long size, String name, SymbolLocator dynsym,
                List<ModuleSymbol> unresolvedSymbol, List<InitFunction> initFunctionList, Map<String, Module> neededLibraries, List<MemRegion> regions,
                MemoizedObject<ArmExIdx> armExIdx, MemoizedObject<GnuEhFrameHeader> ehFrameHeader,
                ElfSection symbolTableSection, ElfFile elfFile, ElfDynamicStructure dynamicStructure, LibraryFile libraryFile,
                InitFunctionFilter initFunctionFilter, ThreadLocals.Segment threadLocalSegment, AndroidElfLoader loader) {
        super(name, base, size, neededLibraries, regions, libraryFile);

        this.headersAddress = headersAddress;
        this.virtualBase = virtualBase;
        this.dynsym = dynsym;
        this.unresolvedSymbol = unresolvedSymbol;
        this.initFunctionList = initFunctionList;
        this.armExIdx = armExIdx;
        this.ehFrameHeader = ehFrameHeader;
        this.symbolTableSection = symbolTableSection;
        this.elfFile = elfFile;
        this.dynamicStructure = dynamicStructure;
        this.initFunctionFilter = initFunctionFilter;
        this.threadLocalSegment = threadLocalSegment;
        this.loader = loader;
    }

    public long getHeadersAddress() {
        return headersAddress;
    }

    @Override
    public long getBaseHeader() {
        return virtualBase;
    }

    /**
     * @return for a function that a resolver picks the one it picked, and for a thread local variable that of the thread
     * that runs
     */
    long getAddress(ElfSymbol symbol) {
        switch (symbol.getType()) {
            case ElfSymbol.STT_GNU_IFUNC:
                return getPickedFunction(symbol.value);
            case ElfSymbol.STT_TLS:
                return loader.getThreadLocals().getAddress(threadLocalSegment, symbol.value);
            default:
                return base + symbol.value;
        }
    }

    /**
     * @return for a function that a resolver picks the resolver: it is what the library has there, and does not run for this
     */
    private Symbol createSymbolInFile(ElfSymbol symbol) throws IOException {
        return symbol.getType() == ElfSymbol.STT_GNU_IFUNC ? new VirtualSymbol(symbol.getName(), this, base + symbol.value) : new LinuxSymbol(this, symbol);
    }

    private final Map<Long, Long> pickedFunctions = new HashMap<>();

    /**
     * @param resolver the offset of the function that returns the address of the one to use
     */
    long getPickedFunction(long resolver) {
        Long function = pickedFunctions.get(resolver);
        if (function == null) {
            function = loader.callResolver(this, resolver);
            pickedFunctions.put(resolver, function);
        }
        return function;
    }

    @Override
    public int virtualMemoryAddressToFileOffset(long offset) {
        try {
            return (int) elfFile.virtualMemoryAddrToFileOffset(offset);
        } catch (ElfException e) {
            return -1;
        } catch (IOException e) {
            throw new IllegalStateException("virtualMemoryAddressToFileOffset offset=0x" + Long.toHexString(offset));
        }
    }

    void callInitFunction(Emulator<?> emulator, boolean mustCallInit) {
        if (!mustCallInit && isSymbolMissing()) {
            return;
        }
        initialized = true;
        initSkipped = false;

        InitCalls calls = new InitCalls(emulator);
        calls.add(this, initFunctionFilter, takeInitFunctions());
        calls.run();
    }

    private boolean isSymbolMissing() {
        for (ModuleSymbol moduleSymbol : unresolvedSymbol) {
            log.info("[{}]{} symbol is missing before init relocationAddr={}", name, moduleSymbol.getSymbolName(), moduleSymbol.getRelocationAddr());
        }
        return !unresolvedSymbol.isEmpty();
    }

    private boolean initSkipped;

    /**
     * Has neither its init functions nor its destructors run.
     */
    void skipInitFunctions() {
        initSkipped = !initialized;
        initFunctionList.clear();
    }

    /**
     * As with the linker of Android they count as called from now on: one of them may load a library that needs this one.
     */
    private List<InitFunction> takeInitFunctions() {
        List<InitFunction> list = new ArrayList<>(initFunctionList);
        initFunctionList.clear();
        return list;
    }

    /**
     * @return what dlopen has to call, in this order: first the init functions of the libraries this one needs
     */
    public InitCalls takeInitCalls(Emulator<?> emulator) {
        InitCalls calls = new InitCalls(emulator);
        takeInitCalls(calls, new HashSet<>());
        return calls;
    }

    private void takeInitCalls(InitCalls calls, Set<Module> visited) {
        if (!visited.add(this)) {
            return;
        }
        for (Module needed : getNeededLibraries()) {
            ((LinuxModule) needed).takeInitCalls(calls, visited);
        }
        if (isSymbolMissing()) {
            return;
        }
        initialized = !initSkipped;
        calls.add(this, initFunctionFilter, takeInitFunctions());
    }

    /**
     * The linker skips both numbers in the array.
     */
    static boolean isFunction(Emulator<?> emulator, long address) {
        return address != 0 && (emulator.is64Bit() ? address : (int) address) != -1;
    }

    /**
     * Whether the init functions were called: the destructors are not without them.
     */
    private boolean initialized;

    /**
     * @return the addresses of the destructors to call before the library goes, in this order
     */
    public List<Long> takeFiniAddresses(Emulator<?> emulator) {
        if (!initialized) {
            return Collections.emptyList();
        }
        initialized = false;
        List<Long> list = new ArrayList<>();
        int pointerSize = emulator.getPointerSize();
        for (long offset = dynamicStructure.getFiniArraySize() - pointerSize; offset >= 0; offset -= pointerSize) {
            UnidbgPointer entry = UnidbgPointer.pointer(emulator, base + dynamicStructure.getFiniArrayOffset() + offset);
            list.add(UnidbgPointer.nativeValue(Objects.requireNonNull(entry).getPointer(0)));
        }
        list.add(dynamicStructure.getFini() == 0 ? 0 : base + dynamicStructure.getFini());
        list.removeIf(address -> !isFunction(emulator, address));
        return list;
    }

    private LinkerNamespace namespace;
    private LinuxModule groupRoot;
    private boolean global;

    void setNamespace(LinkerNamespace namespace) {
        this.namespace = namespace;
    }

    /**
     * @return null for a library of the system
     */
    LinkerNamespace getNamespace() {
        return namespace;
    }

    /**
     * @param root the library that this one was loaded with, which is there first
     */
    void setGroupRoot(LinuxModule root) {
        if (groupRoot == null) {
            groupRoot = root;
        }
    }

    LinuxModule getGroupRoot() {
        return groupRoot;
    }

    /**
     * Has the symbols for every library of its namespace.
     */
    void setGlobal() {
        global = true;
    }

    boolean isGlobal() {
        return global;
    }

    private boolean permanent;
    private boolean unused;

    /**
     * The library stays when nobody has a reference to it any longer.
     */
    void setPermanent() {
        permanent = true;
    }

    /**
     * Gives a reference back.
     *
     * @return whether it was the last one, and the library has to go
     */
    boolean release() {
        if (permanent || unused || isVirtual() || decrementReferenceCount() > 0) {
            return false;
        }
        unused = true;
        return true;
    }

    /**
     * Writes the last fields of dl_phdr_info, those about thread local variables: dlpi_tls_modid and dlpi_tls_data.
     */
    public void writeThreadLocals(UnidbgPointer info) {
        info.setLong(0, threadLocalSegment == null ? 0 : threadLocalSegment.id);
        info.setPointer(8, threadLocalSegment == null ? null : loader.getThreadLocals().findBlock(threadLocalSegment));
    }

    /**
     * @return the path that the linker knows the library by
     */
    String getLinkerPath(Emulator<?> emulator) {
        LibraryFile file = getLibraryFile();
        return file instanceof GuestLibraryFile || file instanceof SystemProgram ? file.getPath() : file != null ? file.getMapRegionName() : "/system/" + (emulator.is64Bit() ? "lib64/" : "lib/") + name;
    }

    private long sharedObject;

    /**
     * @param sharedObject the address of what the linker of Android 16 has of the library, see {@link SharedObjects}
     */
    void setSharedObject(long sharedObject) {
        this.sharedObject = sharedObject;
    }

    /**
     * @return 0 without one
     */
    long getSharedObject() {
        return sharedObject;
    }

    private UnidbgPointer pathMemory;

    /**
     * @return what dladdr and dl_iterate_phdr call the library: since Android 5 its path
     */
    public UnidbgPointer createPathMemory(Emulator<?> emulator) {
        if (((AndroidElfLoader) emulator.getMemory()).getDynamicLinker().goesByName()) {
            return createPathMemory(emulator.getSvcMemory());
        }
        if (pathMemory == null) {
            String path = getLinkerPath(emulator);
            byte[] data = (path + '\0').getBytes(StandardCharsets.UTF_8);
            pathMemory = emulator.getSvcMemory().allocate(data.length, "LinuxModule.path: " + path);
            pathMemory.write(data);
        }
        return pathMemory;
    }

    public List<ModuleSymbol> getUnresolvedSymbol() {
        return unresolvedSymbol;
    }

    final List<ModuleSymbol> resolvedSymbols = new ArrayList<>();
    private final Map<Long, ImportedSymbol> importedSymbolsByRelocationAddress = new HashMap<>();

    void registerImportedSymbol(long relocationAddress, String moduleName, String symbolName, long targetAddress) {
        if (relocationAddress != 0 && symbolName != null && !symbolName.isEmpty()) {
            importedSymbolsByRelocationAddress.put(relocationAddress, new ImportedSymbol(relocationAddress, moduleName, symbolName, targetAddress));
        }
    }

    @Override
    public Symbol findSymbolByName(String name, boolean withDependencies) {
        try {
            ElfSymbol elfSymbol = dynsym.getELFSymbolByName(name);
            if (elfSymbol != null && !elfSymbol.isUndef()) {
                return new LinuxSymbol(this, elfSymbol);
            }

            Symbol registered = findRegisteredSymbol(name);
            if (registered != null) {
                return registered;
            }

            if (withDependencies) {
                return findDependencySymbolByName(name);
            }
            return null;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * @param version null for the default one
     * @return null when the library itself does not have it
     */
    Symbol findSymbol(String name, String version) {
        try {
            ElfSymbol elfSymbol = getELFSymbolByName(name, version);
            return elfSymbol != null && !elfSymbol.isUndef() ? new LinuxSymbol(this, elfSymbol) : findRegisteredSymbol(name);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public ElfSymbol getELFSymbolByName(String name) throws IOException {
        return dynsym.getELFSymbolByName(name);
    }

    /**
     * @param version null for the default one
     */
    final ElfSymbol getELFSymbolByName(String name, String version) throws IOException {
        return dynsym == null ? null : dynsym.getELFSymbolByName(name, version);
    }

    @Override
    public Symbol findClosestSymbolByAddress(long address, boolean fast) {
        try {
            long soaddr = address - base;
            if (soaddr <= 0) {
                return null;
            }
            ElfSymbol elfSymbol = dynsym == null ? null : dynsym.getELFSymbolByAddr(soaddr);
            if (symbolTableSection != null && elfSymbol == null) {
                elfSymbol = symbolTableSection.getELFSymbolByAddr(soaddr);
            }
            Symbol symbol = null;
            if (elfSymbol != null) {
                symbol = createSymbolInFile(elfSymbol);
            }
            long entry = base + entryPoint;
            if (entryPoint != 0 && address >= entry && (symbol == null || entry > symbol.getAddress())) { // A library has no entry point: 0
                symbol = new VirtualSymbol("start", this, entry);
            }
            return symbol;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public int callEntry(Emulator<?> emulator, String... args) {
        if (entryPoint <= 0) {
            throw new IllegalStateException("Invalid entry point");
        }

        Memory memory = emulator.getMemory();
        final UnidbgPointer stack = memory.allocateStack(0);

        List<String> arguments = new ArrayList<>();
        arguments.add(emulator.getProcessName());
        if (args != null) {
            Collections.addAll(arguments, args);
        }
        ((AndroidElfLoader) memory).setArguments(arguments.toArray(new String[0]));

        int argc = arguments.size();
        List<Pointer> argv = new ArrayList<>();
        for (String argument : arguments) {
            argv.add(memory.writeStackString(argument));
        }

        byte[] auxv = ((AndroidElfLoader) memory).getAuxv();
        // argc and argv, no environment, and the NULL that each of the two lists ends with: the program starts at a multiple of 16
        int size = (1 + argc + 1 + 1) * emulator.getPointerSize() + auxv.length;
        memory.allocateStack((int) ((memory.allocateStack(0).peer - size) & 15));

        Pointer auxvPointer = memory.allocateStack(auxv.length);
        assert auxvPointer != null;
        auxvPointer.write(0, auxv, 0, auxv.length);

        Pointer envPointer = memory.allocateStack(emulator.getPointerSize());
        assert envPointer != null;
        envPointer.setPointer(0, null);

        Pointer pointer = memory.allocateStack(emulator.getPointerSize());
        assert pointer != null;
        pointer.setPointer(0, null); // NULL-terminated argv

        Collections.reverse(argv);
        for (Pointer arg : argv) {
            pointer = memory.allocateStack(emulator.getPointerSize());
            assert pointer != null;
            pointer.setPointer(0, arg);
        }

        UnidbgPointer kernelArgumentBlock = memory.allocateStack(emulator.getPointerSize());
        assert kernelArgumentBlock != null;
        kernelArgumentBlock.setPointer(0, UnidbgPointer.pointer(emulator, argc));

        if (log.isDebugEnabled()) {
            UnidbgPointer sp = memory.allocateStack(0);
            byte[] data = sp.getByteArray(0, (int) (stack.peer - sp.peer));
            Inspector.inspect(data, "kernelArgumentBlock=" + kernelArgumentBlock + ", envPointer=" + envPointer + ", auxvPointer=" + auxvPointer);
        }

        return emulator.eEntry(base + entryPoint, kernelArgumentBlock.peer).intValue();
    }

    @Override
    public Number callFunction(Emulator<?> emulator, long offset, Object... args) {
        return emulateFunction(emulator, base + offset, args);
    }

    @Override
    public String getPath() {
        return name;
    }

    final Map<String, Long> hookMap = new HashMap<>();

    @Override
    public void registerSymbol(String symbolName, long address) {
        hookMap.put(symbolName, address);
    }

    final Symbol findRegisteredSymbol(String name) {
        Long address = hookMap.get(name);
        return address == null ? null : new VirtualSymbol(name, this, address);
    }

    @Override
    public java.util.Collection<Symbol> getExportedSymbols() {
        try {
            net.fornwall.jelf.ElfSection section = elfFile.getDynamicSymbolTableSection();
            if (section == null) {
                return java.util.Collections.emptyList();
            }
            List<Symbol> result = new ArrayList<>();
            for (int i = 0; i < section.getNumberOfSymbols(); i++) {
                ElfSymbol elfSym = section.getELFSymbol(i);
                if (elfSym != null && !elfSym.isUndef() && elfSym.getName() != null && !elfSym.getName().isEmpty() &&
                        elfSym.getType() != ElfSymbol.STT_TLS) { // no address of the library
                    result.add(createSymbolInFile(elfSym));
                }
            }
            return result;
        } catch (IOException e) {
            return java.util.Collections.emptyList();
        }
    }

    @Override
    public Collection<ImportedSymbol> getImportedSymbols() {
        return Collections.unmodifiableCollection(importedSymbolsByRelocationAddress.values());
    }

    @Override
    public ImportedSymbol findImportedSymbolByRelocationAddress(long relocationAddress) {
        return importedSymbolsByRelocationAddress.get(relocationAddress);
    }

    @Override
    public String toString() {
        return "LinuxModule{" +
                "base=0x" + Long.toHexString(base) +
                ", size=" + size +
                ", name='" + name + '\'' +
                '}';
    }
}
