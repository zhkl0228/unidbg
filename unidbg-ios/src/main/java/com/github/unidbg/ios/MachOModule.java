package com.github.unidbg.ios;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Alignment;
import com.github.unidbg.Emulator;
import com.github.unidbg.InitCalls;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.Utils;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.hook.HookListener;
import com.github.unidbg.ios.objc.ObjectiveCProcessor;
import com.github.unidbg.ios.objc.processor.CDObjectiveC2Processor;
import com.github.unidbg.ios.struct.DyldUnwindSections;
import com.github.unidbg.ios.struct.LoadCommand;
import com.github.unidbg.ios.struct.MachHeader;
import com.github.unidbg.ios.struct.MachHeader64;
import com.github.unidbg.ios.struct.SegmentCommand;
import com.github.unidbg.ios.struct.SegmentCommand32;
import com.github.unidbg.ios.struct.SegmentCommand64;
import com.github.unidbg.memory.MemRegion;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.InitFunctionFilter;
import com.github.unidbg.spi.LibraryFile;
import com.github.unidbg.thread.Task;
import com.github.unidbg.utils.Inspector;
import com.github.unidbg.virtualmodule.VirtualSymbol;
import com.github.zhkl0228.demumble.DemanglerFactory;
import com.github.zhkl0228.demumble.GccDemangler;
import com.sun.jna.Pointer;
import io.kaitai.MachO;
import io.kaitai.struct.ByteBufferKaitaiStream;
import io.kaitai.struct.KaitaiStruct;
import org.apache.commons.io.FilenameUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.function.Consumer;
import java.util.function.Supplier;

public class MachOModule extends Module implements com.github.unidbg.ios.MachO {

    final Emulator<?> emulator;
    final MachO machO;
    final MachO.SymtabCommand symtabCommand;
    final MachO.DysymtabCommand dysymtabCommand;
    final ByteBuffer buffer;
    final List<NeedLibrary> lazyLoadNeededList;
    Collection<RunPath> runPaths = Collections.emptyList();
    final Map<String, Module> upwardLibraries;
    final Map<String, Module> exportModules;
    private final String path;
    final MachO.DyldInfoCommand dyldInfoCommand;
    final MachO.LinkeditDataCommand chainedFixups;

    final List<MachOModuleInit> routines;
    final List<MachOModuleInit> initFunctionList;

    public final long machHeader;
    public final long slide;

    boolean indirectSymbolBound;
    boolean lazyPointerProcessed;

    private final Map<String, Symbol> symbolMap = new HashMap<>();
    final Map<String, MachOSymbol> otherSymbols = new HashMap<>();

    private final Logger log;

    final boolean executable;
    final MachOLoader loader;
    final List<HookListener> hookListeners;
    final List<String> ordinalList;

    private final Section fEHFrameSection;
    private final Section fUnwindInfoSection;
    public final Map<String, MachO.SegmentCommand64.Section64> objcSections;

    final Map<String, ExportSymbol> exportSymbols;

    final Segment[] segments;

    private final InitFunctionFilter initFunctionFilter;

    private static final long ARM64E_MASK = 0x7ffffffffffL;

    private long offset2Virtual(long address) {
        for (Segment ph : segments) {
            if (address >= ph.fileOffset && address < (ph.fileOffset + ph.vmSize)) {
                return address + ph.vmAddr - ph.fileOffset;
            }
        }
        throw new UnsupportedOperationException("offset2Virtual address=0x" + Long.toHexString(address));
    }

    private final Section threadLocalSection;
    /** The thread local variables of each thread that used one, those of the main thread under null. */
    private final Map<Task, UnidbgPointer> threadLocals = new WeakHashMap<>();

    /**
     * What the thunk of a thread local variable gives: its address in the current thread. The descriptor holds the thunk,
     * a key, which is not used here, and the offset of the variable.
     */
    final long getThreadLocal(UnidbgPointer descriptor) {
        Task task = emulator.get(Task.TASK_KEY);
        Task thread = task == null || task.isMainThread() ? null : task;
        UnidbgPointer variables = threadLocals.get(thread);
        if (variables == null) {
            byte[] initial = emulator.getBackend().mem_read(base + threadLocalSection.addr, threadLocalSection.size);
            variables = emulator.getMemory().malloc(initial.length, true).getPointer();
            variables.write(initial);
            threadLocals.put(thread, variables);
        }
        return variables.peer + descriptor.getLong(16);
    }

    final List<FixupChains.LazyFixup> unbindTargets = new ArrayList<>();

    final void onLoadNewModule(MachOModule module) {
        // A dependency is found by its name too: its path may start with @rpath
        boolean containsOrdinal = ordinalList.stream().anyMatch(path -> path.equals(module.path) || FilenameUtils.getName(path).equals(module.name));
        unbindTargets.removeIf(fixup -> (containsOrdinal || fixup.isFlatLookup()) && fixup.fixup(emulator));
        log.debug("onLoadNewModule: {}, containsOrdinal={}, unbindTargetSize={}", module, containsOrdinal, unbindTargets.size());
    }

    @Override
    public final int virtualMemoryAddressToFileOffset(long address) {
        if (segments == null) {
            throw new UnsupportedOperationException();
        }
        boolean isPACCodePointer = (address & (3L << 62)) != 0;
        address &= ARM64E_MASK;

        if (isPACCodePointer) {
            long lower32Mask = -1L >>> 32;
            address = offset2Virtual(lower32Mask & address);
        }

        for (Segment ph : segments) {
            if (address >= ph.vmAddr && address < (ph.vmAddr + ph.vmSize)) {
                long ret = calcFileOffset(address, ph);
                return (int) ret;
            }
        }
        throw new IllegalStateException("Cannot find segment for address: 0x" + Long.toHexString(address));
    }

    private static long calcFileOffset(long address, Segment ph) {
        long relativeOffset = address - ph.vmAddr;
        if (relativeOffset >= ph.fileSize)
            throw new IllegalStateException("Can not convert virtual memory address 0x" + Long.toHexString(address) + " to file offset -" + " found segment " + ph
                    + " but address maps to memory outside file range");
        long ret = ph.fileOffset + relativeOffset;
        if ((ret >> 33L) != 0) {
            throw new IllegalStateException("ret=0x" + Long.toHexString(ret));
        }
        return ret;
    }

    private final List<MachOModuleInit> allInitFunctionList;

    static long computeSlide(Emulator<?> emulator, long machHeader) {
        Pointer pointer = UnidbgPointer.pointer(emulator, machHeader);
        assert pointer != null;
        MachHeader header = emulator.is32Bit() ? new MachHeader(pointer) : new MachHeader64(pointer);
        header.unpack();
        Pointer loadPointer = pointer.share(header.size());
        for (int i = 0; i < header.ncmds; i++) {
            LoadCommand loadCommand = new LoadCommand(loadPointer);
            loadCommand.unpack();
            if (loadCommand.type == io.kaitai.MachO.LoadCommandType.SEGMENT.id() ||
                    loadCommand.type == MachO.LoadCommandType.SEGMENT_64.id()) {
                SegmentCommand segmentCommand = emulator.is64Bit() ? new SegmentCommand64(loadPointer) : new SegmentCommand32(loadPointer);
                segmentCommand.unpack();

                if ("__TEXT".equals(segmentCommand.getSegName())) {
                    return (machHeader - segmentCommand.getVmAddress());
                }
            }
            loadPointer = loadPointer.share(loadCommand.size);
        }
        return 0;
    }

    MachOModule(MachO machO, String name, long base, long size, Map<String, Module> neededLibraries, List<MemRegion> regions,
                MachO.SymtabCommand symtabCommand, MachO.DysymtabCommand dysymtabCommand, ByteBuffer buffer,
                List<NeedLibrary> lazyLoadNeededList, Map<String, Module> upwardLibraries, Map<String, Module> exportModules,
                String path, Emulator<?> emulator, MachO.DyldInfoCommand dyldInfoCommand, MachO.LinkeditDataCommand chainedFixups, MachO.LinkeditDataCommand exportsTrie, ProgramArguments program, UnidbgPointer vars,
                long machHeader, boolean executable, MachOLoader loader, List<HookListener> hookListeners, List<String> ordinalList,
                Section fEHFrameSection, Section fUnwindInfoSection, Section threadLocalSection,
                Map<String, MachO.SegmentCommand64.Section64> objcSections,
                Segment[] segments, LibraryFile libraryFile, InitFunctionFilter initFunctionFilter) {
        super(name, base, size, neededLibraries, regions, libraryFile);
        this.emulator = emulator;
        this.machO = machO;
        this.symtabCommand = symtabCommand;
        this.dysymtabCommand = dysymtabCommand;
        this.buffer = buffer;
        this.lazyLoadNeededList = lazyLoadNeededList;
        this.upwardLibraries = upwardLibraries;
        this.exportModules = exportModules;
        this.path = path;
        this.dyldInfoCommand = dyldInfoCommand;
        this.chainedFixups = chainedFixups;
        this.program = program;
        this.vars = vars;
        this.machHeader = machHeader;
        this.slide = machHeader == 0 ? 0 : computeSlide(emulator, machHeader);
        this.executable = executable;
        this.loader = loader;
        this.hookListeners = hookListeners;
        this.ordinalList = ordinalList;
        this.fEHFrameSection = fEHFrameSection;
        this.fUnwindInfoSection = fUnwindInfoSection;
        this.threadLocalSection = threadLocalSection;
        this.objcSections = objcSections;
        this.segments = segments;
        this.initFunctionFilter = initFunctionFilter;

        this.log = LoggerFactory.getLogger("com.github.unidbg.ios." + name);
        this.routines = machO == null ? Collections.emptyList() : parseRoutines(machO);
        this.initFunctionList = machO == null ? Collections.emptyList() : parseInitFunction(machO);
        List<MachOModuleInit> allInitFunctionList = new ArrayList<>(routines.size() + initFunctionList.size());
        allInitFunctionList.addAll(routines);
        allInitFunctionList.addAll(initFunctionList);
        this.allInitFunctionList = Collections.unmodifiableList(allInitFunctionList);

        if (log.isDebugEnabled()) {
            log.debug("allInitFunctionList={}", allInitFunctionList);
        }

        if (machO == null) {
            exportSymbols = Collections.emptyMap();
            return;
        }

        if (exportsTrie != null) {
            exportSymbols = processExportNode(log, exportsTrie.dataOff(), exportsTrie.dataSize(), buffer);
        } else if (dyldInfoCommand != null) {
            exportSymbols = processExportNode(log, dyldInfoCommand.exportOff(), dyldInfoCommand.exportSize(), buffer);
        } else {
            exportSymbols = Collections.emptyMap();
        }

        if (symtabCommand != null) {
            ByteBuffer strings = buffer.duplicate();
            strings.limit((int) (symtabCommand.strOff() + symtabCommand.strSize()));
            strings.position((int) symtabCommand.strOff());
            ByteBuffer strBuffer = strings.slice();
            try (ByteBufferKaitaiStream io = new ByteBufferKaitaiStream(strBuffer)) {
                for (MachO.SymtabCommand.Nlist nlist : readSymbols()) {
                    int type = nlist.type() & N_TYPE;
                    if (nlist.un() == 0) {
                        continue;
                    }

                    boolean isWeakDef = (nlist.desc() & N_WEAK_DEF) != 0;
                    boolean isThumb = (nlist.desc() & N_ARM_THUMB_DEF) != 0;
                    strBuffer.position((int) nlist.un());
                    String symbolName = new String(io.readBytesTerm(0, false, true, true), StandardCharsets.US_ASCII);
                    MachOSymbol symbol = new MachOSymbol(this, nlist, symbolName);
                    if ((type == N_SECT || type == N_ABS) && (nlist.type() & N_STAB) == 0) {
                        // Only an external symbol is an export: a static function may have the same name. With an exports
                        // trie the symbols that are not exported can be found by name too. The local ones come first in
                        // the symbol table, so an export of the same name replaces them
                        boolean findable = exportsTrie != null || exportSymbols.isEmpty() || isDispatchClass(symbolName);
                        ExportSymbol exportSymbol = (nlist.type() & N_EXT) == 0 ? null : exportSymbols.remove(symbolName);
                        if (findable || exportSymbol != null) {
                            if (log.isDebugEnabled()) {
                                log.debug("nlist un=0x{}, symbolName={}, type=0x{}, isWeakDef={}, isThumb={}, value=0x{}", Long.toHexString(nlist.un()), symbolName, Long.toHexString(nlist.type()), isWeakDef, isThumb, Long.toHexString(nlist.value()));
                            }

                            if (exportSymbol != null && symbol.getAddress() == exportSymbol.getOtherWithBase()) {
                                if (log.isDebugEnabled()) {
                                    log.debug("nlist un=0x{}, symbolName={}, value=0x{}, address=0x{}, other=0x{}", Long.toHexString(nlist.un()), symbolName, Long.toHexString(nlist.value()), Long.toHexString(exportSymbol.getValue()), Long.toHexString(exportSymbol.getOtherWithBase()));
                                }
                                if (symbolMap.put(symbolName, exportSymbol) != null) {
                                    log.warn("Replace exist symbol: {}, exportSymbol={}", symbolName, exportSymbol);
                                }
                            } else {
                                Symbol old = symbolMap.put(symbolName, symbol);
                                if (old != null && !old.equals(symbol)) {
                                    GccDemangler demangler = DemanglerFactory.createDemangler();
                                    Logger log = LoggerFactory.getLogger(AbstractEmulator.class);
                                    if (log.isDebugEnabled()) {
                                        this.log.warn("Replace exist symbol: {}, demangledSymbol={}, old=0x{}, symbol=0x{}, path={}", symbolName, demangler.demangle(symbolName), Long.toHexString(old.getAddress()), Long.toHexString(symbol.getAddress()), path);
                                    } else {
                                        this.log.debug("Replace exist symbol: {}, demangledSymbol={}, old=0x{}, symbol=0x{}, path={}", symbolName, demangler.demangle(symbolName), Long.toHexString(old.getAddress()), Long.toHexString(symbol.getAddress()), path);
                                    }
                                }
                            }
                        } else {
                            if (log.isDebugEnabled()) {
                                log.debug("nlist FILTER un=0x{}, symbolName={}, type=0x{}, isWeakDef={}, isThumb={}, value=0x{}", Long.toHexString(nlist.un()), symbolName, Long.toHexString(nlist.type()), isWeakDef, isThumb, Long.toHexString(nlist.value()));
                            }
                        }
                    } else if (type == N_INDR) {
                        strBuffer.position(nlist.value().intValue());
                        String indirectSymbol = new String(io.readBytesTerm(0, false, true, true), StandardCharsets.US_ASCII);
                        if (!symbolName.equals(indirectSymbol)) {
                            log.debug("nlist same indirect symbolName={}, indirectSymbol={}", symbolName, indirectSymbol);
                            if (symbolMap.put(symbolName, new IndirectSymbol(symbolName, this, indirectSymbol)) != null) {
                                log.warn("Replace exist symbol: {}, indirectSymbol={}", symbolName, indirectSymbol);
                            }
                        } else {
                            log.debug("nlist indirect symbolName={}, indirectSymbol={}", symbolName, indirectSymbol);
                        }
                    } else {
                        log.debug("nlist isWeakDef={}, isThumb={}, type={}, symbolName={}", isWeakDef, isThumb, type, symbolName);
                        otherSymbols.put(symbolName, symbol);
                    }
                }
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        }
    }

    /**
     * Whether it is one of the classes that libdispatch exports since iOS 10, as the overlay of Swift needs them.
     */
    private boolean isDispatchClass(String symbolName) {
        return "libdispatch.dylib".equals(name) && symbolName.startsWith("_OBJC_CLASS_$_OS_dispatch_");
    }

    public boolean hasWeakDefines() {
        return machO != null && (machO.header().flags() & com.github.unidbg.ios.MachO.MH_WEAK_DEFINES) != 0;
    }

    @Override
    public int callEntry(Emulator<?> emulator, String... args) {
        if (entryPoint <= 0) {
            throw new IllegalStateException("Invalid entry point");
        }

        ProgramArguments arguments = loader.createMainArguments(this, args);
        return emulateFunction(emulator, machHeader + entryPoint, arguments.argc, arguments.argv, arguments.envp, arguments.apple).intValue();
    }

    private boolean initialized;

    /**
     * Initializes this module after the libraries that it needs, each of them once.
     *
     * @param initializer gets every module that has to be initialized
     */
    final void initialize(Consumer<MachOModule> initializer) {
        if (initialized || isVirtual()) {
            return;
        }
        initialized = true;
        for (Module module : neededLibraries.values().toArray(new Module[0])) {
            ((MachOModule) module).initialize(initializer);
        }
        initializer.accept(this);
    }

    /**
     * Warns of functions that were not called because a symbol is missing. A device does not load such a library.
     */
    final void checkInitialized() {
        if (!initialized && !(routines.isEmpty() && initFunctionList.isEmpty())) {
            LoggerFactory.getLogger(MachOModule.class).warn("The initializers of {} are not called unless forceCallInit is true: these symbols are not bound: {}", name, symbolNotBound);
        }
    }

    final void callInitFunctions(Emulator<?> emulator) {
        if (loader.executableModule == null) {
            vars.setPointer(0, UnidbgPointer.pointer(emulator, machHeader)); // _NSGetMachExecuteHeader
        }
        log.debug("callInitFunctions name={}", name);
        createInitCalls(emulator).run();
    }

    private InitCalls createInitCalls(Emulator<?> emulator) {
        InitCalls calls = new InitCalls(emulator);
        for (List<MachOModuleInit> functions : Arrays.asList(routines, initFunctionList)) {
            calls.add(this, initFunctionFilter, functions);
            functions.clear();
        }
        return calls;
    }

    /**
     * Takes the functions that initialize this module, for a guest that calls them itself.
     *
     * @return gives the next one when the one before has returned, null when there is no other: the function and its arguments (int argc, const char* argv[], const char* envp[], const char* apple[], const struct ProgramVars* vars)
     */
    final Supplier<long[]> takeInitCalls(Emulator<?> emulator) {
        InitCalls calls = createInitCalls(emulator);
        return () -> {
            long address = calls.next();
            return address == 0 ? null : new long[]{address, program.argc, program.argv.peer, program.envp.peer, program.apple.peer, vars.peer};
        };
    }

    private void processExportNode(Logger log, ByteBuffer buffer, byte[] cummulativeString, int curStrOffset, Map<String, ExportSymbol> map) {
        final int terminalSize = Utils.readULEB128(buffer).intValue();

        if (terminalSize != 0) {
            buffer.mark();
            int flags = Utils.readULEB128(buffer).intValue();
            long address;
            long other;
            String importName;
            if ((flags & EXPORT_SYMBOL_FLAGS_REEXPORT) != 0) {
                address = 0;
                other = Utils.readULEB128(buffer).longValue();
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                byte b;
                while ((b = buffer.get()) != 0) {
                    baos.write(b);
                }
                importName = baos.toString();
            } else {
                address = Utils.readULEB128(buffer).longValue();
                if((flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER) != 0) {
                    other = Utils.readULEB128(buffer).longValue();
                } else {
                    other = 0;
                }
                importName = null;
            }
            String symbolName = new String(cummulativeString, 0, curStrOffset);
            map.put(symbolName, new ExportSymbol(symbolName, address, this, other, flags, importName));
            if (log.isDebugEnabled()) {
                log.debug("exportNode symbolName={}, address=0x{}, other=0x{}, importName={}, flags=0x{}", symbolName, Long.toHexString(address), Long.toHexString(other), importName, Integer.toHexString(flags));
            }
            buffer.reset();
            buffer.position(buffer.position() + terminalSize);
        }

        int childrenCount = buffer.get() & 0xff;
        for (int i = 0; i < childrenCount; i++) {
            int edgeStrLen = 0;
            byte b;
            while ((b = buffer.get()) != 0) {
                int index = curStrOffset + edgeStrLen;
                if (index >= cummulativeString.length) {
                    throw new IllegalStateException("index=" + index + ", length=" + cummulativeString.length + ", module=" + path);
                }
                cummulativeString[index] = b;
                ++edgeStrLen;
            }
            cummulativeString[curStrOffset+edgeStrLen] = 0;

            int childNodeOffset = Utils.readULEB128(buffer).intValue();

            ByteBuffer duplicate = buffer.duplicate();
            duplicate.position(childNodeOffset);
            processExportNode(log, duplicate, cummulativeString, curStrOffset+edgeStrLen, map);
        }
    }

    private Map<String, ExportSymbol> processExportNode(Logger log, long offset, long size, ByteBuffer buffer) {
        Map<String, ExportSymbol> map = new HashMap<>();
        if (size > 0) {
            buffer = buffer.duplicate();
            buffer.limit((int) (offset + size));
            buffer.position((int) offset);
            processExportNode(log, buffer.slice(), new byte[0x4000], 0, map);
        }
        return map;
    }

    public final String findSymbolNameByAddress(long address) {
        if (dyldInfoCommand.bindSize() > 0) {
            ByteBuffer buffer = this.buffer.duplicate();
            buffer.limit((int) (dyldInfoCommand.bindOff() + dyldInfoCommand.bindSize()));
            buffer.position((int) dyldInfoCommand.bindOff());
            return findSymbol(buffer.slice(), address);
        } else {
            return null;
        }
    }

    private String findSymbol(ByteBuffer buffer, long findAddress) {
        final List<MemRegion> regions = this.getRegions();
        int segmentIndex;
        long address = this.base;
        long segmentEndAddress = address + this.size;
        String symbolName = null;
        int count;
        int skip;
        boolean done = false;
        while (!done && buffer.hasRemaining()) {
            int b = buffer.get() & 0xff;
            int immediate = b & BIND_IMMEDIATE_MASK;
            int opcode = b & BIND_OPCODE_MASK;
            switch (opcode) {
                case BIND_OPCODE_DONE:
                    done = true;
                    break;
                case BIND_OPCODE_SET_DYLIB_ORDINAL_IMM:
                case BIND_OPCODE_SET_TYPE_IMM:
                    break;
                case BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB:
                case BIND_OPCODE_SET_ADDEND_SLEB:
                    Utils.readULEB128(buffer);
                    break;
                case BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
                    // the special ordinals are negative numbers
                    break;
                case BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM:
                    ByteArrayOutputStream baos = new ByteArrayOutputStream();
                    while ((b = buffer.get()) != 0) {
                        baos.write(b);
                    }
                    symbolName = baos.toString();
                    break;
                case BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
                    segmentIndex = immediate;
                    if (segmentIndex >= regions.size()) {
                        throw new IllegalStateException(String.format("BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB has segment %d which is too large (0..%d)", segmentIndex, regions.size() - 1));
                    }
                    MemRegion region = regions.get(segmentIndex);
                    address = region.begin + Utils.readULEB128(buffer).longValue();
                    segmentEndAddress = region.end;
                    break;
                case BIND_OPCODE_ADD_ADDR_ULEB:
                    address += Utils.readULEB128(buffer).longValue();
                    break;
                case BIND_OPCODE_DO_BIND:
                    if (address >= segmentEndAddress) {
                        throw new IllegalStateException();
                    }
                    if (address == findAddress) {
                        return symbolName;
                    }
                    address += emulator.getPointerSize();
                    break;
                case BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB:
                    if (address >= segmentEndAddress) {
                        throw new IllegalStateException();
                    }
                    if (address == findAddress) {
                        return symbolName;
                    }
                    address += (Utils.readULEB128(buffer).longValue() + emulator.getPointerSize());
                    break;
                case BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED:
                    if (address >= segmentEndAddress) {
                        throw new IllegalStateException();
                    }
                    if (address == findAddress) {
                        return symbolName;
                    }
                    address += ((long) immediate *emulator.getPointerSize() + emulator.getPointerSize());
                    break;
                case BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB:
                    count = Utils.readULEB128(buffer).intValue();
                    skip = Utils.readULEB128(buffer).intValue();
                    for (int i = 0; i < count; i++) {
                        if (address >= segmentEndAddress) {
                            throw new IllegalStateException();
                        }
                        if (address == findAddress) {
                            return symbolName;
                        }
                        address += (skip + emulator.getPointerSize());
                    }
                    break;
                default:
                    throw new IllegalStateException(String.format("bad bind opcode 0x%s in bind info", Integer.toHexString(opcode)));
            }
        }
        return null;
    }

    /**
     * @return the property list with the entitlements in the code signature, or null
     */
    final byte[] getEntitlements() {
        MachO.CsBlob.Entitlement entitlement = (MachO.CsBlob.Entitlement) findSignature(MachO.CsBlob.BlobIndex.CsslotType.ENTITLEMENTS);
        return entitlement == null ? null : entitlement.data();
    }

    /**
     * @return who the code signature says that it is, which is the identifier of the bundle for an app, or null
     */
    final String getSigningIdentifier() {
        MachO.CsBlob.CodeDirectory directory = (MachO.CsBlob.CodeDirectory) findSignature(MachO.CsBlob.BlobIndex.CsslotType.CODE_DIRECTORY);
        return directory == null ? null : directory.ident();
    }

    private KaitaiStruct findSignature(MachO.CsBlob.BlobIndex.CsslotType type) {
        for (MachO.LoadCommand command : machO.loadCommands()) {
            if (command.type() == MachO.LoadCommandType.CODE_SIGNATURE) {
                MachO.CsBlob signature = ((MachO.CodeSignatureCommand) command.body()).codeSignature();
                for (MachO.CsBlob.BlobIndex index : ((MachO.CsBlob.SuperBlob) signature.body()).blobs()) {
                    if (index.type() == type) {
                        return (KaitaiStruct) index.blob().body();
                    }
                }
            }
        }
        return null;
    }

    private List<MachOModuleInit> parseRoutines(MachO machO) {
        List<MachOModuleInit> routines = new ArrayList<>();
        for (MachO.LoadCommand command : machO.loadCommands()) {
            switch (command.type()) {
                case ROUTINES: {
                    MachO.RoutinesCommand routinesCommand = (MachO.RoutinesCommand) command.body();
                    long address = routinesCommand.initAddress();
                    if (log.isDebugEnabled()) {
                        log.debug("parseRoutines address=0x{}", Long.toHexString(address));
                    }
                    routines.add(new MachOModuleInit(this, program, vars, "Routine", base + address, null));
                    break;
                }
                case ROUTINES_64: {
                    MachO.RoutinesCommand64 routinesCommand64 = (MachO.RoutinesCommand64) command.body();
                    long address = routinesCommand64.initAddress();
                    if (log.isDebugEnabled()) {
                        log.debug("parseRoutines64 address=0x{}", Long.toHexString(address));
                    }
                    routines.add(new MachOModuleInit(this, program, vars, "Routine", base + address, null));
                    break;
                }
            }
        }
        return routines;
    }

    private List<MachOModuleInit> parseInitFunction(MachO machO) {
        List<MachOModuleInit> initFunctionList = new ArrayList<>();
        for (MachO.LoadCommand command : machO.loadCommands()) {
            switch (command.type()) {
                case SEGMENT:
                    MachO.SegmentCommand segmentCommand = (MachO.SegmentCommand) command.body();
                    for (MachO.SegmentCommand.Section section : segmentCommand.sections()) {
                        parseInitFunction(initFunctionList, section.flags(), section.size(), section.addr());
                    }
                    break;
                case SEGMENT_64:
                    MachO.SegmentCommand64 segmentCommand64 = (MachO.SegmentCommand64) command.body();
                    for (MachO.SegmentCommand64.Section64 section : segmentCommand64.sections()) {
                        parseInitFunction(initFunctionList, section.flags(), section.size(), section.addr());
                    }
            }
        }
        return initFunctionList;
    }

    private void parseInitFunction(List<MachOModuleInit> initFunctionList, long flags, long size, long sectionAddress) {
        long type = flags & SECTION_TYPE;
        if (type == S_MOD_INIT_FUNC_POINTERS) {
            for (long offset = 0; offset < size; offset += emulator.getPointerSize()) {
                UnidbgPointer pointer = Objects.requireNonNull(UnidbgPointer.pointer(emulator, base + sectionAddress + offset));
                long address = emulator.is32Bit() ? pointer.getInt(0) : pointer.getLong(0);
                log.debug("parseInitFunction pointer={}, address=0x{}", pointer, Long.toHexString(address));
                initFunctionList.add(new MachOModuleInit(this, program, vars, "Init", base + address, pointer));
            }
        } else if (type == S_INIT_FUNC_OFFSETS) {
            for (long offset = 0; offset < size; offset += 4) {
                UnidbgPointer pointer = Objects.requireNonNull(UnidbgPointer.pointer(emulator, base + sectionAddress + offset));
                long address = machHeader + (pointer.getInt(0) & 0xffffffffL);
                log.debug("parseInitFunction pointer={}, function=0x{}", pointer, Long.toHexString(address));
                initFunctionList.add(new MachOModuleInit(this, program, vars, "InitOffset", address, null));
            }
        }
    }

    private final ProgramArguments program;
    private final UnidbgPointer vars;

    final void addDependency(NeedLibrary library, MachOModule module) {
        (library.upward ? upwardLibraries : neededLibraries).put(FilenameUtils.getBaseName(module.name), module);
    }

    @Override
    public Number callFunction(Emulator<?> emulator, long offset, Object... args) {
        return emulateFunction(emulator, base + offset, args);
    }

    /**
     * The symbols of a library in the dyld shared cache can be in another file than the load command that tells of them.
     */
    private List<MachO.SymtabCommand.Nlist> readSymbols() {
        return symtabCommand.symbols(new ByteBufferKaitaiStream(buffer.duplicate()));
    }

    MachOSymbol getSymbolByIndex(int index) {
        ByteBuffer strings = buffer.duplicate();
        strings.limit((int) (symtabCommand.strOff() + symtabCommand.strSize()));
        strings.position((int) symtabCommand.strOff());
        ByteBuffer strBuffer = strings.slice();

        try (ByteBufferKaitaiStream io = new ByteBufferKaitaiStream(strBuffer)) {
            MachO.SymtabCommand.Nlist nlist = readSymbols().get(index);
            strBuffer.position((int) nlist.un());
            String symbolName = new String(io.readBytesTerm(0, false, true, true), StandardCharsets.US_ASCII);
            return new MachOSymbol(this, nlist, symbolName);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    @Override
    public Symbol findSymbolByName(String name, boolean withDependencies) {
        Symbol symbol = findSymbolByNameInternal(name, withDependencies);
        if (symbol != null) {
            if (symbol instanceof IndirectSymbol) {
                IndirectSymbol indirectSymbol = (IndirectSymbol) symbol;
                symbol = indirectSymbol.resolveSymbol();
                if (symbol == null) {
                    log.warn("Resolve indirect symbol failed: name={}, symbolName={}, indirectSymbol={}, neededLibraries={}", this.name, name, indirectSymbol.symbol, neededLibraries.values());
                }
            }
            return symbol;
        } else {
            return null;
        }
    }

    private Symbol findSymbolByNameInternal(String name, boolean withDependencies) {
        Symbol symbol = symbolMap.get(name);
        if (symbol == null) {
            ExportSymbol es = exportSymbols.get(name);
            if (es != null) {
                if (es.isReExport()) {
                    int ordinal = (int) es.getOther();
                    if (ordinal <= ordinalList.size()) {
                        String path = ordinalList.get(ordinal - 1);
                        MachOModule reexportedFrom = loader.modules.get(FilenameUtils.getName(path));
                        if (reexportedFrom != null) {
                            symbol = reexportedFrom.findSymbolByName(es.getImportName(), false);
                        }
                    } else {
                        throw new IllegalStateException("ordinal=" + ordinal);
                    }
                } else {
                    symbol = es;
                }
            }
        }
        if (symbol != null) {
            return symbol;
        }

        if (withDependencies) {
            Set<Module> findSet = new LinkedHashSet<>(loader.getLoadedModules().size());
            findSet.addAll(exportModules.values());
            findSet.addAll(upwardLibraries.values());
            findSet.addAll(neededLibraries.values());
//            findSet.addAll(loader.getLoadedModules());
            for (Module module : findSet) {
                symbol = module.findSymbolByName(name, false);
                if (symbol != null) {
                    return symbol;
                }
            }
        } else {
            for (Module module : exportModules.values()) {
                symbol = module.findSymbolByName(name, false);
                if (symbol != null) {
                    return symbol;
                }
            }
        }

        return null;
    }

    private ObjectiveCProcessor objectiveCProcessor;
    private boolean objectiveCProcessorLoaded;

    /** Read on first use, which takes a while for a large image. Null without ObjC metadata, or when the file holds it in
     * a form not known yet, which is warned about once: the symbol table still names what it can. */
    private ObjectiveCProcessor getObjectiveCProcessor() {
        if (!objectiveCProcessorLoaded) {
            objectiveCProcessorLoaded = true;
            if (!objcSections.isEmpty()) {
                try {
                    objectiveCProcessor = new CDObjectiveC2Processor(this);
                } catch (RuntimeException e) {
                    log.warn("Cannot read the ObjC metadata of {}", name, e);
                }
            }
        }
        return objectiveCProcessor;
    }

    @Override
    public Symbol findClosestSymbolByAddress(long addr, boolean fast) {
        if (isVirtual()) {
            return null;
        }

        long targetAddress = addr - base;
        if (targetAddress == 0) {
            return new ExportSymbol("__dso_handle", addr, this, 0, EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE);
        }
        if (targetAddress < 0) {
            return null;
        }

        List<MachO.SymtabCommand.Nlist> symbols = readSymbols();
        MachO.SymtabCommand.Nlist bestSymbol = null;

        // first walk all global symbols
        for (long i = dysymtabCommand.iExtDefSym(); i < dysymtabCommand.iExtDefSym() + dysymtabCommand.nExtDefSym(); i++) {
            MachO.SymtabCommand.Nlist nlist = symbols.get((int) i);
            if ((nlist.type() & N_TYPE) == N_SECT) {
                if ( bestSymbol == null ) {
                    if ( nlist.value() <= targetAddress ) {
                        bestSymbol = nlist;
                    }
                } else if ( (nlist.value() <= targetAddress) && (bestSymbol.value() < nlist.value()) ) {
                    bestSymbol = nlist;
                }
            }
        }

        // next walk all local symbols
        for (long i = dysymtabCommand.iLocalSym(); i < dysymtabCommand.iLocalSym() + dysymtabCommand.nLocalSym(); i++) {
            MachO.SymtabCommand.Nlist nlist = symbols.get((int) i);
            if ((nlist.type() & N_TYPE) == N_SECT && ((nlist.type() & N_STAB) == 0)) {
                if ( bestSymbol == null ) {
                    if ( nlist.value() <= targetAddress ) {
                        bestSymbol = nlist;
                    }
                } else if ( (nlist.value() <= targetAddress) && (bestSymbol.value() < nlist.value()) ) {
                    bestSymbol = nlist;
                }
            }
        }

        Symbol symbol = null;
        if (bestSymbol != null) {
            ByteBuffer strBuffer = buffer.duplicate();
            strBuffer.limit((int) (symtabCommand.strOff() + symtabCommand.strSize()));
            strBuffer.position((int) symtabCommand.strOff());
            strBuffer = strBuffer.slice();
            strBuffer.position((int) bestSymbol.un());

            try (ByteBufferKaitaiStream io = new ByteBufferKaitaiStream(strBuffer)) {
                String symbolName = new String(io.readBytesTerm(0, false, true, true), StandardCharsets.US_ASCII);
                // strip off leading underscore
                if (symbolName.startsWith("_")) {
                    symbolName = symbolName.substring(1);
                }
                MachOSymbol machOSymbol = new MachOSymbol(this, bestSymbol, symbolName);
                // The symbol of the mach header, which is all a stripped executable keeps, names no code
                if ((machOSymbol.getAddress() & ~1) != machHeader) {
                    symbol = machOSymbol;
                }
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        }

        if (!fast) {
            if (executable) {
                long entry = machHeader + entryPoint;
                if (addr >= entry && (symbol == null || entry > symbol.getAddress())) {
                    symbol = new ExportSymbol("main", entry, this, 0, com.github.unidbg.ios.MachO.EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE);
                }
            }
            for (int i = 0; i < allInitFunctionList.size(); i++) {
                long address = allInitFunctionList.get(i).getAddressInFile();
                if (addr >= address && (symbol == null || address > symbol.getAddress())) {
                    symbol = new ExportSymbol("InitFunc_" + i, address, this, 0, com.github.unidbg.ios.MachO.EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE);
                }
            }
            ObjectiveCProcessor processor = getObjectiveCProcessor();
            if (processor != null) {
                symbol = processor.findObjcSymbol(symbol, targetAddress, this);
            }
        }

        return symbol;
    }

    @Override
    public java.util.Collection<com.github.unidbg.Symbol> getExportedSymbols() {
        java.util.List<com.github.unidbg.Symbol> result = new java.util.ArrayList<>(symbolMap.values());
        for (java.util.Map.Entry<String, ExportSymbol> entry : exportSymbols.entrySet()) {
            if (!symbolMap.containsKey(entry.getKey())) {
                result.add(entry.getValue());
            }
        }
        return result;
    }

    @Override
    public String toString() {
        return path;
    }

    boolean hasUnresolvedSymbol() {
        return !symbolNotBound.isEmpty() || !allLazySymbolBound;
    }

    final Set<String> symbolNotBound = new HashSet<>();
    boolean allLazySymbolBound;

    final void addNotBoundSymbol(String symbolName) {
        symbolNotBound.add(symbolName);
        if (log.isDebugEnabled()) {
            log.debug("addNotBoundSymbol: {}", symbolName);
        }
    }

    final Set<UnidbgPointer> addImageCallSet = new HashSet<>();

    final byte[] getUUID() {
        for (MachO.LoadCommand command : machO.loadCommands()) {
            if (command.type() == MachO.LoadCommandType.UUID) {
                return ((MachO.UuidCommand) command.body()).uuid();
            }
        }
        return new byte[16];
    }

    private static final int CRASH_INFO_VERSION = 5;

    /**
     * What the library tells the report of a crash, before it calls abort or traps: a struct crashreporter_annotations_t, which
     * the libraries of Apple have in a section of their own since iOS 9.
     */
    final List<String> getCrashMessages() {
        List<String> messages = new ArrayList<>();
        for (MachO.LoadCommand command : machO.loadCommands()) {
            if (command.type() == MachO.LoadCommandType.SEGMENT_64) {
                for (MachO.SegmentCommand64.Section64 section : ((MachO.SegmentCommand64) command.body()).sections()) {
                    if ("__crash_info".equals(section.sectName())) {
                        addCrashMessages(messages, UnidbgPointer.pointer(emulator, slide + section.addr()));
                    }
                }
            }
        }
        return messages;
    }

    private void addCrashMessages(List<String> messages, UnidbgPointer info) {
        if (info.getLong(0) != CRASH_INFO_VERSION) {
            log.warn("Unknown version of what {} tells about a crash: {}", name, Inspector.inspectString(info.getByteArray(0, 64), "__crash_info"));
            return;
        }
        for (int offset : new int[]{8, 32}) { // message and message2
            UnidbgPointer message = info.getPointer(offset);
            if (message != null) {
                messages.add(message.getString(0).trim());
            }
        }
    }

    /**
     * @return the callback and what it gets: const mach_header* mh, const char* path, bool unloadable
     */
    final long[] createLoadCall(UnidbgPointer callback) {
        return new long[]{callback.peer, machHeader, UnidbgPointer.nativeValue(createPathMemory(emulator.getSvcMemory())), 0};
    }

    boolean objcNotifyMapped;
    boolean objcNotifyInit;

    @Override
    public String getPath() {
        return path;
    }

    @Override
    public void registerSymbol(String symbolName, long address) {
        throw new UnsupportedOperationException();
    }

    static MachOModule createVirtualModule(String name, final Map<String, UnidbgPointer> symbols, Emulator<?> emulator) {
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

        Logger log = LoggerFactory.getLogger(MachOModule.class);
        if (log.isDebugEnabled()) {
            log.debug("createVirtualModule first=0x{}, last=0x{}, base=0x{}, size=0x{}", Long.toHexString(first.peer), Long.toHexString(last.peer), Long.toHexString(base), Long.toHexString(size));
        }

        MachOModule module = new MachOModule(null, name, base, size, Collections.emptyMap(),
                Collections.emptyList(),
                null, null, null,
                Collections.emptyList(),
                Collections.emptyMap(),
                Collections.emptyMap(),
                name, emulator, null, null, null, null, null, 0L, false, null,
                Collections.emptyList(), Collections.emptyList(), null, null, null, null, null, null,
                null) {
            @Override
            public Symbol findSymbolByName(String name, boolean withDependencies) {
                UnidbgPointer pointer = symbols.get(name);
                if (pointer != null) {
                    return new VirtualSymbol(name, this, pointer.peer);
                } else {
                    return null;
                }
            }
            @Override
            public void registerSymbol(String symbolName, long address) {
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

    public long doBindFastLazySymbol(Emulator<?> emulator, int lazyBindingInfoOffset) {
        ByteBuffer buffer = this.buffer.duplicate();
        buffer.limit((int) (dyldInfoCommand.lazyBindOff() + dyldInfoCommand.lazyBindSize()));
        buffer.position((int) dyldInfoCommand.lazyBindOff());
        return doBindFastLazySymbol(emulator, buffer.slice(), lazyBindingInfoOffset);
    }

    private long doBindFastLazySymbol(Emulator<?> emulator, ByteBuffer buffer, int lazyBindingInfoOffset) {
        final List<MemRegion> regions = this.getRegions();
        int type = BIND_TYPE_POINTER;
        long address = 0;
        String symbolName = null;
        int libraryOrdinal = 0;
        boolean done = false;
        long result = 0;
        buffer.position(lazyBindingInfoOffset);
        while (!done && buffer.hasRemaining()) {
            int b = buffer.get() & 0xff;
            int immediate = b & BIND_IMMEDIATE_MASK;
            int opcode = b & BIND_OPCODE_MASK;
            switch (opcode) {
                case BIND_OPCODE_DONE:
                    done = true;
                    break;
                case BIND_OPCODE_SET_DYLIB_ORDINAL_IMM:
                    libraryOrdinal = immediate;
                    break;
                case BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB:
                    libraryOrdinal = Utils.readULEB128(buffer).intValue();
                    break;
                case BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
                    // the special ordinals are negative numbers
                    if ( immediate == 0 )
                        libraryOrdinal = 0;
                    else {
                        libraryOrdinal = BIND_OPCODE_MASK | immediate;
                    }
                    break;
                case BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM:
                    ByteArrayOutputStream baos = new ByteArrayOutputStream();
                    while ((b = buffer.get()) != 0) {
                        baos.write(b);
                    }
                    symbolName = baos.toString();
                    break;
                case BIND_OPCODE_SET_TYPE_IMM:
                    type = immediate;
                    break;
                case BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
                    MemRegion region = regions.get(immediate);
                    address = region.begin + Utils.readULEB128(buffer).longValue();
                    break;
                case BIND_OPCODE_DO_BIND:
                    result = bindAt(emulator, libraryOrdinal, type, address, symbolName);
                    break;
                case BIND_OPCODE_SET_ADDEND_SLEB:
                case BIND_OPCODE_ADD_ADDR_ULEB:
                case BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB:
                case BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED:
                case BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB:
                default:
                    throw new IllegalStateException("bad lazy bind opcode " + opcode);
            }
        }
        return result;
    }

    private long bindAt(Emulator<?> emulator, int libraryOrdinal, int type, long address, String symbolName) {
//        libraryOrdinal = (byte) libraryOrdinal;
        Pointer pointer = UnidbgPointer.pointer(emulator, address);
        if (pointer == null) {
            throw new IllegalStateException();
        }

        final MachOModule targetImage;
        if (libraryOrdinal == BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE) {
            targetImage = (MachOModule) loader.getExecutableModule();
        } else if (libraryOrdinal == BIND_SPECIAL_DYLIB_SELF) {
            targetImage = this;
        } else if (libraryOrdinal == BIND_SPECIAL_DYLIB_FLAT_LOOKUP) {
            for(MachOModule mm : loader.modules.values().toArray(new MachOModule[0])) {
                long at = bindAt(type, pointer, mm, symbolName);
                if (at != 0) {
                    return at;
                }
            }
            return 0;
        } else if (libraryOrdinal <= 0) {
            throw new IllegalStateException(String.format("bad mach-o binary, unknown special library ordinal (%d) too big for symbol %s in %s", libraryOrdinal, symbolName, getPath()));
        } else if (libraryOrdinal <= ordinalList.size()) {
            String path = ordinalList.get(libraryOrdinal - 1);
            targetImage = loader.modules.get(FilenameUtils.getName(path));
            if (targetImage == null) {
                throw new IllegalStateException("targetImage is null: path=" + path + ", module=" + getPath() + ", symbolName=" + symbolName);
            }
        } else {
            throw new IllegalStateException(String.format("bad mach-o binary, library ordinal (%d) too big (max %d) for symbol %s in %s", libraryOrdinal, ordinalList.size(), symbolName, getPath()));
        }

        if ("_dispatch_queue_create_with_target$V2".equals(symbolName)) {
            symbolName = "_dispatch_queue_create";
        }

        return bindAt(type, pointer, targetImage, symbolName);
    }

    private long bindAt(int type, Pointer pointer, MachOModule targetImage, String symbolName) {
        Symbol symbol = loader.findSymbolInternal(targetImage, symbolName);
        if (symbol == null) {
            long bindAt = 0;
            for (HookListener listener : hookListeners) {
                long hook = listener.hook(emulator.getSvcMemory(), this.name, symbolName, HookListener.WEAK_BIND);
                if (hook > 0) {
                    bindAt = hook;
                    break;
                }
            }
            if (bindAt > 0) {
                Pointer newPointer = UnidbgPointer.pointer(emulator, bindAt);
                switch (type) {
                    case BIND_TYPE_POINTER:
                        pointer.setPointer(0, newPointer);
                        break;
                    case BIND_TYPE_TEXT_ABSOLUTE32:
                    case BIND_TYPE_TEXT_PCREL32:
                    default:
                        throw new IllegalStateException("bad bind type " + type);
                }
                return bindAt;
            }
            return 0;
        }

        long bindAt = symbol.getAddress();
        for (HookListener listener : hookListeners) {
            long hook = listener.hook(emulator.getSvcMemory(), symbol.getModuleName(), symbol.getName(), bindAt);
            if (hook > 0) {
                bindAt = hook;
                break;
            }
        }

        if (log.isTraceEnabled()) {
            log.trace("bindAt 0x={}, type={}, symbolName={}, symbol={}, pointer={}, bindAt=0x{}", Long.toHexString(symbol.getValue()), type, symbol.getModuleName(), symbol, pointer, Long.toHexString(bindAt));
        }

        switch (type) {
            case BIND_TYPE_POINTER:
                Pointer newPointer = UnidbgPointer.pointer(emulator, bindAt);
                pointer.setPointer(0, newPointer);
                break;
            case BIND_TYPE_TEXT_ABSOLUTE32:
                pointer.setInt(0, (int) (bindAt));
                break;
            case BIND_TYPE_TEXT_PCREL32:
            default:
                throw new IllegalStateException("bad bind type " + type);
        }
        return bindAt;
    }

    public final void getUnwindInfo(DyldUnwindSections info) {
        info.mach_header = machHeader;
        info.dwarf_section = 0;
        info.dwarf_section_length = 0;
        info.compact_unwind_section = 0;
        info.compact_unwind_section_length = 0;
        if (fEHFrameSection != null) {
            info.dwarf_section = base + fEHFrameSection.addr;
            info.dwarf_section_length = fEHFrameSection.size;
        }
        if (fUnwindInfoSection != null) {
            info.compact_unwind_section = base + fUnwindInfoSection.addr;
            info.compact_unwind_section_length = fUnwindInfoSection.size;
        }
        info.pack();
    }

    @Override
    public long getBaseHeader() {
        return machHeader;
    }

    /**
     * The segments of an image in the dyld shared cache are far from each other, with those of other images between them.
     */
    @Override
    public boolean contains(long address) {
        if (getLibraryFile() instanceof SharedCacheImage) {
            return getRegions().stream().anyMatch(region -> address >= region.begin && address < region.end);
        }
        return super.contains(address);
    }

    final void callObjcNotifyMapped(UnidbgPointer _objcNotifyMapped) {
        if (_objcNotifyMapped != null && !objcNotifyMapped) {
            SvcMemory svcMemory = emulator.getSvcMemory();
            MemoryBlock block = emulator.getMemory().malloc(emulator.getPointerSize() * 2, true);
            try {
                Pointer paths = block.getPointer();
                Pointer mh = paths.share(emulator.getPointerSize());
                paths.setPointer(0, createPathMemory(svcMemory));
                mh.setPointer(0, UnidbgPointer.pointer(emulator, machHeader));
                Module.emulateFunction(emulator, _objcNotifyMapped.peer, 1, paths, mh);
                objcNotifyMapped = true;
            } finally {
                block.free();
            }
        }
    }

    final void callObjcNotifyInit(UnidbgPointer _objcNotifyInit) {
        if (_objcNotifyInit != null && !objcNotifyInit && objcNotifyMapped) {
            SvcMemory svcMemory = emulator.getSvcMemory();
            Module.emulateFunction(emulator, _objcNotifyInit.peer, createPathMemory(svcMemory), machHeader);
            objcNotifyInit = true;
        }
    }
}
