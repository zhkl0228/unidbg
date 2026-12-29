package com.github.unidbg;

import com.github.unidbg.memory.MemRegion;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.InitFunctionListener;
import com.github.unidbg.spi.LibraryFile;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;

public abstract class Module {

    public static final class ImportedSymbol {
        public final long relocationAddress;
        public final String moduleName;
        public final String symbolName;
        public final long targetAddress;

        public ImportedSymbol(long relocationAddress, String moduleName, String symbolName, long targetAddress) {
            this.relocationAddress = relocationAddress;
            this.moduleName = moduleName;
            this.symbolName = symbolName;
            this.targetAddress = targetAddress;
        }
    }

    public final String name;
    public final long base;
    public final long size;
    private final LibraryFile libraryFile;
    protected final Map<String, Module> neededLibraries;
    private final List<MemRegion> regions;

    public Module(String name, long base, long size, Map<String, Module> neededLibraries, List<MemRegion> regions, LibraryFile libraryFile) {
        this.name = name;
        this.base = base;
        this.size = size;

        this.neededLibraries = neededLibraries;
        this.regions = regions;
        this.libraryFile = libraryFile;
    }

    public long getFileSize() {
        return libraryFile == null ? 0 : libraryFile.getFileSize();
    }

    /**
     * The file the module was loaded from; null for a module made in Java.
     */
    public LibraryFile getLibraryFile() {
        return libraryFile;
    }

    /**
     * Where its memory starts, with the header of its file. A file may ask for an address behind {@link #base}, above all a
     * program that only runs at the addresses in it, for which the base is 0.
     */
    public long getBaseHeader() {
        return base;
    }

    public boolean contains(long address) {
        return address >= getBaseHeader() && address < base + size;
    }

    public final List<MemRegion> getRegions() {
        return Collections.unmodifiableList(regions);
    }

    public abstract Number callFunction(Emulator<?> emulator, long offset, Object... args);

    public final Number callFunction(Emulator<?> emulator, String symbolName, Object... args) {
        Symbol symbol = findSymbolByName(symbolName, false);
        if (symbol == null) {
            throw new IllegalStateException("find symbol failed: " + symbolName);
        }
        if (symbol.isUndef()) {
            throw new IllegalStateException(symbolName + " is NOT defined");
        }

        return symbol.call(emulator, args);
    }

    public final Symbol findSymbolByName(String name) {
        return findSymbolByName(name, true);
    }

    public abstract Symbol findSymbolByName(String name, boolean withDependencies);

    public abstract Symbol findClosestSymbolByAddress(long address, boolean fast);

    /**
     * @return all exported/dynamic symbols in this module, empty collection if not supported
     */
    public Collection<Symbol> getExportedSymbols() {
        return Collections.emptyList();
    }

    /**
     * 已重定位的导入符号，按 GOT/PLT 槽位登记。
     */
    public Collection<ImportedSymbol> getImportedSymbols() {
        return Collections.emptyList();
    }

    /**
     * 按重定位地址（GOT/PLT 槽位）查找导入的符号，未记录时返回 null。
     */
    public ImportedSymbol findImportedSymbolByRelocationAddress(long relocationAddress) {
        return null;
    }

    protected final Symbol findDependencySymbolByName(String name) {
        for (Module module : neededLibraries.values()) {
            Symbol symbol = module.findSymbolByName(name, true);
            if (symbol != null) {
                return symbol;
            }
        }
        return null;
    }

    private int referenceCount;

    public void addReferenceCount() {
        referenceCount++;
    }

    public int decrementReferenceCount() {
        return --referenceCount;
    }

    /**
     * @return gives this back how often the current process has opened it
     */
    public final Runnable saveReferenceCount() {
        int count = referenceCount;
        return () -> referenceCount = count;
    }

    private boolean forceCallInit;

    public boolean isForceCallInit() {
        return forceCallInit;
    }

    @SuppressWarnings("unused")
    public void setForceCallInit() {
        this.forceCallInit = true;
    }

    public Collection<Module> getNeededLibraries() {
        return neededLibraries.values();
    }

    public Module getDependencyModule(String name) {
        return neededLibraries.get(name);
    }

    protected long entryPoint;

    public void setEntryPoint(long entryPoint) {
        this.entryPoint = entryPoint;
    }

    public abstract int callEntry(Emulator<?> emulator, String... args);

    private UnidbgPointer pathPointer;

    public abstract String getPath();

    /**
     * Add a symbol the module does not have, or replace one of its own: what is linked from then on gets this address.
     * {@link #findSymbolByName(String)} and dlsym find an added symbol too; for a replaced one they still give the original.
     * @param symbolName name of the symbol
     * @param address address of the symbol in memory
     */
    public abstract void registerSymbol(String symbolName, long address);

    public final UnidbgPointer createPathMemory(SvcMemory svcMemory) {
        if (this.pathPointer == null) {
            this.pathPointer = findPathMemory();
        }
        if (this.pathPointer == null) {
            byte[] bytes = getPath().getBytes(StandardCharsets.UTF_8);
            byte[] path = Arrays.copyOf(bytes, bytes.length + 1);
            this.pathPointer = svcMemory.allocate(path.length, "Module.path: " + getPath());
            this.pathPointer.write(0, path, 0, path.length);
        }
        return this.pathPointer;
    }

    /**
     * @return the path in memory that is there already, null when it has to be written
     */
    protected UnidbgPointer findPathMemory() {
        return null;
    }

    public static Number emulateFunction(Emulator<?> emulator, long address, Object... args) {
        List<Number> list = new ArrayList<>(args.length);
        for (Object arg : args) {
            if (arg instanceof String) {
                list.add(new StringNumber((String) arg));
            } else if(arg instanceof byte[]) {
                list.add(new ByteArrayNumber((byte[]) arg));
            } else if (arg instanceof PointerArg) {
                PointerArg pointerArg = (PointerArg) arg;
                list.add(new PointerNumber((UnidbgPointer) pointerArg.getPointer()));
            } else if (arg instanceof Number) {
                list.add((Number) arg);
            } else if(arg == null) {
                list.add(new PointerNumber(null)); // null
            } else {
                throw new IllegalStateException("Unsupported arg: " + arg);
            }
        }
        return emulator.eFunc(address, list.toArray(new Number[0]));
    }

    public boolean isVirtual() {
        return false;
    }

    /**
     * 返回-1表示找不到对应文件的偏移
     * @param offset 内存偏移
     */
    public abstract int virtualMemoryAddressToFileOffset(long offset);

    private InitFunctionListener initFunctionListener;

    public void setInitFunctionListener(InitFunctionListener initFunctionListener) {
        this.initFunctionListener = initFunctionListener;
    }

    private int initIndex; // of the init function that is called next, for the listener

    final void startInitFunction(long address) {
        if (initFunctionListener != null) {
            initFunctionListener.onPreCallInitFunction(this, address, initIndex);
        }
    }

    final void endInitFunction(long address) {
        if (initFunctionListener != null) {
            initFunctionListener.onPostCallInitFunction(this, address, initIndex);
        }
        initIndex++;
    }

}
