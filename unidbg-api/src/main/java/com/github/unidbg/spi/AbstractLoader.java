package com.github.unidbg.spi;

import com.github.unidbg.Alignment;
import com.github.unidbg.Emulator;
import com.github.unidbg.LibraryResolver;
import com.github.unidbg.Module;
import com.github.unidbg.ModuleListener;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.Stage1PageTables;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.hook.HookListener;
import com.github.unidbg.memory.MMapListener;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.BaseTask;
import com.github.unidbg.unix.SharedMappings;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.github.unidbg.unix.file.SharedFile;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import java.io.DataOutput;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.TreeMap;
import java.util.function.IntSupplier;
import java.util.function.UnaryOperator;

public abstract class AbstractLoader<T extends NewFileIO> implements Memory, Loader {

    private static final Logger log = LoggerFactory.getLogger(AbstractLoader.class);

    protected final Backend backend;
    protected final Emulator<T> emulator;
    protected final UnixSyscallHandler<T> syscallHandler;

    protected long sp;
    protected long mmapBaseAddress;
    /**
     * By their addresses, no two of them with memory in common.
     */
    protected final NavigableMap<Long, MemoryMap> memoryMap = new TreeMap<>();
    private final NavigableMap<Long, MemoryMap> stackMaps = new TreeMap<>();

    protected Boolean[] threadStackMap = new Boolean[Memory.MAX_THREADS];

    protected MMapListener mMapListener;


    @Override
    public int allocateThreadIndex(){
        for(int i = 0; i<threadStackMap.length ;  i++){
            if(threadStackMap[i]==null || !threadStackMap[i]){
                threadStackMap[i] = true;
                return i;
            }
        }
        throw new UnsupportedOperationException("Threads is too much, max is = " + threadStackMap.length);
    }

    @Override
    public void freeThreadIndex(int index){
        if(index>=0) {
            threadStackMap[index] = false;
        }
    }

    @Override
    public UnidbgPointer allocateThreadStack(int index){
        if(!threadStackMap[index]) {
            throw new UnsupportedOperationException("Your ThreadStackIndex doesn't exist, it must come from allocateThreadIndex(), index = " + index);
        }
        long threadStackBase = Memory.STACK_BASE - (long) Memory.STACK_SIZE_OF_MAIN_PAGE * emulator.getPageSize();
        long address = threadStackBase - (long) BaseTask.THREAD_STACK_PAGE * index * emulator.getPageSize();
        if (log.isDebugEnabled()) {
            log.debug("allocateThreadStackAddress=0x{}", Long.toHexString(address));
        }
        return UnidbgPointer.pointer(emulator, address);
    }

    @Override
    public void setMMapListener(MMapListener listener) {
        this.mMapListener = listener;
    }

    @Override
    public MMapListener getMMapListener() {
        return mMapListener;
    }

    protected void setMMapBaseAddress(long address) {
        this.mmapBaseAddress = address;

        if (log.isDebugEnabled()) {
            log.debug("setMMapBaseAddress=0x{}", Long.toHexString(address));
        }
    }

    public AbstractLoader(Emulator<T> emulator, UnixSyscallHandler<T> syscallHandler) {
        this.backend = emulator.getBackend();
        this.emulator = emulator;
        this.syscallHandler = syscallHandler;

        setMMapBaseAddress(MMAP_BASE);
    }

    @Override
    public Collection<MemoryMap> getMemoryMap() {
        return memoryMap.values();
    }

    /**
     * @return what the current process has mapped, also what the guest did not map itself, sorted by address. Not what belongs to Java
     */
    public List<MemoryMap> getLayout() {
        List<MemoryMap> layout = new ArrayList<>(memoryMap.values());
        layout.addAll(getStackMaps());
        layout.sort(Comparator.comparingLong(map -> map.base));
        return layout;
    }

    /**
     * Called when a process with other memory is to be current than now, or when the current one makes a child, which gets a copy.
     *
     * @return gives the loader back what it knows of the memory of the current process
     */
    public Runnable saveMemory() {
        Map<Long, MemoryMap> maps = new TreeMap<>(memoryMap), stack = new TreeMap<>(stackMaps);
        Boolean[] threadStacks = threadStackMap.clone();
        long mmapBaseAddress = this.mmapBaseAddress, sp = this.sp;
        Runnable files = syscallHandler.getSharedMappings().save();
        return () -> {
            memoryMap.clear();
            memoryMap.putAll(maps);
            stackMaps.clear();
            stackMaps.putAll(stack);
            threadStackMap = threadStacks.clone();
            this.mmapBaseAddress = mmapBaseAddress;
            this.sp = sp;
            files.run();
        };
    }

    /**
     * Call before the current process unmaps memory, or makes some writable.
     */
    protected final void beforeChange(long from, long to) {
        emulator.getThreadDispatcher().getProcesses().beforeChange(from, to);
    }

    @Override
    public final UnidbgPointer mmap(int length, int prot) {
        int aligned = (int) ARM.alignSize(length, emulator.getPageSize());
        long addr = mmap2(0, aligned, prot, 0, -1, 0);
        if (addr < 0) {
            throw new IllegalStateException("mmap failed: length=0x" + Integer.toHexString(length) + ", errno=" + -addr);
        }
        UnidbgPointer pointer = UnidbgPointer.pointer(emulator, addr);
        assert pointer != null;
        return pointer.setSize(aligned);
    }

    /**
     * @return the address, which {@link #hasAddresses} has to look at
     */
    protected final long allocateMapAddress(long mask, long length) {
        Map.Entry<Long, MemoryMap> lastEntry = null;
        for (Map.Entry<Long, MemoryMap> entry : memoryMap.entrySet()) {
            if (entry.getKey() >= mmapBaseAddress) {
                break; // mapped at a fixed address: the gap below it is what the base moves through
            }
            if (lastEntry == null) {
                lastEntry = entry;
            } else {
                MemoryMap map = lastEntry.getValue();
                long mmapAddress = map.base + map.size;
                if (mmapAddress + length < entry.getKey() && (mmapAddress & mask) == 0) {
                    return mmapAddress;
                } else {
                    lastEntry = entry;
                }
            }
        }
        if (lastEntry != null) {
            MemoryMap map = lastEntry.getValue();
            long mmapAddress = map.base + map.size;
            if (mmapAddress < mmapBaseAddress) {
                log.debug("allocateMapAddress mmapBaseAddress=0x{}, mmapAddress=0x{}", Long.toHexString(mmapBaseAddress), Long.toHexString(mmapAddress));
                setMMapBaseAddress(mmapAddress);
            }
        }

        long addr = findMapAddress(mmapBaseAddress, mask, length);
        if (mmapBaseAddress < STACK_BASE && addr + length > STACK_BASE - stackSize) {
            return findMapAddress(HIGH_MMAP_BASE, mask, length); // as many gigabytes at once as there are not below the stack
        }
        setMMapBaseAddress(addr + length);
        return addr;
    }

    /**
     * Where the addresses of 32-bit code end.
     */
    private static final long HIGH_MMAP_BASE = 0x100000000L;

    /**
     * Where those of the hypervisor and KVM backends end.
     */
    private static final long HIGH_MMAP_END = Stage1PageTables.ALIASES;

    /**
     * @return whether the guest has these addresses, which are beyond the end only when the base was set there
     */
    protected final boolean hasAddresses(long address, long length) {
        long end = emulator.is64Bit() ? HIGH_MMAP_END : HIGH_MMAP_BASE;
        return mmapBaseAddress >= end || length <= end - address;
    }

    /**
     * @return whether anything is mapped in the range, or in part of it
     */
    protected final boolean isMapped(long start, long size) {
        return !findMaps(memoryMap, start, start + size).isEmpty();
    }

    /**
     * Looks only at the mappings from the last one that begins before the range on: programs that change the protection of their
     * memory do so thousands of times, with a thousand mappings.
     *
     * @return those that have memory in the range, sorted by address
     */
    private static List<MemoryMap> findMaps(NavigableMap<Long, MemoryMap> maps, long begin, long end) {
        List<MemoryMap> found = new ArrayList<>();
        Long first = maps.floorKey(begin);
        for (MemoryMap map : maps.tailMap(first == null ? begin : first, true).values()) {
            if (map.base >= end) {
                break;
            }
            if (begin < Math.min(end, map.base + map.size)) {
                found.add(map);
            }
        }
        return found;
    }

    /**
     * @return whether the guest can have the range: it has nothing there yet, nor has Java
     */
    protected final boolean isFree(long start, long size) {
        SvcMemory svcMemory = emulator.getSvcMemory();
        return hasAddresses(start, size) && !overlaps(start, size, svcMemory.getBase(), svcMemory.getSize()) && !overlaps(start, size, emulator.getReturnAddress(), emulator.getPageSize()) &&
                getLayout().stream().noneMatch(map -> overlaps(start, size, map.base, map.size));
    }

    private static boolean overlaps(long start, long size, long otherStart, long otherSize) {
        return start < otherStart + otherSize && start + size > otherStart;
    }

    /**
     * @return the first address from the base on where so much is free
     */
    protected final long findMapAddress(long base, long mask, long length) {
        long addr = alignMapAddress(base, mask);
        for (MemoryMap map : memoryMap.values()) {
            if (overlaps(addr, length, map.base, map.size)) {
                addr = alignMapAddress(map.base + map.size, mask);
            }
        }
        return addr;
    }

    private long alignMapAddress(long addr, long mask) {
        while ((addr & mask) != 0) {
            addr += emulator.getPageSize();
        }
        return addr;
    }

    /**
     * @param aligned length of whole pages
     * @param shared  whether it is mapped with MAP_SHARED
     * @return 0, or a negative errno
     */
    protected final int mapFile(FileIO file, long addr, long aligned, int prot, long offset, long length, boolean shared) {
        SharedMappings sharedMappings = syscallHandler.getSharedMappings();
        sharedMappings.writeToFile(emulator, file);
        int size = Math.toIntExact(aligned);
        IntSupplier map = () -> {
            try {
                return (int) Math.min(0, file.mmap2(emulator, addr, size, prot, offset, Math.toIntExact(length)));
            } catch (IOException e) {
                throw new IllegalStateException("map " + file, e);
            }
        };
        return shared ? sharedMappings.map(emulator, file, offset, addr, size, prot, map) : map.getAsInt();
    }

    /**
     * @return 0, or a negative errno
     */
    protected static int checkMapping(FileIO file, int prot, boolean shared) {
        return file instanceof SharedFile ? ((SharedFile) file).checkMapping(shared && (prot & UnicornConst.UC_PROT_WRITE) != 0) : 0;
    }

    @Override
    public final int munmap(long start, long length) {
        long end = start + ARM.alignSize(length, emulator.getPageSize());
        int prot = 0;
        boolean unmapped = false;
        // The range may lie over several mappings, as mprotect splits them, and over holes between them
        for (MemoryMap map : findMaps(memoryMap, start, end)) {
            long mapEnd = map.base + map.size;
            long from = Math.max(start, map.base);
            long to = Math.min(end, mapEnd);
            syscallHandler.getSharedMappings().unmap(from, to, () -> {
                if (!map.reserved) {
                    beforeChange(from, to);
                    backend.mem_unmap(from, to - from);
                }
            });
            if (mMapListener != null) {
                mMapListener.onUnmap(from, to - from);
            }
            memoryMap.remove(map.base);
            if (map.base < from) {
                memoryMap.put(map.base, map.part(map.base, from - map.base, map.prot));
            }
            if (to < mapEnd) {
                memoryMap.put(to, map.part(to, mapEnd - to, map.prot));
            }
            if (!unmapped) {
                // mremap, which maps the range again with it, refuses one of different protections before unmapping it
                prot = map.prot;
                unmapped = true;
            }
            if (log.isDebugEnabled()) {
                log.debug("munmap 0x{}-0x{} of {}", Long.toHexString(from), Long.toHexString(to), map);
            }
        }
        if (!unmapped) {
            log.warn("munmap of nothing that is mapped: start=0x{}, length=0x{}", Long.toHexString(start), Long.toHexString(length));
        }
        if (memoryMap.isEmpty()) {
            setMMapBaseAddress(MMAP_BASE);
        }
        return prot;
    }

    @Override
    public final int mprotect(long address, long length, int prot) {
        if (address % emulator.getPageSize() != 0) {
            setErrno(UnixEmulator.EINVAL);
            return -1;
        }
        if (length == 0) {
            return 0;
        }

        long aligned = ARM.alignSize(length, emulator.getPageSize());
        if (mMapListener != null) {
            prot = mMapListener.onProtect(address, aligned, prot);
        }

        long protEnd = address + aligned;
        if ((prot & UnicornConst.UC_PROT_WRITE) != 0) {
            beforeChange(address, protEnd);
        }
        protectMemory(address, protEnd, prot);
        final int protection = prot;
        UnaryOperator<MemoryMap> change = map -> map.part(map.base, map.size, protection);
        changeMaps(address, protEnd, change);
        changeMaps(stackMaps, address, protEnd, change);
        return 0;
    }

    /**
     * Splits the mappings at both ends of the range.
     *
     * @param change what becomes of each mapping, or part of one, in the range
     * @return how much of the range is mapped
     */
    protected final long changeMaps(long begin, long end, UnaryOperator<MemoryMap> change) {
        return changeMaps(memoryMap, begin, end, change);
    }

    private static long changeMaps(NavigableMap<Long, MemoryMap> maps, long begin, long end, UnaryOperator<MemoryMap> change) {
        long size = 0;
        for (MemoryMap map : findMaps(maps, begin, end)) {
            long mapEnd = map.base + map.size;
            long from = Math.max(begin, map.base), to = Math.min(end, mapEnd);
            if (map.base < from) {
                maps.put(map.base, map.part(map.base, from - map.base, map.prot));
            }
            maps.put(from, change.apply(map.part(from, to - from, map.prot)));
            if (to < mapEnd) {
                maps.put(to, map.part(to, mapEnd - to, map.prot));
            }
            size += to - from;
        }
        return size;
    }

    private void protectMemory(long address, long end, int prot) {
        for (MemoryMap map : findMaps(memoryMap, address, end)) {
            if (!map.reserved) {
                continue;
            }
            long from = Math.max(address, map.base);
            if (address < from) {
                backend.mem_protect(address, from - address, prot);
            }
            address = Math.min(end, map.base + map.size);
            if (prot != UnicornConst.UC_PROT_NONE) {
                backend.mem_map(from, address - from, prot);
            }
        }
        if (address < end) {
            backend.mem_protect(address, end - address, prot);
        }
    }

    @Override
    public final Module load(File elfFile) {
        return load(elfFile,false);
    }

    @Override
    public final Module load(LibraryFile libraryFile) {
        return load(libraryFile, false);
    }

    @Override
    public final Module load(File elfFile, boolean forceCallInit) {
        return loadInternal(createLibraryFile(elfFile), forceCallInit);
    }

    protected abstract LibraryFile createLibraryFile(File file);

    @Override
    public final Module load(LibraryFile libraryFile, boolean forceCallInit) {
        return loadInternal(libraryFile, forceCallInit);
    }

    protected abstract Module loadInternal(LibraryFile libraryFile, boolean forceCallInit);

    protected boolean callInitFunction = true;

    @Override
    public final void disableCallInitFunction() {
        this.callInitFunction = false;
    }

    @Override
    public void setCallInitFunction(boolean callInit) {
        this.callInitFunction = callInit;
    }

    protected final List<HookListener> hookListeners = new ArrayList<>();

    @Override
    public final void addHookListener(HookListener listener) {
        hookListeners.add(listener);
    }

    protected LibraryResolver libraryResolver;

    @Override
    public void setLibraryResolver(LibraryResolver libraryResolver) {
        libraryResolver.onSetToLoader(emulator);

        this.libraryResolver = libraryResolver;
    }

    @Override
    public final UnidbgPointer allocateStack(int size) {
        long newAddr = sp - size;
        long threadStackBase = Memory.STACK_BASE - (long) Memory.STACK_SIZE_OF_MAIN_PAGE * emulator.getPageSize();
        // The stack point is that of another thread while Java code the thread called calls the guest
        if(sp > threadStackBase && newAddr <= threadStackBase){
            throw new IllegalStateException("Error! main thread stack point too large. sp=0x" + Long.toHexString(sp) + ", threadStackBase=0x" + Long.toHexString(threadStackBase));
        }
        setStackPoint(newAddr);
        UnidbgPointer pointer = UnidbgPointer.pointer(emulator, sp);
        assert pointer != null;
        return pointer.setSize(size);
    }

    @Override
    public final UnidbgPointer writeStackString(String str) {
        byte[] data = str.getBytes(StandardCharsets.UTF_8);
        return writeStackBytes(Arrays.copyOf(data, data.length + 1));
    }

    @Override
    public final UnidbgPointer writeStackBytes(byte[] data) {
        int size = ARM.alignSize(data.length);
        UnidbgPointer pointer = allocateStack(size);
        assert pointer != null;
        pointer.write(0, data, 0, data.length);
        return pointer;
    }

    @Override
    public final UnidbgPointer pointer(long address) {
        return UnidbgPointer.pointer(emulator, address);
    }

    private long stackBase;
    private int stackSize;

    protected final void mapStack() {
        stackSize = STACK_SIZE_OF_PAGE * emulator.getPageSize();
        MemoryMap map = new MemoryMap(STACK_BASE - stackSize, stackSize, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
        backend.mem_map(map.base, map.size, map.prot);
        stackMaps.put(map.base, map);
        setStackPoint(STACK_BASE);
    }

    /**
     * @return the stack of the main thread, in several parts when the guest has changed the protection of some
     */
    protected final Collection<MemoryMap> getStackMaps() {
        return stackMaps.values();
    }

    @Override
    public long getStackBase() {
        return stackBase;
    }

    @Override
    public int getStackSize() {
        return stackSize;
    }

    @Override
    public final void setStackPoint(long sp) {
        if (this.sp == 0) {
            this.stackBase = sp;
        }
        this.sp = sp;
        if (emulator.is32Bit()) {
            backend.reg_write(ArmConst.UC_ARM_REG_SP, sp);
        } else {
            backend.reg_write(Arm64Const.UC_ARM64_REG_SP, sp);
        }
    }

    @Override
    public long getStackPoint() {
        return sp;
    }

    protected final List<ModuleListener> moduleListeners = new ArrayList<>();

    @Override
    public final void addModuleListener(ModuleListener listener) {
        if (!moduleListeners.contains(listener)) {
            moduleListeners.add(listener);
        }
    }

    protected final void notifyModuleLoaded(Module module) {
        for (ModuleListener listener : moduleListeners) {
            listener.onLoaded(emulator, module);
        }
    }

    protected final void dump(Pointer pointer, long size, File outFile) throws IOException {
        try (OutputStream outputStream = Files.newOutputStream(outFile.toPath())) {
            int dump = 0;
            while (dump < size) {
                long read = Math.min(size - dump, emulator.getPageSize());
                byte[] data = pointer.getByteArray(dump, (int) read);
                outputStream.write(data);
                dump += (int) read;
            }
        }
    }

    protected final Alignment mem_map(long address, long size, int prot, String libraryName, long align) {
        Alignment alignment = ARM.align(address, size, align);

        if (log.isDebugEnabled()) {
            log.debug("[{}]0x{} - 0x{}, size=0x{}, prot={}", libraryName, Long.toHexString(alignment.address), Long.toHexString(alignment.address + alignment.size), Long.toHexString(alignment.size), prot);
        }

        backend.mem_map(alignment.address, alignment.size, prot);
        if (mMapListener != null) {
            mMapListener.onMap(alignment.address, alignment.size, prot);
        }
        if (memoryMap.put(alignment.address, new MemoryMap(alignment.address, alignment.size, prot, false)) != null) {
            log.warn("mem_map replace exists memory map address={}", Long.toHexString(alignment.address));
        }
        return alignment;
    }

    @Override
    public final Module findModuleByAddress(long address) {
        for (Module module : getLoadedModules()) {
            if (module.contains(address)) {
                return module;
            }
        }
        return null;
    }

    @Override
    public final Module findModule(String name) {
        for (Module module : getLoadedModules()) {
            if (module.name.equals(name)) {
                return module;
            }
        }
        return null;
    }

    @Override
    public Module loadVirtualModule(String name, Map<String, UnidbgPointer> symbols) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void serialize(DataOutput out) throws IOException {
        out.writeLong(sp);
        out.writeLong(mmapBaseAddress);
        out.writeLong(stackBase);
        out.writeLong(stackSize);
        out.writeInt(memoryMap.size());
        for (Map.Entry<Long, MemoryMap> entry : memoryMap.entrySet()) {
            MemoryMap map = entry.getValue();
            out.writeLong(entry.getKey());
            map.serialize(out);
            if (map.reserved) {
                continue;
            }
            UnidbgPointer pointer = UnidbgPointer.pointer(emulator, map.base);
            assert pointer != null;
            byte[] data = pointer.getByteArray(0, (int) map.size);
            out.write(data);
        }
    }

}
