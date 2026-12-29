package com.github.unidbg.memory;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.spi.AbstractLoader;
import com.github.unidbg.unix.SharedMappings;
import unicorn.UnicornConst;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/**
 * The memory of the processes of the guest, of which the backend has that of one at a time. A process that waits for its turn has a
 * copy of each page that may be another one by then: what it has no copy of is in the backend as it left it. The memory of a file
 * needs no copies, see {@link MemoryMap#hasFileMemory()}.
 */
public final class AddressSpaces {

    /**
     * The memory of a process, or of a parent and its child of vfork.
     */
    public static final class AddressSpace {

        private final Map<Long, byte[]> pages = new HashMap<>(); // by their addresses, none for a space that the backend has
        private List<MemoryMap> layout; // sorted by address, as it was when another process became current
        private Runnable state; // gives the loader back what it knows of the memory
        private boolean ended;

        private AddressSpace() {
        }

        /**
         * @return null when nothing is mapped there
         */
        private MemoryMap find(long address) {
            return AddressSpaces.find(layout, address);
        }

    }

    private final Backend backend;
    private final int pageSize;
    private final AbstractLoader<?> loader;
    private final SharedMappings sharedMappings;
    private final byte[] zeros;

    private AddressSpace loaded = new AddressSpace();
    private final List<AddressSpace> others = new ArrayList<>();

    /**
     * @param loader that has mapped the memory of the current process
     */
    public AddressSpaces(Backend backend, int pageSize, AbstractLoader<?> loader, SharedMappings sharedMappings) {
        this.backend = backend;
        this.pageSize = pageSize;
        this.loader = loader;
        this.sharedMappings = sharedMappings;
        this.zeros = new byte[pageSize];
    }

    public AddressSpace getLoaded() {
        return loaded;
    }

    /**
     * @return a copy of the memory of the current process, which is loaded
     */
    public AddressSpace copy() {
        AddressSpace copy = new AddressSpace();
        copy.layout = loader.getLayout();
        others.add(copy);
        for (MemoryMap map : copy.layout) {
            if (hasMemory(map) && !map.shared && map.isWritable()) {
                keep(copy.layout, map.base, map.base + map.size);
            }
        }
        return copy;
    }

    /**
     * Call when a process with other memory becomes current.
     */
    public void leave(AddressSpace space) {
        if (space == loaded && !space.ended) {
            sharedMappings.writeToFiles();
        }
        space.layout = loader.getLayout();
        space.state = loader.saveMemory();
    }

    /**
     * Has the loader know the memory of the process that has become current.
     */
    public void enter(AddressSpace space) {
        space.state.run();
    }

    /**
     * The loader knows the memory of a copy from now on, as that of the process that it was made of.
     */
    public void onCopied() {
        sharedMappings.onForked();
    }

    /**
     * Drops the memory of a process that has ended.
     */
    public void remove(AddressSpace space) {
        others.remove(space);
        space.pages.clear();
        space.ended = true;
    }

    private static boolean hasMemory(MemoryMap map) {
        return map != null && !map.reserved;
    }

    private static MemoryMap find(List<MemoryMap> layout, long address) {
        int low = 0, high = layout.size();
        while (low < high) {
            int middle = (low + high) / 2;
            MemoryMap map = layout.get(middle);
            if (address < map.base) {
                high = middle;
            } else if (address < map.base + map.size) {
                return map;
            } else {
                low = middle + 1;
            }
        }
        return null;
    }

    /**
     * @return whether both are of the same memory, which was mapped with MAP_SHARED before the fork. A mapping of a file that each
     * process made for itself has the content of the other one through the file
     */
    private static boolean isCommon(MemoryMap a, MemoryMap b) {
        return a != null && b != null && a.shared && b.shared && a.file != null && a.file == b.file && a.offset - a.base == b.offset - b.base;
    }

    /**
     * Another process whose memory is asked for in a part that is one map for it.
     */
    private static final class Keeper {

        private final AddressSpace space;
        private final boolean common; // the memory is the same as that in the backend

        private Keeper(AddressSpace space, boolean common) {
            this.space = space;
            this.common = common;
        }

        private boolean lacks(long address) {
            return common || !space.pages.containsKey(address);
        }

        private void keep(long address, byte[] page) {
            if (common) {
                space.pages.put(address, page); // in place of a copy from before, as both wrote there since
            } else {
                space.pages.putIfAbsent(address, page);
            }
        }

    }

    /**
     * @param map what the backend has at the address
     */
    private List<Keeper> getKeepers(MemoryMap map, long address) {
        List<Keeper> keepers = new ArrayList<>();
        for (AddressSpace other : others) {
            MemoryMap kept = other.find(address);
            if (hasMemory(kept) && !kept.hasFileMemory()) {
                keepers.add(new Keeper(other, isCommon(map, kept)));
            }
        }
        return keepers;
    }

    private interface Part {

        void visit(long begin, long end);

    }

    /**
     * Divides memory where a map of a process begins or ends, so that each part is of one map or none for all of them.
     *
     * @param layout that of the current process
     */
    private void forEachPart(List<MemoryMap> layout, long from, long to, Part part) {
        List<List<MemoryMap>> layouts = new ArrayList<>();
        layouts.add(layout);
        others.forEach(other -> layouts.add(other.layout));
        TreeSet<Long> bounds = new TreeSet<>(Arrays.asList(from, to));
        for (List<MemoryMap> maps : layouts) {
            for (MemoryMap map : maps) {
                if (map.base < to && map.base + map.size > from) {
                    bounds.add(Math.max(from, map.base));
                    bounds.add(Math.min(to, map.base + map.size));
                }
            }
        }
        Long begin = null;
        for (long end : bounds) {
            if (begin != null) {
                part.visit(begin, end);
            }
            begin = end;
        }
    }

    /**
     * Call before the current process unmaps memory, or makes some writable: the other processes get their copies.
     */
    public void beforeChange(long from, long to) {
        if (!others.isEmpty()) {
            keep(loader.getLayout(), from, to);
        }
    }

    /**
     * @param current the layout of the memory that the backend has
     */
    private void keep(List<MemoryMap> current, long from, long to) {
        forEachPart(current, from, to, (begin, end) -> {
            MemoryMap map = find(current, begin);
            if (hasMemory(map)) {
                keepPages(getKeepers(map, begin), begin, end);
            }
        });
    }

    private void keepPages(List<Keeper> keepers, long begin, long end) {
        for (long address = begin; address < end; address += pageSize) {
            long current = address;
            if (keepers.stream().anyMatch(keeper -> keeper.lacks(current))) {
                byte[] page = toPage(backend.mem_read(address, pageSize));
                keepers.forEach(keeper -> keeper.keep(current, page));
            }
        }
    }

    /**
     * @return the page to be kept: most of them have never been written to
     */
    private byte[] toPage(byte[] content) {
        return Arrays.equals(content, zeros) ? zeros : content;
    }

    /**
     * Has the backend have the memory of the current process.
     */
    public void load(AddressSpace next) {
        if (next == loaded) {
            return;
        }
        List<MemoryMap> from = loaded.layout, to = loader.getLayout();
        others.remove(next);
        if (!loaded.ended) {
            others.add(loaded);
        }
        List<MemoryMap> both = new ArrayList<>(from);
        both.addAll(to);
        forEachPart(both, 0, Long.MAX_VALUE, (begin, end) -> exchange(next, find(from, begin), find(to, begin), begin, end));
        if (!next.pages.isEmpty()) {
            throw new IllegalStateException("Pages of a process that nothing is mapped at: " + next.pages.keySet());
        }
        loaded = next;
        sharedMappings.readFromFiles();
    }

    /**
     * @param old what the process has mapped there whose memory the backend has, null for nothing
     * @param map what the next one has mapped there
     */
    private void exchange(AddressSpace next, MemoryMap old, MemoryMap map, long begin, long end) {
        boolean hasOld = hasMemory(old);
        List<Keeper> keepers = hasOld ? getKeepers(old, begin) : Collections.emptyList();
        boolean replaced = hasOld && !isCommon(old, map) && (!hasMemory(map) || old.hasFileMemory() || map.hasFileMemory());
        if (replaced) {
            keepPages(keepers, begin, end);
            backend.mem_unmap(begin, end - begin);
        }
        if (!hasMemory(map)) {
            return;
        }
        if (!hasOld || replaced) {
            if (map.hasFileMemory()) {
                sharedMappings.mapMemory(begin, end, map.prot);
                return;
            }
            backend.mem_map(begin, end - begin, map.prot);
            for (long address = begin; address < end; address += pageSize) {
                byte[] page = next.pages.remove(address);
                if (page != zeros) {
                    write(map, address, page);
                }
            }
            return;
        }
        if (old.prot != map.prot) {
            backend.mem_protect(begin, end - begin, map.prot);
        }
        if (isCommon(old, map)) {
            for (long address = begin; address < end && !next.pages.isEmpty(); address += pageSize) {
                next.pages.remove(address);
            }
            return;
        }
        for (long address = begin; address < end; address += pageSize) {
            byte[] page = next.pages.remove(address);
            if (page != null || map.isWritable()) {
                exchange(keepers, map, address, page);
            }
        }
    }

    /**
     * @param page what the process has there, null for what is in the backend
     */
    private void exchange(List<Keeper> keepers, MemoryMap map, long address, byte[] page) {
        byte[] last = backend.mem_read(address, pageSize);
        boolean same = page == null || Arrays.equals(page, last);
        byte[] kept = same && page != null ? page : toPage(last); // most pages are the same, and one copy is enough then
        keepers.forEach(keeper -> keeper.keep(address, kept));
        if (!same) {
            write(map, address, page);
        }
    }

    private void write(MemoryMap map, long address, byte[] page) {
        backend.mem_write(address, page);
        if ((map.prot & UnicornConst.UC_PROT_EXEC) != 0) {
            backend.removeJitCodeCache(address, address + pageSize);
        }
    }

    /**
     * Writes to the copy that a process has of its memory.
     */
    public void write(AddressSpace space, long address, byte[] data) {
        for (int i = 0; i < data.length; i++) {
            long page = (address + i) & -pageSize;
            byte[] content = space.pages.get(page).clone(); // which others may have too
            content[(int) (address + i - page)] = data[i];
            space.pages.put(page, content);
        }
    }

}
