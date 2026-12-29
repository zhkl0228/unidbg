package com.github.unidbg.linux.file;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.linux.AndroidElfLoader;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.memory.MemRegion;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.BaseTask;
import com.github.unidbg.thread.Task;
import com.github.unidbg.unix.UnixEmulator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.UnicornConst;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * /proc/self/maps: a line for each mapping, as show_map_vma of the kernel writes them.
 */
public class MapsFileIO extends ByteArrayFileIO implements FileIO {

    private static final Logger log = LoggerFactory.getLogger(MapsFileIO.class);

    /**
     * @param modules the libraries to tell of. The memory of others is left out.
     */
    public MapsFileIO(Emulator<?> emulator, int oflags, String path, Collection<Module> modules) {
        super(oflags, path, getMapsData(emulator, modules, null));
    }

    /**
     * That of one thread, in /proc/self/task.
     */
    public MapsFileIO(Emulator<?> emulator, int oflags, String path, Collection<Module> modules, int thread) {
        super(oflags, path, getMapsData(emulator, modules, null, thread));
    }

    @SuppressWarnings("unused")
    protected MapsFileIO(Emulator<?> emulator, int oflags, String path, Collection<Module> modules, String additionContent) {
        this(oflags, path, getMapsData(emulator, modules, additionContent));
    }

    protected MapsFileIO(int oflags, String path, byte[] bytes) {
        super(oflags, path, bytes);
    }

    private static final int PROCMAP_QUERY = 0xc0686611;

    /**
     * With PROCMAP_QUERY of Linux 6.11, programs look one mapping up without reading all of them, and read when it fails.
     */
    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        AndroidSyscallHandler handler = (AndroidSyscallHandler) emulator.getSyscallHandler();
        if ((int) request == PROCMAP_QUERY && handler.isKernelBefore((AndroidEmulator) emulator, 6, 11)) {
            return -UnixEmulator.ENOTTY;
        }
        return super.ioctl(emulator, request, argp);
    }

    /**
     * @param additionContent lines to add at the end, or null
     */
    protected static byte[] getMapsData(Emulator<?> emulator, Collection<Module> modules, String additionContent) {
        return getMapsData(emulator, modules, additionContent, 0);
    }

    /**
     * @param thread 0 for the process
     */
    private static byte[] getMapsData(Emulator<?> emulator, Collection<Module> modules, String additionContent, int thread) {
        AndroidElfLoader loader = (AndroidElfLoader) emulator.getMemory();
        List<MemoryMap> maps = loader.getMappings();
        for (Module module : loader.getLoadedModules()) {
            List<MemRegion> regions = module.getRegions();
            if (!modules.contains(module) && !regions.isEmpty()) {
                long begin = regions.get(0).begin, end = regions.get(regions.size() - 1).end;
                maps.removeIf(map -> map.base >= begin && map.base < end);
            }
        }

        AndroidSyscallHandler handler = (AndroidSyscallHandler) emulator.getSyscallHandler();
        final boolean tellsThreads = handler.isKernelBefore((AndroidEmulator) emulator, 4, 5);
        final Map<Long, Integer> stacks = tellsThreads ? getStackPointers(emulator) : new TreeMap<>();
        int nameColumn = "armv7l".equals(handler.getMachine(emulator)) ? 49 : 73; // 25 + 6 * sizeof(void *) of the kernel
        StringBuilder builder = new StringBuilder();
        for (MemoryMap map : join(maps)) {
            String name = null;
            if (map.file != null) {
                name = map.file.getPath();
            } else if (AndroidElfLoader.HEAP.equals(map.name)) {
                name = map.name;
            } else if (AndroidElfLoader.STACK.equals(map.name)) {
                name = !tellsThreads || thread == 0 || thread == emulator.getPid() ? map.name : null;
            } else {
                Integer owner = stacks.entrySet().stream().filter(entry -> entry.getKey() >= map.base && entry.getKey() <= map.base + map.size).map(Map.Entry::getValue).findFirst().orElse(null);
                if (owner != null && thread == 0) {
                    name = "[stack:" + owner + "]";
                } else if (owner != null && thread == owner) {
                    name = AndroidElfLoader.STACK;
                } else if (map.name != null) {
                    name = "[anon:" + map.name + "]";
                }
            }
            append(builder, map, name, nameColumn);
        }
        if (additionContent != null) {
            builder.append(additionContent).append('\n');
        }
        log.debug("\n{}", builder);
        return builder.toString().getBytes(StandardCharsets.UTF_8);
    }

    /**
     * @return the threads by their stack pointers
     */
    private static Map<Long, Integer> getStackPointers(Emulator<?> emulator) {
        Map<Long, Integer> stacks = new TreeMap<>(Long::compareUnsigned);
        Task running = emulator.get(Task.TASK_KEY);
        for (Task task : emulator.getThreadDispatcher().getTaskList()) {
            UnidbgPointer pointer = task == running ? emulator.getContext().getStackPointer() : task instanceof BaseTask ? ((BaseTask) task).getStackPointer() : null;
            if (pointer != null) {
                stacks.put(pointer.peer, task.getId());
            }
        }
        return stacks;
    }

    /**
     * The kernel has one mapping for what lies next to each other and does not differ.
     */
    private static List<MemoryMap> join(List<MemoryMap> maps) {
        List<MemoryMap> joined = new ArrayList<>(maps.size());
        for (MemoryMap map : maps) {
            MemoryMap last = joined.isEmpty() ? null : joined.get(joined.size() - 1);
            if (last != null && last.base + last.size == map.base && last.prot == map.prot && last.shared == map.shared && last.charged == map.charged && Objects.equals(last.file, map.file) &&
                    (map.file == null || last.offset + last.size == map.offset) && Objects.equals(last.name, map.name)) {
                joined.set(joined.size() - 1, last.move(last.base, last.size + map.size));
            } else {
                joined.add(map);
            }
        }
        return joined;
    }

    private static void append(StringBuilder builder, MemoryMap map, String name, int nameColumn) {
        int start = builder.length();
        builder.append(String.format("%08x-%08x ", map.base, map.base + map.size));
        builder.append((map.prot & UnicornConst.UC_PROT_READ) != 0 ? 'r' : '-');
        builder.append((map.prot & UnicornConst.UC_PROT_WRITE) != 0 ? 'w' : '-');
        builder.append((map.prot & UnicornConst.UC_PROT_EXEC) != 0 ? 'x' : '-');
        builder.append(map.shared ? 's' : 'p');
        long device = map.file == null ? 0 : map.file.getDevice();
        builder.append(String.format(" %08x %02x:%02x %d ", map.offset, device >> 8, device & 0xff, map.file == null ? 0 : map.file.getNumber()));
        if (name != null) {
            while (builder.length() - start < nameColumn) {
                builder.append(' ');
            }
            builder.append(name.replace("\n", "\\012"));
        }
        builder.append('\n');
    }
}
