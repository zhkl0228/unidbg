package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.linux.syscall.Credentials;
import com.github.unidbg.linux.syscall.ProcessOptions;
import com.github.unidbg.linux.syscall.ResourceLimits;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.signal.AbstractSignals;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadDispatcher;
import unicorn.UnicornConst;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * The files in /proc that tell of the process and of its threads, as fs/proc/array.c, task_mmu.c and base.c write them in the
 * kernels of the devices that the libraries are from: 3.4, 3.10 and 6.6. What is not known is 0.
 */
public final class ProcessFiles {

    /** What the clock of the times has: the USER_HZ of Linux is 100. */
    private static final long NANOS_PER_TICK = 10000000L;

    private final AndroidSyscallHandler handler;
    private final Credentials credentials;
    private final ProcessOptions options;
    private final ResourceLimits limits;

    ProcessFiles(AndroidSyscallHandler handler, Credentials credentials, ProcessOptions options, ResourceLimits limits) {
        this.handler = handler;
        this.credentials = credentials;
        this.options = options;
        this.limits = limits;
    }

    /**
     * @param name of a file in /proc/self
     * @param tid  of a thread for a file in its directory, 0 for one of the process
     * @return null for a file that is not known here
     */
    public byte[] read(AndroidEmulator emulator, String name, int tid) {
        String content = getContent(emulator, name, tid);
        return content == null ? null : content.getBytes(StandardCharsets.UTF_8);
    }

    private String getContent(AndroidEmulator emulator, String name, int tid) {
        AndroidElfLoader loader = (AndroidElfLoader) emulator.getMemory();
        switch (name) {
            case "cmdline":
                return loader.getCommandLine();
            case "environ":
                return loader.getEnvironment();
            case "limits":
                return limits.toTable(emulator);
            case "stat":
                return getStat(emulator, tid);
            case "statm":
                return getMemoryStat(emulator);
            case "status":
                return getStatus(emulator, tid);
            default:
                return null;
        }
    }

    /**
     * How many bytes of the memory are of which kind. All that the guest can access is there, as is all of the library files.
     */
    private static final class MemorySizes {
        private long total, stack, file, data, executable, program;
        private long anonymousResident, fileResident, sharedResident;
        private long pageTables;

        private long getResident() {
            return anonymousResident + fileResident + sharedResident;
        }
    }

    private static final int PAGE_TABLE_SHIFT = 21, PAGE_DIRECTORY_SHIFT = 30; // what each of them covers with pages of 4 KB

    private MemorySizes getMemorySizes(AndroidEmulator emulator) {
        AndroidElfLoader loader = (AndroidElfLoader) emulator.getMemory();
        boolean countsFiles = handler.isKernelBefore(emulator, 4, 5); // apart from the data, whatever their permissions are
        MemorySizes sizes = new MemorySizes();
        Set<Long> tables = new HashSet<>(), directories = new HashSet<>();
        long program = -1; // where that starts
        for (MemoryMap map : loader.getMappings()) {
            boolean writable = (map.prot & UnicornConst.UC_PROT_WRITE) != 0, isStack = AndroidElfLoader.STACK.equals(map.name);
            sizes.total += map.size;
            if (map.file != null) {
                sizes.file += map.size;
            }
            if (isStack) {
                sizes.stack += map.size;
            } else if (countsFiles ? map.file == null : writable && !map.shared) {
                sizes.data += map.size;
            }
            if (map.file != null && map.file.getPath().equals(loader.getExecutable()) && program == -1) {
                program = map.base;
            }
            if ((map.prot & UnicornConst.UC_PROT_EXEC) != 0 && !writable && (!countsFiles || map.file != null)) {
                sizes.executable += map.size;
                if (map.file != null && map.file.getPath().equals(loader.getExecutable())) {
                    sizes.program = map.base + map.size - program;
                }
            }
            if (map.prot == UnicornConst.UC_PROT_NONE) {
                continue; // which has no pages
            }
            if (map.file != null) {
                sizes.fileResident += map.size;
            } else if (map.shared) {
                sizes.sharedResident += map.size;
            } else {
                sizes.anonymousResident += map.size;
            }
            for (long table = map.base >>> PAGE_TABLE_SHIFT; table <= map.base + map.size - 1 >>> PAGE_TABLE_SHIFT; table++) {
                tables.add(table);
                directories.add(table >>> PAGE_DIRECTORY_SHIFT - PAGE_TABLE_SHIFT);
            }
        }
        long tableSize = "armv7l".equals(handler.getMachine(emulator)) ? 0x800 : 0x1000; // with entries of 4 bytes, or of 8
        sizes.pageTables = tables.size() * tableSize;
        if (!handler.isKernelBefore(emulator, 4, 15)) {
            sizes.pageTables += directories.size() * tableSize;
        }
        return sizes;
    }

    /**
     * @return how much memory is there for the guest, in KB
     */
    int getResidentKilobytes(AndroidEmulator emulator) {
        return (int) toKilobytes(getMemorySizes(emulator).getResident());
    }

    private static long toKilobytes(long bytes) {
        return bytes >> 10;
    }

    private String getMemoryStat(AndroidEmulator emulator) {
        MemorySizes sizes = getMemorySizes(emulator);
        long data = handler.isKernelBefore(emulator, 4, 5) ? sizes.total - sizes.file : sizes.data + sizes.stack;
        int pageSize = emulator.getPageSize();
        return sizes.total / pageSize + " " + sizes.getResident() / pageSize + " " + (sizes.fileResident + sizes.sharedResident) / pageSize + " " +
                sizes.program / pageSize + " 0 " + data / pageSize + " 0\n";
    }

    /**
     * @return null when the main thread does not run any more
     */
    private static Task getThread(AndroidEmulator emulator, int tid) {
        return emulator.getThreadDispatcher().getTask(tid);
    }

    private static boolean isWaiting(AndroidEmulator emulator, Task thread) {
        return thread == null || thread != emulator.get(Task.TASK_KEY) && AbstractSignals.getWaiter(thread) != null;
    }

    private static int getThreadCount(AndroidEmulator emulator) {
        return Math.max(emulator.getThreadDispatcher().getTaskList().size(), 1);
    }

    private String getStat(AndroidEmulator emulator, int tid) {
        ThreadDispatcher dispatcher = emulator.getThreadDispatcher();
        Task thread = getThread(emulator, tid);
        int id = tid == 0 ? emulator.getPid() : tid;
        MemorySizes sizes = getMemorySizes(emulator);
        long[] fields = new long[handler.isKernelBefore(emulator, 3, 5) ? 48 : 53]; // counted from 1, of which the first three are no numbers here
        fields[4] = handler.getProcessIds().getParent(emulator);
        fields[5] = handler.getProcessIds().getGroup(emulator);
        fields[6] = handler.getProcessIds().getSession(emulator);
        fields[8] = -1; // tpgid
        fields[14] = (tid == 0 ? dispatcher.getRunNanos() : dispatcher.getRunNanos(thread)) / NANOS_PER_TICK; // utime
        int priority = handler.getScheduling().getPriority(emulator, 0, id);
        fields[18] = 40 - priority; // priority
        fields[19] = 20 - priority; // nice
        fields[20] = getThreadCount(emulator); // num_threads
        fields[23] = sizes.total; // vsize
        fields[24] = sizes.getResident() / emulator.getPageSize(); // rss
        fields[28] = ((AndroidElfLoader) emulator.getMemory()).getStackStart(); // startstack
        long[] signals = handler.getSignals(emulator).getStatusMasks(thread);
        for (int i = 0; i < 4; i++) {
            fields[31 + i] = signals[i] & Integer.MAX_VALUE; // signal, blocked, sigignore and sigcatch
        }
        fields[38] = id == emulator.getPid() ? 17 : -1; // exit_signal
        StringBuilder builder = new StringBuilder();
        builder.append(id).append(" (").append(handler.getThreadName(emulator, id)).append(") ").append(isWaiting(emulator, thread) ? 'S' : 'R');
        for (int i = 4; i < fields.length; i++) {
            builder.append(' ').append(i == 25 ? limits.getResidentLimit(emulator) : Long.toString(fields[i]));
        }
        return builder.append('\n').toString();
    }

    private static void append(StringBuilder builder, String name, Object value) {
        builder.append(name).append(":\t").append(value).append('\n');
    }

    private static void appendSize(StringBuilder builder, String name, long bytes) {
        append(builder, name, String.format(Locale.ROOT, "%8d kB", toKilobytes(bytes)));
    }

    private static void appendMask(StringBuilder builder, String name, long mask) {
        append(builder, name, String.format("%016x", mask));
    }

    private String getStatus(AndroidEmulator emulator, int tid) {
        Task thread = getThread(emulator, tid);
        int id = tid == 0 ? emulator.getPid() : tid;
        StringBuilder status = new StringBuilder();
        append(status, "Name", handler.getThreadName(emulator, id).replace("\\", "\\\\").replace("\n", "\\n"));
        if (!handler.isKernelBefore(emulator, 4, 7)) {
            append(status, "Umask", String.format("%04o", ~handler.applyMask(-1)));
        }
        append(status, "State", isWaiting(emulator, thread) ? "S (sleeping)" : "R (running)");
        append(status, "Tgid", emulator.getPid());
        if (!handler.isKernelBefore(emulator, 3, 13)) {
            append(status, "Ngid", 0);
        }
        append(status, "Pid", id);
        append(status, "PPid", handler.getProcessIds().getParent(emulator));
        append(status, "TracerPid", handler.getTracer(id));
        append(status, "Uid", credentials.getUserIds());
        append(status, "Gid", credentials.getGroupIds());
        append(status, "FDSize", handler.getDescriptorTableSize(emulator));
        String groups = credentials.getGroupList();
        append(status, "Groups", groups.isEmpty() && handler.isKernelBefore(emulator, 4, 9) ? "" : groups + " ");
        if (!handler.isKernelBefore(emulator, 6, 6)) {
            append(status, "Kthread", 0);
        }
        appendMemory(emulator, status);
        append(status, "Threads", getThreadCount(emulator));
        handler.getSignals(emulator).appendStatus(status, thread, limits.getSignalLimit(emulator));
        appendCapabilities(emulator, status);
        appendSeccomp(emulator, status, id);
        long cpus = handler.getCpuMask();
        append(status, "Cpus_allowed", String.format("%0" + (Long.SIZE - Long.numberOfLeadingZeros(handler.getPossibleCpus()) + 3) / 4 + "x", cpus));
        append(status, "Cpus_allowed_list", toList(cpus));
        if (!handler.isKernelBefore(emulator, 3, 10)) { // that of a Nexus 5 has no CONFIG_CPUSETS
            append(status, "Mems_allowed", 1);
            append(status, "Mems_allowed_list", 0);
        }
        append(status, "voluntary_ctxt_switches", 0);
        append(status, "nonvoluntary_ctxt_switches", 0);
        return status.toString();
    }

    private void appendMemory(AndroidEmulator emulator, StringBuilder status) {
        MemorySizes sizes = getMemorySizes(emulator);
        appendSize(status, "VmPeak", sizes.total);
        appendSize(status, "VmSize", sizes.total);
        appendSize(status, "VmLck", 0);
        appendSize(status, "VmPin", 0);
        appendSize(status, "VmHWM", sizes.getResident());
        appendSize(status, "VmRSS", sizes.getResident());
        if (!handler.isKernelBefore(emulator, 4, 5)) {
            appendSize(status, "RssAnon", sizes.anonymousResident);
            appendSize(status, "RssFile", sizes.fileResident);
            appendSize(status, "RssShmem", sizes.sharedResident);
        }
        appendSize(status, "VmData", sizes.data);
        appendSize(status, "VmStk", sizes.stack);
        appendSize(status, "VmExe", sizes.program);
        appendSize(status, "VmLib", sizes.executable - sizes.program);
        appendSize(status, "VmPTE", sizes.pageTables);
        appendSize(status, "VmSwap", 0);
        if (!handler.isKernelBefore(emulator, 4, 15)) {
            append(status, "CoreDumping", 0);
        }
        if (!handler.isKernelBefore(emulator, 5, 0)) {
            append(status, "THP_enabled", 1);
        }
        if (!handler.isKernelBefore(emulator, 6, 4)) {
            append(status, "untag_mask", "0xffffffffffffff");
        }
    }

    private void appendCapabilities(AndroidEmulator emulator, StringBuilder status) {
        appendMask(status, "CapInh", credentials.getInheritable());
        appendMask(status, "CapPrm", credentials.getPermitted(emulator));
        appendMask(status, "CapEff", credentials.getEffective(emulator));
        appendMask(status, "CapBnd", options.getBoundingSet(emulator));
        if (!handler.isKernelBefore(emulator, 4, 3)) {
            appendMask(status, "CapAmb", 0);
        }
    }

    private void appendSeccomp(AndroidEmulator emulator, StringBuilder status, int id) {
        if (!handler.isKernelBefore(emulator, 4, 10)) {
            append(status, "NoNewPrivs", options.hasNoNewPrivileges() ? 1 : 0);
        }
        if (!handler.isKernelBefore(emulator, 3, 8)) {
            append(status, "Seccomp", options.getFilters().getMode(id));
        }
        if (!handler.isKernelBefore(emulator, 5, 9)) {
            append(status, "Seccomp_filters", options.getFilters().getCount(id));
        }
        if (!handler.isKernelBefore(emulator, 4, 17)) {
            append(status, "Speculation_Store_Bypass", "vulnerable");
        }
        if (!handler.isKernelBefore(emulator, 5, 12)) {
            append(status, "SpeculationIndirectBranch", "unknown");
        }
    }

    /**
     * @return the numbers of the bits: 0-3,5
     */
    private static String toList(long mask) {
        StringBuilder list = new StringBuilder();
        while (mask != 0) {
            int first = Long.numberOfTrailingZeros(mask), count = Long.numberOfTrailingZeros(~(mask >>> first));
            list.append(list.length() == 0 ? "" : ",").append(first).append(count == 1 ? "" : "-" + (first + count - 1));
            mask &= -1L << first + count;
        }
        return list.toString();
    }

}
